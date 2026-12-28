package backend

import (
	"errors"
	"maps"
	"strings"
)

var ErrReplicationConfigured = errors.New("A replication configuration is present on this bucket, so you cannot change the versioning state. To change the versioning state, first delete the replication configuration.")

// ReplicationPlan pairs the round-trip XML with its validated write-time rules.
type ReplicationPlan struct {
	Document, Role string
	Rules          []ReplicationRule
}

type ReplicationRule struct {
	Destination, Prefix, StorageClass, KMSKey string
	Priority                                  int64
	Tags                                      map[string]string
	DeleteMarkers, KMS, ChangeOwner           bool
}

func (r ReplicationRule) matches(obj *Object) bool {
	if !strings.HasPrefix(obj.Key, r.Prefix) || obj.IsDeleteMarker && !r.DeleteMarkers {
		return false
	}
	if strings.HasPrefix(obj.ServerSideEncryption, "aws:kms") && !r.KMS {
		return false
	}
	for k, v := range r.Tags {
		if got, ok := obj.Tags[k]; !ok || got != v {
			return false
		}
	}
	return true
}

// SetReplication publishes the document and executable rules atomically.
func (b *Backend) SetReplication(name string, plan *ReplicationPlan) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	bucket := b.buckets[name]
	if bucket == nil {
		return ErrBucketNotFound
	}
	if plan != nil && bucket.VersioningStatus != VersioningEnabled {
		return ErrInvalidRequest
	}
	bucket.Replication = snapshot(plan)
	return nil
}

func (b *Backend) replicationRoleLocked(src *Bucket) *IAMRole {
	arn := src.Replication.Role
	account := PrincipalForAccessKey(src.OwnerAccessKey).AccountID
	role := b.iamRoles[roleKey(account, arn[strings.LastIndexByte(arn, '/')+1:])]
	if role == nil || role.Arn != arn {
		return nil
	}
	ctx := PolicyEvalContext{Action: "sts:AssumeRole", Resource: arn, Principal: &PolicyPrincipal{Service: "s3.amazonaws.com"}, ConditionKeys: map[string][]string{"aws:sourcearn": {"arn:aws:s3:::" + src.Name}, "aws:sourceaccount": {account}}}
	if EvaluateBucketPolicyAccess(role.AssumeRolePolicyDocument, ctx) != PolicyEffectAllow {
		return nil
	}
	return role
}

func replicationAllowed(role *IAMRole, bucket *Bucket, key, action string) bool {
	if role == nil {
		return false
	}
	account := strings.Split(role.Arn, ":")[4]
	ctx := PolicyEvalContext{Action: "s3:" + action, Resource: "arn:aws:s3:::" + bucket.Name + "/" + key, Principal: &PolicyPrincipal{AccountID: account, ARN: role.Arn}}
	effect := EvaluateBucketPolicyAccess(bucket.Policy, ctx)
	if effect == PolicyEffectDeny || account != PrincipalForAccessKey(bucket.OwnerAccessKey).AccountID && effect != PolicyEffectAllow {
		return false
	}
	return rolePolicyEffect(role.Policies, ctx) == PolicyEffectAllow
}

// Only original writes enter this path. Inserting a replica directly prevents
// cycles in bidirectional configurations and keeps the source version ID.
func (b *Backend) replicateLocked(src *Bucket, obj *Object) {
	if src.Replication == nil || src.VersioningStatus != VersioningEnabled || obj == nil || obj.ReplicationStatus == "REPLICA" {
		return
	}
	selected := map[string]ReplicationRule{}
	for _, r := range src.Replication.Rules {
		if !r.matches(obj) {
			continue
		}
		if earlier, ok := selected[r.Destination]; !ok || r.Priority > earlier.Priority {
			selected[r.Destination] = r
		}
	}
	if len(selected) == 0 {
		return
	}
	role := b.replicationRoleLocked(src)
	obj.ReplicationStatus = "COMPLETED"
	for name, rule := range selected {
		dst := b.buckets[name]
		action := "ReplicateObject"
		if obj.IsDeleteMarker {
			action = "ReplicateDelete"
		}
		if dst == nil || dst == src || dst.VersioningStatus != VersioningEnabled || src.ObjectLockEnabled && !dst.ObjectLockEnabled ||
			!replicationAllowed(role, dst, obj.Key, action) ||
			(!obj.IsDeleteMarker && !replicationAllowed(role, src, obj.Key, "GetObjectVersionForReplication") && !replicationAllowed(role, src, obj.Key, "GetObjectVersion")) {
			obj.ReplicationStatus = "FAILED"
			continue
		}
		replica := snapshot(obj)
		replica.Replicas = nil
		replica.ReplicationStatus = "REPLICA"
		if rule.StorageClass != "" {
			replica.StorageClass = rule.StorageClass
		}
		if rule.KMSKey != "" && strings.HasPrefix(obj.ServerSideEncryption, "aws:kms") {
			replica.SSEKMSKeyId = rule.KMSKey
		}
		if rule.ChangeOwner || dst.ObjectOwnership == ObjectOwnershipBucketOwnerEnforced {
			replica.Owner = OwnerForAccessKey(dst.OwnerAccessKey)
			replica.ACL = NewDefaultACLForOwner(replica.Owner)
		}
		if !replicationAllowed(role, src, obj.Key, "GetObjectVersionTagging") {
			replica.Tags = nil
		}
		addVersionToObject(dst, obj.Key, replica)
		obj.Replicas = append(obj.Replicas, name)
	}
}

// Metadata updates target only already replicated versions. Retagging an
// object must not enroll it in a new rule or resurrect a deleted replica.
func (b *Backend) syncReplicaTagsLocked(bucket string, obj *Object) {
	b.syncReplicaMetadataLocked(bucket, obj, "GetObjectVersionTagging", "ReplicateTags", func(replica *Object) { replica.Tags = maps.Clone(obj.Tags) })
}

func (b *Backend) syncReplicaMetadataLocked(bucket string, obj *Object, read, write string, apply func(*Object)) {
	src := b.buckets[bucket]
	if len(obj.Replicas) == 0 || src.Replication == nil {
		return
	}
	role := b.replicationRoleLocked(src)
	if !replicationAllowed(role, src, obj.Key, read) {
		return
	}
	for _, name := range obj.Replicas {
		dst := b.buckets[name]
		if dst == nil || !replicationAllowed(role, dst, obj.Key, write) {
			continue
		}
		for _, r := range src.Replication.Rules {
			if r.Destination != name {
				continue
			}
			replica, err := b.objectVersionLocked(name, obj.Key, obj.VersionId)
			if err == nil && replica.ReplicationStatus == "REPLICA" {
				if read != "GetObjectVersionAcl" || (!r.ChangeOwner && dst.ObjectOwnership != ObjectOwnershipBucketOwnerEnforced) {
					apply(replica)
				}
			}
			break
		}
	}
}
