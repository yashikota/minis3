package backend

import (
	"errors"
	"strings"
	"time"
)

// ManagedTableBucket is the account's regional aws-s3 catalog. It has a
// separate lifetime from the S3 buckets and configurations that populate it.
type ManagedTableBucket struct {
	ARN, Account string
	CreatedAt    time.Time
	Namespaces   map[string]*ManagedNamespace
}
type ManagedNamespace struct {
	CreatedAt time.Time
	Tables    map[string]ManagedTable
}
type ManagedTable struct {
	Name, Namespace, ARN, VersionToken, Algorithm, KmsKeyARN string
	CreatedAt                                                time.Time
}

var (
	ErrManagedTableMissing  = errors.New("managed table or namespace not found")
	ErrManagedTableConflict = errors.New("namespace not empty or table version changed")
)

func (b *Backend) ManagedTables(arn string) *ManagedTableBucket {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return snapshot(b.managedTables[arn])
}

// DeleteManagedTable removes one table, or an empty namespace when name is
// empty. Version checks and deletion share the same critical section.
func (b *Backend) DeleteManagedTable(arn, namespace, name, version string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	catalog := b.managedTables[arn]
	if catalog == nil || catalog.Namespaces[namespace] == nil {
		return ErrManagedTableMissing
	}
	ns := catalog.Namespaces[namespace]
	if name == "" {
		if len(ns.Tables) != 0 {
			return ErrManagedTableConflict
		}
		delete(catalog.Namespaces, namespace)
		return nil
	}
	table, ok := ns.Tables[name]
	if !ok {
		return ErrManagedTableMissing
	}
	if version != "" && table.VersionToken != version {
		return ErrManagedTableConflict
	}
	delete(ns.Tables, name)
	return nil
}

func (b *Backend) metadataNamespaceLocked(bucket *Bucket, m *BucketMetadata) *ManagedNamespace {
	owner := b.principalForAccessKeyLocked(bucket.OwnerAccessKey)
	account := owner.AccountID
	if owner.CanonicalID == DefaultOwner().ID || account == "" {
		account = DefaultAccountID
	}
	region := bucket.Location
	switch region {
	case "":
		region = "us-east-1"
	case "EU":
		region = "eu-west-1"
	}
	m.TableBucketARN = "arn:aws:s3tables:" + region + ":" + account + ":bucket/aws-s3"
	m.Namespace = "b_" + bucket.Name
	catalog := b.managedTables[m.TableBucketARN]
	if catalog == nil {
		catalog = &ManagedTableBucket{
			ARN:        m.TableBucketARN,
			Account:    account,
			CreatedAt:  m.CreatedAt,
			Namespaces: make(map[string]*ManagedNamespace),
		}
		b.managedTables[m.TableBucketARN] = catalog
	}
	ns := catalog.Namespaces[m.Namespace]
	if ns == nil {
		ns = &ManagedNamespace{CreatedAt: m.CreatedAt, Tables: make(map[string]ManagedTable)}
		catalog.Namespaces[m.Namespace] = ns
	}
	return ns
}

func (b *Backend) provisionMetadataLocked(bucket *Bucket, kind string, t *MetadataTable) {
	if kind != "journal" && !t.Enabled {
		return
	}
	m := bucket.Metadata
	ns := b.metadataNamespaceLocked(bucket, m)
	if kind == "annotation" && !b.annotationRoleAllowedLocked(bucket, t.Role) {
		t.Failure = "InsufficientAnnotationRolePermissions"
		return
	}
	if _, exists := ns.Tables[kind]; exists {
		t.Failure = strings.ToUpper(kind[:1]) + kind[1:] + "TableAlreadyExists"
		return
	}
	if t.Algorithm == "" {
		t.Algorithm = "AES256"
	}
	t.ARN = m.TableBucketARN + "/table/" + NewUUID()
	ns.Tables[kind] = ManagedTable{
		Name:         kind,
		Namespace:    m.Namespace,
		ARN:          t.ARN,
		VersionToken: NewUUID(),
		CreatedAt:    time.Now().UTC(),
		Algorithm:    t.Algorithm,
		KmsKeyARN:    t.KmsKeyARN,
	}
}

func (b *Backend) annotationRoleAllowedLocked(bucket *Bucket, arn string) bool {
	account := b.managedTables[bucket.Metadata.TableBucketARN].Account
	role := b.iamRoles[roleKey(account, arn[strings.LastIndexByte(arn, '/')+1:])]
	if role == nil || role.Arn != arn {
		return false
	}
	resource := "arn:aws:s3:::" + bucket.Name
	trust := PolicyEvalContext{
		Action:    "sts:AssumeRole",
		Resource:  arn,
		Principal: &PolicyPrincipal{Service: "metadata.s3.amazonaws.com"},
		ConditionKeys: map[string][]string{
			"aws:sourcearn":     {resource},
			"aws:sourceaccount": {account},
		},
	}
	if EvaluateBucketPolicyAccess(role.AssumeRolePolicyDocument, trust) != PolicyEffectAllow {
		return false
	}
	ctx := PolicyEvalContext{
		Resource:  resource,
		Principal: &PolicyPrincipal{AccountID: account, ARN: arn},
	}
	for _, action := range []string{"s3:ListBucket", "s3:ListBucketVersions", "s3:GetObjectAnnotation", "s3:GetObjectVersionAnnotation"} {
		ctx.Action = action
		if strings.HasPrefix(action, "s3:Get") {
			ctx.Resource = resource + "/*"
		}
		if rolePolicyEffect(role.Policies, ctx) != PolicyEffectAllow ||
			EvaluateBucketPolicyAccess(bucket.Policy, ctx) == PolicyEffectDeny {
			return false
		}
	}
	return true
}
