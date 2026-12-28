package backend

import (
	"fmt"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Bucket naming rules according to AWS S3 documentation:
// https://docs.aws.amazon.com/AmazonS3/latest/userguide/bucketnamingrules.html
var (
	// Valid bucket name pattern: lowercase letters, numbers, hyphens, and periods
	bucketNameRegex = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]*[a-z0-9]$`)
	// IP address pattern to reject
	ipAddressRegex = regexp.MustCompile(`^(\d{1,3}\.){3}\d{1,3}$`)
	// Prohibited prefixes
	prohibitedPrefixes = []string{"xn--", "sthree-", "sthree-accesspoint-", "amzn-s3-demo-"}
	// Prohibited suffixes
	prohibitedSuffixes = []string{"-s3alias", "--ol-s3", ".mrap", "--x-s3", "--table-s3"}
)

// ValidateBucketName validates a bucket name according to S3 naming rules.
func ValidateBucketName(name string) error {
	validationName := name
	if idx := strings.Index(name, ":"); idx >= 0 {
		if idx == len(name)-1 {
			return fmt.Errorf(
				"%w: bucket name must be between 3 and 63 characters long",
				ErrInvalidBucketName,
			)
		}
		validationName = name[idx+1:]
	}

	// Length: 3-63 characters
	if len(validationName) < 3 || len(validationName) > 63 {
		return fmt.Errorf(
			"%w: bucket name must be between 3 and 63 characters long",
			ErrInvalidBucketName,
		)
	}

	// Must match pattern (lowercase, numbers, hyphens, periods)
	if !bucketNameRegex.MatchString(validationName) {
		return fmt.Errorf(
			"%w: bucket name can only contain lowercase letters, numbers, hyphens, and periods",
			ErrInvalidBucketName,
		)
	}

	// Must not contain consecutive periods
	if strings.Contains(validationName, "..") {
		return fmt.Errorf(
			"%w: bucket name must not contain consecutive periods",
			ErrInvalidBucketName,
		)
	}

	// Must not contain period adjacent to hyphen
	if strings.Contains(validationName, ".-") || strings.Contains(validationName, "-.") {
		return fmt.Errorf(
			"%w: bucket name must not contain period adjacent to hyphen",
			ErrInvalidBucketName,
		)
	}

	// Must not be formatted as IP address
	if ipAddressRegex.MatchString(validationName) {
		return fmt.Errorf(
			"%w: bucket name must not be formatted as an IP address",
			ErrInvalidBucketName,
		)
	}

	// Check prohibited prefixes
	for _, prefix := range prohibitedPrefixes {
		if strings.HasPrefix(validationName, prefix) {
			return fmt.Errorf(
				"%w: bucket name must not start with prohibited prefix '%s'",
				ErrInvalidBucketName,
				prefix,
			)
		}
	}

	// Check prohibited suffixes
	for _, suffix := range prohibitedSuffixes {
		if strings.HasSuffix(validationName, suffix) {
			return fmt.Errorf(
				"%w: bucket name must not end with prohibited suffix '%s'",
				ErrInvalidBucketName,
				suffix,
			)
		}
	}

	return nil
}

// CreateBucket creates a new bucket.
// Returns ErrBucketAlreadyOwnedByYou if the bucket already exists (per S3 behavior for single-owner mock).
func (b *Backend) CreateBucket(name string) error {
	if err := ValidateBucketName(name); err != nil {
		return err
	}

	return b.insertBucket(&Bucket{Name: name})
}

// CreateBucketOptions is the validated initial state of a general purpose bucket.
type CreateBucketOptions struct {
	LegacyPublicAccess         bool
	Owner, Location, Ownership string
	Tags                       map[string]string
	ACL                        *AccessControlPolicy
	ObjectLock                 bool
}

// CreateGeneralBucket publishes a fully configured bucket in a single critical section.
func (b *Backend) CreateGeneralBucket(name string, opts CreateBucketOptions) error {
	if err := ValidateBucketName(name); err != nil {
		return err
	}
	if opts.Ownership == "" {
		opts.Ownership = ObjectOwnershipBucketOwnerEnforced
	}
	owner := OwnerForAccessKey(opts.Owner)
	if opts.ACL == nil {
		opts.ACL = NewDefaultACLForOwner(owner)
	}
	bucket := &Bucket{
		Name:              name,
		Location:          opts.Location,
		OwnerAccessKey:    opts.Owner,
		ObjectOwnership:   opts.Ownership,
		ACL:               normalizeACL(opts.ACL),
		Tags:              snapshot(opts.Tags),
		ObjectLockEnabled: opts.ObjectLock,
		PublicAccessBlock: &PublicAccessBlockConfiguration{
			BlockPublicAcls:       true,
			BlockPublicPolicy:     true,
			IgnorePublicAcls:      true,
			RestrictPublicBuckets: true,
		},
	}
	if opts.LegacyPublicAccess {
		bucket.PublicAccessBlock = nil
	}
	if opts.Ownership == ObjectOwnershipBucketOwnerEnforced &&
		!bucketACLCompatibleWithOwnerEnforced(bucket) {
		return ErrInvalidBucketAclWithObjectOwnership
	}
	return b.insertBucket(bucket)
}

func (b *Backend) DirectoryBucketARN(name, region, owner string) string {
	return fmt.Sprintf(
		"arn:aws:s3express:%s:%s:bucket/%s",
		region,
		b.PrincipalForAccessKey(owner).AccountID,
		name,
	)
}

// CreateDirectoryBucket publishes the zonal identity, ownership and encryption
// defaults together, before a client can create a session against this bucket.
func (b *Backend) CreateDirectoryBucket(
	name, zone, region, owner string,
	tags map[string]string,
) error {
	base, ok := strings.CutSuffix(name, "--"+zone+"--x-s3")
	if !ok || len(name) > 63 || zone == "" || region == "" || strings.Contains(base, ".") ||
		!bucketNameRegex.MatchString(base) ||
		strings.HasPrefix(base, "xn--") {
		return ErrInvalidBucketName
	}
	return b.insertBucket(&Bucket{
		Name:           name,
		DirectoryZone:  zone,
		DirectoryARN:   b.DirectoryBucketARN(name, region, owner),
		Location:       region,
		OwnerAccessKey: owner,
		Tags:           snapshot(tags),
		ACL: NewDefaultACLForOwner(
			OwnerForAccessKey(owner),
		),
		ObjectOwnership:     ObjectOwnershipBucketOwnerEnforced,
		DefaultStorageClass: "EXPRESS_ONEZONE",
		EncryptionConfiguration: &ServerSideEncryptionConfiguration{
			Xmlns: S3Xmlns,
			Rules: []ServerSideEncryptionRule{
				{
					ApplyServerSideEncryptionByDefault: &ServerSideEncryptionByDefault{
						SSEAlgorithm: SSEAlgorithmAES256,
					},
				},
			},
		},
	})
}

func (b *Backend) insertBucket(bucket *Bucket) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, exists := b.buckets[bucket.Name]; exists {
		return ErrBucketAlreadyOwnedByYou
	}
	bucket.CreationDate = time.Now().UTC()
	bucket.VersioningStatus = VersioningUnset
	if bucket.ObjectLockEnabled {
		bucket.VersioningStatus = VersioningEnabled
	}
	bucket.MFADelete = MFADeleteDisabled
	bucket.Objects = make(map[string]*ObjectVersions)
	bucket.RequestPaymentPayer = RequestPayerBucketOwner
	b.buckets[bucket.Name] = bucket
	return nil
}

// SetBucketOwner sets the owner access key for a bucket.
func (b *Backend) SetBucketOwner(name, ownerAccessKey string) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if bucket, ok := b.buckets[name]; ok {
		bucket.OwnerAccessKey = ownerAccessKey
		if bucket.ACL == nil {
			bucket.ACL = NewDefaultACLForOwner(OwnerForAccessKey(ownerAccessKey))
		} else {
			bucket.ACL.Owner = OwnerForAccessKey(ownerAccessKey)
		}
	}
}

// GetBucket retrieves a bucket by name
func (b *Backend) GetBucket(name string) (*Bucket, bool) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	val, ok := b.buckets[name]
	return snapshotBucket(val), ok
}

// DeleteBucket deletes a bucket if it is empty
func (b *Backend) DeleteBucket(name string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.deleteBucketLocked(name)
}

func (b *Backend) deleteBucketLocked(name string) error {
	bucket, exists := b.buckets[name]
	if !exists {
		return ErrBucketNotFound
	}

	for _, p := range b.accessPoints {
		if p.Bucket == name {
			return ErrAccessPointsAttached
		}
	}
	if len(bucket.Objects) > 0 {
		return ErrBucketNotEmpty
	}

	if bucket.DirectoryZone != "" {
		for _, u := range b.uploads {
			if u.Bucket == name {
				return ErrBucketNotEmpty
			}
		}
	}
	delete(b.buckets, name)
	delete(b.renames, name)
	b.purgeBucketUploadsLocked(name)
	return nil
}

// purgeBucketUploadsLocked drops in-progress and completed upload state of a
// deleted bucket so a bucket re-created with the same name starts empty.
// Caller must hold b.mu for writing.
func (b *Backend) purgeBucketUploadsLocked(name string) {
	for id, upload := range b.uploads {
		if upload.Bucket == name {
			delete(b.uploads, id)
		}
	}
	for id, done := range b.completedUploads {
		if done.Bucket == name {
			delete(b.completedUploads, id)
		}
	}
}

// ForceDeleteBucket deletes a bucket and all its objects unconditionally,
// ignoring Object Lock, retention, legal hold, and non-empty checks.
// This is intended for test server cleanup only.
func (b *Backend) ForceDeleteBucket(name string) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	if _, exists := b.buckets[name]; !exists {
		return ErrBucketNotFound
	}

	for arn, p := range b.accessPoints {
		if p.Bucket == name {
			delete(b.accessPoints, arn)
		}
	}
	delete(b.buckets, name)
	delete(b.renames, name)
	b.purgeBucketUploadsLocked(name)
	return nil
}

// ListBuckets returns all buckets.
func (b *Backend) ListBuckets() []*Bucket {
	b.mu.RLock()
	defer b.mu.RUnlock()

	res := make([]*Bucket, 0, len(b.buckets))
	for _, bkt := range b.buckets {
		res = append(res, bkt)
	}
	return snapshotBuckets(res)
}

// ListBucketsWithOptions returns buckets with pagination and filtering support.
func (b *Backend) ListBucketsWithOptions(opts ListBucketsOptions) *ListBucketsResult {
	b.mu.RLock()
	defer b.mu.RUnlock()

	// Collect all matching buckets
	var allBuckets []*Bucket
	for _, bkt := range b.buckets {
		// Apply prefix filter
		if opts.Prefix != "" && !strings.HasPrefix(bkt.Name, opts.Prefix) {
			continue
		}
		allBuckets = append(allBuckets, bkt)
	}

	// Sort by name for consistent ordering
	sortBucketsByName(allBuckets)

	// Apply continuation token (find start position using binary search)
	startIdx := 0
	if opts.ContinuationToken != "" {
		startIdx = sort.Search(len(allBuckets), func(i int) bool {
			return allBuckets[i].Name > opts.ContinuationToken
		})
	}

	// Apply max-buckets limit (default 1000, consistent with S3 ListObjects)
	maxBuckets := opts.MaxBuckets
	if maxBuckets <= 0 {
		maxBuckets = 1000
	}

	result := &ListBucketsResult{}
	endIdx := startIdx + maxBuckets
	if endIdx > len(allBuckets) {
		endIdx = len(allBuckets)
	}
	if endIdx < len(allBuckets) {
		result.IsTruncated = true
	}

	result.Buckets = snapshotBuckets(allBuckets[startIdx:endIdx])

	// Set continuation token if truncated
	if result.IsTruncated && len(result.Buckets) > 0 {
		result.ContinuationToken = result.Buckets[len(result.Buckets)-1].Name
	}

	return result
}

// sortBucketsByName sorts buckets by name in ascending order
func sortBucketsByName(buckets []*Bucket) {
	sort.Slice(buckets, func(i, j int) bool {
		return buckets[i].Name < buckets[j].Name
	})
}

// GetBucketUsage returns the number of visible objects and total bytes used in a bucket.
// It counts only the current visible version for each key: keys whose latest
// version is a delete marker are hidden and therefore not counted.
func (b *Backend) GetBucketUsage(bucketName string) (int, int64, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	bucket, exists := b.buckets[bucketName]
	if !exists {
		return 0, 0, ErrBucketNotFound
	}

	var objectCount int
	var bytesUsed int64
	for _, versions := range bucket.Objects {
		obj := versions.getCurrentVisibleVersion()
		if obj == nil {
			continue
		}
		objectCount++
		bytesUsed += obj.Size
	}

	return objectCount, bytesUsed, nil
}

// SetBucketVersioning sets the versioning configuration for a bucket.
func (b *Backend) SetBucketVersioning(
	bucketName string,
	status VersioningStatus,
	mfaDelete MFADeleteStatus,
) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	bucket, exists := b.buckets[bucketName]
	if !exists {
		return ErrBucketNotFound
	}

	if bucket.Replication != nil && status == VersioningSuspended {
		return ErrReplicationConfigured
	}
	// Cannot suspend versioning on Object Lock enabled buckets
	if bucket.ObjectLockEnabled && status == VersioningSuspended {
		return ErrObjectLockNotEnabled
	}

	// VersioningUnset means "no Status in the request": AWS leaves the
	// current state unchanged, and a bucket that was ever versioned can
	// never return to the unversioned state.
	if status != VersioningUnset {
		bucket.VersioningStatus = status
	}
	bucket.MFADelete = mfaDelete
	return nil
}

// GetBucketVersioning returns the versioning configuration for a bucket.
func (b *Backend) GetBucketVersioning(
	bucketName string,
) (VersioningStatus, MFADeleteStatus, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	bucket, exists := b.buckets[bucketName]
	if !exists {
		return VersioningUnset, MFADeleteDisabled, ErrBucketNotFound
	}

	return bucket.VersioningStatus, bucket.MFADelete, nil
}

// GetBucketLocation returns the location constraint of the bucket.
// For us-east-1, it returns an empty string (null in S3 terms).
func (b *Backend) GetBucketLocation(bucketName string) (string, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	bucket, exists := b.buckets[bucketName]
	if !exists {
		return "", ErrBucketNotFound
	}

	return bucket.Location, nil
}

// SetBucketLocation sets the location constraint of a bucket.
func (b *Backend) SetBucketLocation(bucketName, location string) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	bucket, exists := b.buckets[bucketName]
	if !exists {
		return ErrBucketNotFound
	}

	bucket.Location = strings.TrimSpace(location)
	return nil
}

// GetBucketTagging returns the tag set of a bucket.
func (b *Backend) GetBucketTagging(bucketName string) (map[string]string, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	bucket, exists := b.buckets[bucketName]
	if !exists {
		return nil, ErrBucketNotFound
	}

	if len(bucket.Tags) == 0 {
		return nil, ErrNoSuchTagSet
	}

	// Return a copy to prevent external modification
	tags := make(map[string]string, len(bucket.Tags))
	for k, v := range bucket.Tags {
		tags[k] = v
	}
	return tags, nil
}

// PutBucketTagging sets the tag set for a bucket (replaces existing tags).
func (b *Backend) PutBucketTagging(bucketName string, tags map[string]string) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	bucket, exists := b.buckets[bucketName]
	if !exists {
		return ErrBucketNotFound
	}

	if bucket.ABACEnabled {
		return ErrABACTagging
	}
	bucket.Tags = snapshot(tags)
	return nil
}

// DeleteBucketTagging removes all tags from a bucket.
func (b *Backend) DeleteBucketTagging(bucketName string) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	bucket, exists := b.buckets[bucketName]
	if !exists {
		return ErrBucketNotFound
	}

	if bucket.ABACEnabled {
		return ErrABACTagging
	}
	bucket.Tags = nil
	return nil
}

// GetBucketPolicy returns the bucket policy.
func (b *Backend) GetBucketPolicy(bucketName string) (string, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	bucket, exists := b.buckets[bucketName]
	if !exists {
		return "", ErrBucketNotFound
	}

	if bucket.Policy == "" {
		return "", ErrNoSuchBucketPolicy
	}

	return bucket.Policy, nil
}

// PutBucketPolicy sets the bucket policy.
func (b *Backend) PutBucketPolicy(bucketName, policy string, denySelfAccess bool) error {
	return b.putBucketPolicy(bucketName, policy, denySelfAccess, false)
}

// PutS3BucketPolicy enforces S3 resource and principal constraints while
// publishing the document atomically with respect to bucket and role changes.
func (b *Backend) PutS3BucketPolicy(bucketName, policy string, denySelfAccess bool) error {
	return b.putBucketPolicy(bucketName, policy, denySelfAccess, true)
}

func (b *Backend) putBucketPolicy(bucketName, policy string, denySelfAccess, strict bool) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	bucket, exists := b.buckets[bucketName]
	if !exists {
		return ErrBucketNotFound
	}

	var roles map[string]*IAMRole
	if strict {
		roles = b.iamRoles
	}
	if err := validateBucketPolicy(policy, bucketName, roles, bucket.DirectoryARN); err != nil {
		return err
	}

	bucket.Policy = policy
	bucket.PolicyDenySelfAccess = denySelfAccess
	return nil
}

// DeleteBucketPolicy removes the bucket policy.
func (b *Backend) DeleteBucketPolicy(bucketName string) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	bucket, exists := b.buckets[bucketName]
	if !exists {
		return ErrBucketNotFound
	}

	bucket.Policy = ""
	bucket.PolicyDenySelfAccess = false
	return nil
}

// DefaultOwner returns the default owner for minis3.
// The ID matches the s3tests.conf user_id for test compatibility.
func DefaultOwner() *Owner {
	return &Owner{
		ID:          "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		DisplayName: "minis3",
	}
}

// NewDefaultACL creates a default private ACL with the owner having full control.
func NewDefaultACL() *AccessControlPolicy {
	return NewDefaultACLForOwner(DefaultOwner())
}

// NewDefaultACLForOwner creates a default private ACL for a specific owner.
func NewDefaultACLForOwner(owner *Owner) *AccessControlPolicy {
	if owner == nil {
		owner = DefaultOwner()
	}
	return &AccessControlPolicy{
		Xmlns:    S3Xmlns,
		XmlnsXsi: XMLSchemaInstanceNS,
		Owner:    owner,
		AccessControlList: AccessControlList{
			Grants: []Grant{
				{
					Grantee: &Grantee{
						Xmlns:       XMLSchemaInstanceNS,
						Type:        "CanonicalUser",
						ID:          owner.ID,
						DisplayName: owner.DisplayName,
					},
					Permission: PermissionFullControl,
				},
			},
		},
	}
}

// newGroupGrant creates a Grant for a group URI with the specified permission.
func newGroupGrant(uri, permission string) Grant {
	return Grant{
		Grantee: &Grantee{
			Xmlns: XMLSchemaInstanceNS,
			Type:  "Group",
			URI:   uri,
		},
		Permission: permission,
	}
}

// normalizeACL returns a normalized copy of acl.
func normalizeACL(acl *AccessControlPolicy) *AccessControlPolicy {
	if acl == nil {
		return NewDefaultACL()
	}
	acl = snapshot(acl)
	if acl.Xmlns == "" {
		acl.Xmlns = S3Xmlns
	}
	if acl.XmlnsXsi == "" {
		acl.XmlnsXsi = XMLSchemaInstanceNS
	}
	if acl.Owner == nil {
		acl.Owner = DefaultOwner()
	} else if acl.Owner.DisplayName == "" && acl.Owner.ID != "" {
		if knownOwner := OwnerForCanonicalID(acl.Owner.ID); knownOwner != nil {
			acl.Owner.DisplayName = knownOwner.DisplayName
		}
	}
	for i := range acl.AccessControlList.Grants {
		grantee := acl.AccessControlList.Grants[i].Grantee
		if grantee == nil {
			continue
		}
		if grantee.Type == "" {
			switch {
			case grantee.URI != "":
				grantee.Type = "Group"
			case grantee.ID != "" || grantee.DisplayName != "":
				grantee.Type = "CanonicalUser"
			}
		}
		if grantee.DisplayName == "" && grantee.ID != "" {
			if knownOwner := OwnerForCanonicalID(grantee.ID); knownOwner != nil {
				grantee.DisplayName = knownOwner.DisplayName
			}
		}
		if grantee.Type != "" && grantee.Xmlns == "" {
			grantee.Xmlns = XMLSchemaInstanceNS
		}
	}
	// Keep group grants before canonical-user grants for s3tests compatibility.
	sort.SliceStable(acl.AccessControlList.Grants, func(i, j int) bool {
		return aclGrantSortKey(acl.AccessControlList.Grants[i]) <
			aclGrantSortKey(acl.AccessControlList.Grants[j])
	})
	return acl
}

func aclGrantSortKey(grant Grant) int {
	if grant.Grantee == nil {
		return 2
	}
	if grant.Grantee.Type == "Group" || grant.Grantee.URI != "" {
		return 0
	}
	return 1
}

// CannedACLToPolicy converts a canned ACL string to an AccessControlPolicy.
func CannedACLToPolicy(cannedACL string) *AccessControlPolicy {
	return CannedACLToPolicyForOwner(cannedACL, DefaultOwner(), DefaultOwner())
}

func newCanonicalGrant(owner *Owner, permission string) Grant {
	if owner == nil {
		owner = DefaultOwner()
	}
	return Grant{
		Grantee: &Grantee{
			Xmlns:       XMLSchemaInstanceNS,
			Type:        "CanonicalUser",
			ID:          owner.ID,
			DisplayName: owner.DisplayName,
		},
		Permission: permission,
	}
}

// CannedACLToPolicyForOwner converts a canned ACL string for the request and bucket owners.
func CannedACLToPolicyForOwner(cannedACL string, owner, bucketOwner *Owner) *AccessControlPolicy {
	if owner == nil {
		owner = DefaultOwner()
	}
	if bucketOwner == nil {
		bucketOwner = owner
	}

	ownerGrant := newCanonicalGrant(owner, PermissionFullControl)
	grants := []Grant{}

	acl := &AccessControlPolicy{
		Xmlns:             S3Xmlns,
		XmlnsXsi:          XMLSchemaInstanceNS,
		Owner:             owner,
		AccessControlList: AccessControlList{Grants: grants},
	}

	switch CannedACL(cannedACL) {
	case ACLPublicRead:
		grants = append(grants, newGroupGrant(AllUsersURI, PermissionRead))
	case ACLPublicReadWrite:
		grants = append(grants,
			newGroupGrant(AllUsersURI, PermissionRead),
			newGroupGrant(AllUsersURI, PermissionWrite))
	case ACLAuthenticatedRead:
		grants = append(grants, newGroupGrant(AuthenticatedUsersURI, PermissionRead))
	case ACLExecRead:
		// This canned ACL grants EC2 access to read an AMI bundle.
		grants = append(grants, newCanonicalGrant(&ec2BundleReader, PermissionRead))
	case ACLLogDeliveryWrite:
		const uri = "http://acs.amazonaws.com/groups/s3/LogDelivery"
		grants = append(
			grants,
			newGroupGrant(uri, PermissionWrite),
			newGroupGrant(uri, PermissionReadACP),
		)
	case ACLBucketOwnerRead:
		if bucketOwner.ID != owner.ID {
			grants = append(grants, newCanonicalGrant(bucketOwner, PermissionRead))
		}
	case ACLBucketOwnerFull:
		if bucketOwner.ID != owner.ID {
			grants = append(grants, newCanonicalGrant(bucketOwner, PermissionFullControl))
		}
	}
	grants = append(grants, ownerGrant)
	acl.AccessControlList.Grants = grants

	return normalizeACL(acl)
}

// GetBucketACL returns the ACL for a bucket.
func (b *Backend) GetBucketACL(bucketName string) (*AccessControlPolicy, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	bucket, exists := b.buckets[bucketName]
	if !exists {
		return nil, ErrBucketNotFound
	}

	if bucket.ACL == nil {
		return NewDefaultACLForOwner(OwnerForAccessKey(bucket.OwnerAccessKey)), nil
	}

	return snapshot(bucket.ACL), nil
}

// PutBucketACL sets the ACL for a bucket.
func (b *Backend) PutBucketACL(bucketName string, acl *AccessControlPolicy) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	bucket, exists := b.buckets[bucketName]
	if !exists {
		return ErrBucketNotFound
	}
	if strings.EqualFold(bucket.ObjectOwnership, ObjectOwnershipBucketOwnerEnforced) {
		return ErrAccessControlListNotSupported
	}

	bucket.ACL = normalizeACL(acl)
	return nil
}

// GetObjectACL returns the ACL for an object.
// If versionId is empty, returns the ACL for the latest version.
// If versionId is specified, returns the ACL for that specific version.
func (b *Backend) GetObjectACL(bucketName, key, versionId string) (*AccessControlPolicy, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	bucket, exists := b.buckets[bucketName]
	if !exists {
		return nil, ErrBucketNotFound
	}

	versions, exists := bucket.Objects[key]
	if !exists || len(versions.Versions) == 0 {
		return nil, ErrObjectNotFound
	}

	var obj *Object
	if versionId == "" {
		// Get the latest (current) version
		obj = versions.Versions[0]
	} else {
		// Find specific version
		for _, v := range versions.Versions {
			if v.VersionId == versionId {
				obj = v
				break
			}
		}
		if obj == nil {
			return nil, ErrVersionNotFound
		}
	}

	if obj.IsDeleteMarker {
		return nil, ErrObjectNotFound
	}
	if strings.EqualFold(bucket.ObjectOwnership, ObjectOwnershipBucketOwnerEnforced) {
		return NewDefaultACLForOwner(OwnerForAccessKey(bucket.OwnerAccessKey)), nil
	}

	if obj.ACL == nil {
		if obj.Owner != nil {
			return NewDefaultACLForOwner(obj.Owner), nil
		}
		return NewDefaultACLForOwner(OwnerForAccessKey(bucket.OwnerAccessKey)), nil
	}

	return snapshot(obj.ACL), nil
}

// PutObjectACL sets the ACL for an object.
// If versionId is empty, sets the ACL for the latest version.
// If versionId is specified, sets the ACL for that specific version.
func (b *Backend) PutObjectACL(bucketName, key, versionId string, acl *AccessControlPolicy) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	bucket, exists := b.buckets[bucketName]
	if !exists {
		return ErrBucketNotFound
	}
	if strings.EqualFold(bucket.ObjectOwnership, ObjectOwnershipBucketOwnerEnforced) {
		return ErrAccessControlListNotSupported
	}

	versions, exists := bucket.Objects[key]
	if !exists || len(versions.Versions) == 0 {
		return ErrObjectNotFound
	}

	var obj *Object
	if versionId == "" {
		// Set ACL on the latest version
		obj = versions.Versions[0]
	} else {
		// Find specific version
		for _, v := range versions.Versions {
			if v.VersionId == versionId {
				obj = v
				break
			}
		}
		if obj == nil {
			return ErrVersionNotFound
		}
	}

	if obj.IsDeleteMarker {
		return ErrObjectNotFound
	}

	obj.ACL = normalizeACL(acl)
	b.syncReplicaMetadataLocked(
		bucketName,
		obj,
		"GetObjectVersionAcl",
		"ReplicateObject",
		func(replica *Object) { replica.ACL = snapshot(obj.ACL) },
	)
	return nil
}

// IsBucketACLEnabled reports whether ACLs are enabled for the bucket.
func (b *Backend) IsBucketACLEnabled(bucketName string) (bool, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	bucket, exists := b.buckets[bucketName]
	if !exists {
		return false, ErrBucketNotFound
	}
	return !strings.EqualFold(bucket.ObjectOwnership, ObjectOwnershipBucketOwnerEnforced), nil
}

// GetBucketOwnershipControls gets ownership controls for a bucket.
func (b *Backend) GetBucketOwnershipControls(bucketName string) (*OwnershipControls, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	bucket, exists := b.buckets[bucketName]
	if !exists {
		return nil, ErrBucketNotFound
	}
	if bucket.ObjectOwnership == "" {
		return nil, ErrOwnershipControlsNotFound
	}
	return &OwnershipControls{
		Xmlns: S3Xmlns,
		Rules: []OwnershipControlsRule{
			{ObjectOwnership: bucket.ObjectOwnership},
		},
	}, nil
}

// PutBucketOwnershipControls sets ownership controls for a bucket.
func (b *Backend) PutBucketOwnershipControls(bucketName string, controls *OwnershipControls) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	bucket, exists := b.buckets[bucketName]
	if !exists {
		return ErrBucketNotFound
	}
	if controls == nil || len(controls.Rules) != 1 {
		return ErrInvalidRequest
	}
	mode := controls.Rules[0].ObjectOwnership
	switch mode {
	case ObjectOwnershipBucketOwnerEnforced,
		ObjectOwnershipBucketOwnerPreferred,
		ObjectOwnershipObjectWriter:
	default:
		return ErrInvalidRequest
	}
	if strings.EqualFold(mode, ObjectOwnershipBucketOwnerEnforced) &&
		!bucketACLCompatibleWithOwnerEnforced(bucket) {
		return ErrInvalidBucketAclWithObjectOwnership
	}
	bucket.ObjectOwnership = mode
	return nil
}

func bucketACLCompatibleWithOwnerEnforced(bucket *Bucket) bool {
	if bucket == nil {
		return true
	}
	return OwnerOnlyBucketACL(bucket.ACL, OwnerForAccessKey(bucket.OwnerAccessKey).ID)
}

// OwnerOnlyBucketACL checks compatibility with bucket owner enforcement.
func OwnerOnlyBucketACL(acl *AccessControlPolicy, id string) bool {
	if acl == nil {
		return true
	}
	for _, g := range acl.AccessControlList.Grants {
		if g.Grantee == nil {
			continue
		}
		if g.Grantee.URI != "" || g.Grantee.ID != id ||
			g.Permission != "" && g.Permission != PermissionFullControl {
			return false
		}
	}
	return true
}

// DeleteBucketOwnershipControls resets ownership controls to BucketOwnerEnforced.
func (b *Backend) DeleteBucketOwnershipControls(bucketName string) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	bucket, exists := b.buckets[bucketName]
	if !exists {
		return ErrBucketNotFound
	}
	bucket.ObjectOwnership = ""
	return nil
}

// GetBucketLogging gets bucket logging configuration.
func (b *Backend) GetBucketLogging(bucketName string) (*BucketLoggingStatus, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	bucket, exists := b.buckets[bucketName]
	if !exists {
		return nil, ErrBucketNotFound
	}
	if bucket.LoggingConfiguration == nil {
		return &BucketLoggingStatus{Xmlns: S3Xmlns}, nil
	}
	resp := *snapshot(bucket.LoggingConfiguration)
	resp.Xmlns = S3Xmlns
	return &resp, nil
}

// PutBucketLogging sets bucket logging configuration.
func (b *Backend) PutBucketLogging(bucketName string, status *BucketLoggingStatus) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	bucket, exists := b.buckets[bucketName]
	if !exists {
		return ErrBucketNotFound
	}
	if status == nil || status.LoggingEnabled == nil {
		bucket.LoggingConfiguration = nil
		bucket.LoggingConfigModifiedAt = time.Now().UTC()
		bucket.LoggingObjectKey = ""
		return nil
	}
	if _, ok := b.buckets[status.LoggingEnabled.TargetBucket]; !ok {
		return ErrObjectNotFound
	}
	// Keep the submitted configuration. Defaults are applied at delivery only.
	next := snapshot(status)
	changed := !bucketLoggingConfigEqual(bucket.LoggingConfiguration, next)
	bucket.LoggingConfiguration = next
	if changed || bucket.LoggingConfigModifiedAt.IsZero() {
		bucket.LoggingConfigModifiedAt = time.Now().UTC()
		bucket.LoggingObjectKey = ""
	}
	return nil
}

// DeleteBucketLogging disables bucket logging.
func (b *Backend) DeleteBucketLogging(bucketName string) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	bucket, exists := b.buckets[bucketName]
	if !exists {
		return ErrBucketNotFound
	}
	bucket.LoggingConfiguration = nil
	bucket.LoggingConfigModifiedAt = time.Now().UTC()
	bucket.LoggingObjectKey = ""
	return nil
}

func bucketLoggingConfigEqual(a, b *BucketLoggingStatus) bool {
	if a == nil || a.LoggingEnabled == nil {
		return b == nil || b.LoggingEnabled == nil
	}
	if b == nil || b.LoggingEnabled == nil {
		return false
	}
	ae := a.LoggingEnabled
	be := b.LoggingEnabled
	if ae.TargetBucket != be.TargetBucket || ae.TargetPrefix != be.TargetPrefix {
		return false
	}
	aType := ae.LoggingType
	bType := be.LoggingType
	if aType == "" {
		aType = BucketLoggingTypeStandard
	}
	if bType == "" {
		bType = BucketLoggingTypeStandard
	}
	if aType != bType {
		return false
	}
	aRoll := ae.ObjectRollTime
	bRoll := be.ObjectRollTime
	if aRoll <= 0 {
		aRoll = DefaultObjectRollTime
	}
	if bRoll <= 0 {
		bRoll = DefaultObjectRollTime
	}
	if aRoll != bRoll || ae.RecordsBatchSize != be.RecordsBatchSize {
		return false
	}
	if !reflect.DeepEqual(ae.TargetGrants, be.TargetGrants) ||
		!bucketLoggingFilterEqual(ae.Filter, be.Filter) {
		return false
	}
	return bucketLogKeyFormatEqual(ae.TargetObjectKeyFormat, be.TargetObjectKeyFormat)
}

func bucketLoggingFilterEqual(a, b *LoggingFilter) bool {
	if a == nil || a.Key == nil {
		return b == nil || b.Key == nil || len(b.Key.FilterRules) == 0
	}
	if b == nil || b.Key == nil {
		return len(a.Key.FilterRules) == 0
	}
	if len(a.Key.FilterRules) != len(b.Key.FilterRules) {
		return false
	}
	for i := range a.Key.FilterRules {
		if a.Key.FilterRules[i].Name != b.Key.FilterRules[i].Name ||
			a.Key.FilterRules[i].Value != b.Key.FilterRules[i].Value {
			return false
		}
	}
	return true
}

func bucketLogKeyFormatEqual(a, b *TargetObjectKeyFormat) bool {
	if a == nil {
		a = &TargetObjectKeyFormat{SimplePrefix: &SimplePrefix{}}
	}
	if b == nil {
		b = &TargetObjectKeyFormat{SimplePrefix: &SimplePrefix{}}
	}
	aSimple := a.SimplePrefix != nil
	bSimple := b.SimplePrefix != nil
	if aSimple != bSimple {
		return false
	}
	aPartitioned := a.PartitionedPrefix
	bPartitioned := b.PartitionedPrefix
	if (aPartitioned == nil) != (bPartitioned == nil) {
		return false
	}
	if aPartitioned == nil {
		return true
	}
	return aPartitioned.PartitionDateSource == bPartitioned.PartitionDateSource
}

// GetBucketRequestPayment gets the request payment configuration for a bucket.
func (b *Backend) GetBucketRequestPayment(bucketName string) (*RequestPaymentConfiguration, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	bucket, exists := b.buckets[bucketName]
	if !exists {
		return nil, ErrBucketNotFound
	}
	payer := bucket.RequestPaymentPayer
	if payer == "" {
		payer = RequestPayerBucketOwner
	}
	return &RequestPaymentConfiguration{
		Xmlns: S3Xmlns,
		Payer: payer,
	}, nil
}

// PutBucketRequestPayment sets request payment configuration for a bucket.
func (b *Backend) PutBucketRequestPayment(
	bucketName string,
	cfg *RequestPaymentConfiguration,
) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	bucket, exists := b.buckets[bucketName]
	if !exists {
		return ErrBucketNotFound
	}
	if cfg == nil {
		return ErrInvalidRequest
	}
	switch cfg.Payer {
	case RequestPayerBucketOwner, RequestPayerRequester:
		bucket.RequestPaymentPayer = cfg.Payer
		return nil
	default:
		return ErrInvalidRequest
	}
}

// IsACLPublicRead checks if the ACL grants public read access.
func IsACLPublicRead(acl *AccessControlPolicy) bool {
	if acl == nil {
		return false
	}
	for _, grant := range acl.AccessControlList.Grants {
		if grant.Grantee != nil &&
			grant.Grantee.URI == AllUsersURI &&
			(grant.Permission == PermissionRead || grant.Permission == PermissionFullControl) {
			return true
		}
	}
	return false
}

// IsACLPublicWrite checks if the ACL grants public write access.
func IsACLPublicWrite(acl *AccessControlPolicy) bool {
	if acl == nil {
		return false
	}
	for _, grant := range acl.AccessControlList.Grants {
		if grant.Grantee != nil &&
			grant.Grantee.URI == AllUsersURI &&
			(grant.Permission == PermissionWrite || grant.Permission == PermissionFullControl) {
			return true
		}
	}
	return false
}

// IsObjectPubliclyReadable checks if an object is publicly readable.
func (b *Backend) IsObjectPubliclyReadable(bucketName, key, versionId string) bool {
	acl, err := b.GetObjectACL(bucketName, key, versionId)
	if err != nil {
		return false
	}
	return IsACLPublicRead(acl)
}

// IsBucketPubliclyReadable checks if a bucket is publicly readable.
func (b *Backend) IsBucketPubliclyReadable(bucketName string) bool {
	acl, err := b.GetBucketACL(bucketName)
	if err != nil {
		return false
	}
	return IsACLPublicRead(acl)
}

// IsBucketPubliclyWritable checks if a bucket is publicly writable.
func (b *Backend) IsBucketPubliclyWritable(bucketName string) bool {
	acl, err := b.GetBucketACL(bucketName)
	if err != nil {
		return false
	}
	return IsACLPublicWrite(acl)
}

// GetBucketLifecycleConfiguration returns the lifecycle configuration for a bucket.
func (b *Backend) GetBucketLifecycleConfiguration(
	bucketName string,
) (*LifecycleConfiguration, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	bucket, exists := b.buckets[bucketName]
	if !exists {
		return nil, ErrBucketNotFound
	}

	if bucket.LifecycleConfiguration == nil {
		return nil, ErrNoSuchLifecycleConfiguration
	}

	return snapshot(bucket.LifecycleConfiguration), nil
}

// PutBucketLifecycleConfiguration sets the lifecycle configuration for a bucket.
func (b *Backend) PutBucketLifecycleConfiguration(
	bucketName string,
	config *LifecycleConfiguration,
) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	bucket, exists := b.buckets[bucketName]
	if !exists {
		return ErrBucketNotFound
	}

	bucket.LifecycleConfiguration = normalizeLifecycleConfiguration(config)
	return nil
}

func normalizeLifecycleConfiguration(config *LifecycleConfiguration) *LifecycleConfiguration {
	if config == nil {
		return nil
	}

	normalized := *snapshot(config)

	for i := range normalized.Rules {
		if strings.TrimSpace(normalized.Rules[i].ID) == "" {
			normalized.Rules[i].ID = fmt.Sprintf("rule-%d", i+1)
		}
	}
	return &normalized
}

// DeleteBucketLifecycleConfiguration removes the lifecycle configuration for a bucket.
func (b *Backend) DeleteBucketLifecycleConfiguration(bucketName string) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	bucket, exists := b.buckets[bucketName]
	if !exists {
		return ErrBucketNotFound
	}

	bucket.LifecycleConfiguration = nil
	return nil
}

// GetBucketEncryption returns the encryption configuration for a bucket.
func (b *Backend) GetBucketEncryption(
	bucketName string,
) (*ServerSideEncryptionConfiguration, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	bucket, exists := b.buckets[bucketName]
	if !exists {
		return nil, ErrBucketNotFound
	}

	if bucket.EncryptionConfiguration == nil {
		return nil, ErrServerSideEncryptionConfigurationNotFound
	}

	return snapshot(bucket.EncryptionConfiguration), nil
}

// PutBucketEncryption sets the encryption configuration for a bucket.
func (b *Backend) PutBucketEncryption(
	bucketName string,
	config *ServerSideEncryptionConfiguration,
) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	bucket, exists := b.buckets[bucketName]
	if !exists {
		return ErrBucketNotFound
	}

	// Compare and bind under the same lock as the config update. Switching
	// back to AES256 or deleting the default must not reset this association.
	if bucket.DirectoryZone != "" && config != nil && len(config.Rules) == 1 {
		if d := config.Rules[0].ApplyServerSideEncryptionByDefault; d != nil &&
			d.SSEAlgorithm == SSEAlgorithmAWSKMS {
			if bucket.DirectoryKeyARN != "" && d.KMSMasterKeyID != bucket.DirectoryKeyARN {
				return ErrDirectoryKeyChange
			}
			bucket.DirectoryKeyARN = d.KMSMasterKeyID
		}
	}
	bucket.EncryptionConfiguration = snapshot(config)
	return nil
}

// DeleteBucketEncryption removes the encryption configuration for a bucket.
func (b *Backend) DeleteBucketEncryption(bucketName string) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	bucket, exists := b.buckets[bucketName]
	if !exists {
		return ErrBucketNotFound
	}

	bucket.EncryptionConfiguration = nil
	return nil
}

// GetBucketCORS returns the CORS configuration for a bucket.
func (b *Backend) GetBucketCORS(bucketName string) (*CORSConfiguration, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	bucket, exists := b.buckets[bucketName]
	if !exists {
		return nil, ErrBucketNotFound
	}

	if bucket.CORSConfiguration == nil {
		return nil, ErrNoSuchCORSConfiguration
	}

	return snapshot(bucket.CORSConfiguration), nil
}

// PutBucketCORS sets the CORS configuration for a bucket.
func (b *Backend) PutBucketCORS(bucketName string, config *CORSConfiguration) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	bucket, exists := b.buckets[bucketName]
	if !exists {
		return ErrBucketNotFound
	}

	bucket.CORSConfiguration = snapshot(config)
	return nil
}

// DeleteBucketCORS removes the CORS configuration for a bucket.
func (b *Backend) DeleteBucketCORS(bucketName string) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	bucket, exists := b.buckets[bucketName]
	if !exists {
		return ErrBucketNotFound
	}

	bucket.CORSConfiguration = nil
	return nil
}

// GetBucketWebsite returns the website configuration for a bucket.
func (b *Backend) GetBucketWebsite(bucketName string) (*WebsiteConfiguration, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	bucket, exists := b.buckets[bucketName]
	if !exists {
		return nil, ErrBucketNotFound
	}

	if bucket.WebsiteConfiguration == nil {
		return nil, ErrNoSuchWebsiteConfiguration
	}

	return snapshot(bucket.WebsiteConfiguration), nil
}

// PutBucketWebsite sets the website configuration for a bucket.
func (b *Backend) PutBucketWebsite(bucketName string, config *WebsiteConfiguration) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	bucket, exists := b.buckets[bucketName]
	if !exists {
		return ErrBucketNotFound
	}

	bucket.WebsiteConfiguration = snapshot(config)
	return nil
}

// DeleteBucketWebsite removes the website configuration for a bucket.
func (b *Backend) DeleteBucketWebsite(bucketName string) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	bucket, exists := b.buckets[bucketName]
	if !exists {
		return ErrBucketNotFound
	}

	bucket.WebsiteConfiguration = nil
	return nil
}

// GetPublicAccessBlock returns the public access block configuration for a bucket.
func (b *Backend) GetPublicAccessBlock(bucketName string) (*PublicAccessBlockConfiguration, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	bucket, exists := b.buckets[bucketName]
	if !exists {
		return nil, ErrBucketNotFound
	}

	if bucket.PublicAccessBlock == nil {
		return nil, ErrNoSuchPublicAccessBlockConfiguration
	}

	return snapshot(bucket.PublicAccessBlock), nil
}

// PutPublicAccessBlock sets the public access block configuration for a bucket.
func (b *Backend) PutPublicAccessBlock(
	bucketName string,
	config *PublicAccessBlockConfiguration,
) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	bucket, exists := b.buckets[bucketName]
	if !exists {
		return ErrBucketNotFound
	}

	bucket.PublicAccessBlock = snapshot(config)
	return nil
}

// DeletePublicAccessBlock removes the public access block configuration for a bucket.
func (b *Backend) DeletePublicAccessBlock(bucketName string) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	bucket, exists := b.buckets[bucketName]
	if !exists {
		return ErrBucketNotFound
	}

	bucket.PublicAccessBlock = nil
	return nil
}

// RecordBucketConfigurationWrite updates the regional ListBuckets date.
// The global (us-east-1) view always reports the original creation time.
func (b *Backend) RecordBucketConfigurationWrite(name string, now time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if bucket := b.buckets[name]; bucket != nil && now.After(bucket.CreationDate) &&
		now.After(bucket.ConfigurationModified) {
		bucket.ConfigurationModified = now
	}
}

// ObjectACLTarget retrieves only the metadata needed to identify an ACL
// version or delete marker, without copying the underlying object payload.
func (b *Backend) ObjectACLTarget(bucket, key, id string) (*Object, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	obj, err := b.objectVersionLocked(bucket, key, id)
	if err != nil {
		return nil, err
	}
	return &Object{
		VersionId:      obj.VersionId,
		IsDeleteMarker: obj.IsDeleteMarker,
		LastModified:   obj.LastModified,
	}, nil
}

// DeleteStackBucket atomically checks the resource identity. Removing a stack
// must never delete an independently recreated bucket with the same name.
func (b *Backend) DeleteStackBucket(name, owner string, created time.Time) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	bucket := b.buckets[name]
	if bucket == nil || bucket.OwnerAccessKey != owner || !bucket.CreationDate.Equal(created) {
		return nil
	}
	return b.deleteBucketLocked(name)
}
