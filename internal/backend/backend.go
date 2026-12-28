package backend

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"log"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

// IAMUser represents an IAM user managed by minis3.
type IAMUser struct {
	UserName   string
	Path       string
	UserID     string
	Arn        string
	CreateDate time.Time
}

// IAMAccessKey represents an access key created for an IAM user.
type IAMAccessKey struct {
	UserName        string
	AccessKeyId     string
	SecretAccessKey string
	Status          string
	CreateDate      time.Time
}

// Backend holds the state of the S3 world.
type Backend struct {
	accessPoints map[string]AccessPoint
	destinations map[string]*destination
	sequence     uint64
	KMS          KMSRegistry
	mu           sync.RWMutex
	buckets      map[string]*Bucket
	uploads      map[string]*MultipartUpload // key: uploadId
	// uploadSeq orders generated upload IDs (see generateUploadIdLocked).
	uploadSeq uint64
	// completedUploads remembers recently completed uploads so a repeated
	// CompleteMultipartUpload for the same upload ID can succeed
	// idempotently, as on AWS. key: uploadId
	completedUploads map[string]*completedUpload
	renames          map[string]map[string]renameRecord

	managedTables map[string]*ManagedTableBucket

	// IAM state
	iamRoles        map[string]*IAMRole
	roleSessions    map[string]RoleSession
	iamUsers        map[string]*IAMUser          // key: userName
	iamAccessKeys   map[string]*IAMAccessKey     // key: accessKeyId
	iamKeysByUser   map[string][]string          // userName -> []accessKeyId
	iamUserPolicies map[string]map[string]string // userName -> policyName -> document
}

// Bucket represents an S3 bucket containing objects and metadata
type Bucket struct {
	ConfigurationModified   time.Time // Last bucket-level configuration write, for regional listings.
	Notifications           []Notification
	NotificationDocument    string
	Replication             *ReplicationPlan
	Metadata                *BucketMetadata
	DirectoryARN            string // Immutable regional resource name for S3 Express policy evaluation
	DirectoryKeyARN         string // The only customer managed key permitted for this bucket lifetime
	DirectoryZone           string // S3 Express Availability Zone ID, empty for general purpose buckets
	ABACEnabled             bool
	DefaultStorageClass     string
	Configurations          map[string]map[string]string // Validated XML by subresource and configuration ID
	Name                    string
	CreationDate            time.Time
	OwnerAccessKey          string           // Access key of the bucket creator
	VersioningStatus        VersioningStatus // Versioning state (Unset, Enabled, Suspended)
	MFADelete               MFADeleteStatus  // MFA Delete configuration
	Objects                 map[string]*ObjectVersions
	Location                string            // Region location constraint (empty = us-east-1)
	Tags                    map[string]string // Bucket tags
	Policy                  string            // Bucket policy (JSON)
	PolicyDenySelfAccess    bool              // true when policy was set with ConfirmRemoveSelfBucketAccess
	ACL                     *AccessControlPolicy
	ObjectOwnership         string // BucketOwnerEnforced, BucketOwnerPreferred, ObjectWriter
	RequestPaymentPayer     string // BucketOwner or Requester
	LoggingConfiguration    *BucketLoggingStatus
	LoggingConfigModifiedAt time.Time
	LoggingObjectKey        string
	LoggingLastEventAt      time.Time
	ObjectLockEnabled       bool                               // Whether object lock is enabled
	ObjectLockConfiguration *ObjectLockConfiguration           // Default object lock configuration
	LifecycleConfiguration  *LifecycleConfiguration            // Lifecycle rules
	EncryptionConfiguration *ServerSideEncryptionConfiguration // Default encryption settings
	CORSConfiguration       *CORSConfiguration                 // CORS rules
	WebsiteConfiguration    *WebsiteConfiguration              // Static website hosting settings
	PublicAccessBlock       *PublicAccessBlockConfiguration    // Public access block settings
}

// ObjectVersions holds all versions of an object.
type ObjectVersions struct {
	Versions []*Object // Most recent first (descending order by time)
}

// Object represents an S3 object with its metadata and content
type Object struct {
	AppendParts       int
	ReplicationStatus string
	Replicas          []string
	KMSSettings
	Annotations       map[string]Annotation
	Key               string
	VersionId         string // "null" for unversioned, generated ID for versioned
	IsLatest          bool
	IsDeleteMarker    bool
	LastModified      time.Time
	ETag              string
	Size              int64
	ContentType       string
	segments          [][]byte // immutable, used instead of Data for segmented bodies
	Data              []byte   // nil for DeleteMarker
	ChecksumAlgorithm string   // S3 checksum algorithm
	ChecksumType      string   // FULL_OBJECT or COMPOSITE
	ChecksumCRC32     string
	ChecksumCRC32C    string
	ChecksumCRC64NVME string
	ChecksumSHA1      string
	ChecksumMD5       string
	ChecksumXXHASH3   string
	ChecksumXXHASH64  string
	ChecksumXXHASH128 string
	ChecksumSHA512    string
	ChecksumSHA256    string
	Owner             *Owner
	ACL               *AccessControlPolicy
	Tags              map[string]string // Object tags
	// Metadata fields
	Metadata           map[string]string // x-amz-meta-* custom metadata
	CacheControl       string            // Cache-Control header
	Expires            string            // Expires header
	ContentEncoding    string            // Content-Encoding header
	ContentLanguage    string            // Content-Language header
	ContentDisposition string            // Content-Disposition header
	// Object Lock fields
	RetentionMode   string     // GOVERNANCE or COMPLIANCE
	RetainUntilDate *time.Time // Retention until date
	EventHold       EventHold  // Rolling event hold
	LegalHoldStatus string     // ON or OFF
	// Storage class
	StorageClass string // e.g., STANDARD, REDUCED_REDUNDANCY, etc.
	// Server-Side Encryption fields
	ServerSideEncryption string // AES256, aws:kms, etc.
	SSEKMSKeyId          string // KMS key ID (only for aws:kms)
	SSECustomerAlgorithm string // AES256 (for SSE-C)
	SSECustomerKeyMD5    string // MD5 of customer-provided key (for SSE-C)
	// Website redirect
	WebsiteRedirectLocation string // x-amz-website-redirect-location
	// Restore (GLACIER) fields
	RestoreReadyAt      time.Time
	RestoreDays         int
	RestoreTier         string
	RestoreOngoing      bool       // true while restore is in progress
	RestoreExpiryDate   *time.Time // when the restored copy expires
	CloudTransitionedAt *time.Time
	// Multipart part info (populated after CompleteMultipartUpload)
	Parts        []ObjectPart
	SparseUpload bool // GetPart requires consecutive numbers in the original completion request.
}

// ObjectPart represents a part of a multipart upload object.
type ObjectPart struct {
	PartNumber int
	Size       int64
	ETag       string
	// Part-level checksums for multipart objects.
	ChecksumCRC32     string
	ChecksumCRC32C    string
	ChecksumCRC64NVME string
	ChecksumSHA1      string
	ChecksumMD5       string
	ChecksumXXHASH3   string
	ChecksumXXHASH64  string
	ChecksumXXHASH128 string
	ChecksumSHA512    string
	ChecksumSHA256    string
}

// PutObjectOptions contains options for PutObject operation.
type PutObjectOptions struct {
	WriteOffset          *int64
	IfMatch, IfNoneMatch string
	ACL                  *AccessControlPolicy
	KMSSettings
	ContentTypeSet          bool
	ContentType             string
	Metadata                map[string]string
	Owner                   *Owner
	CacheControl            string
	Expires                 string
	ContentEncoding         string
	ContentLanguage         string
	ContentDisposition      string
	Tags                    map[string]string // Inline tags from x-amz-tagging header
	RetentionMode           string            // Object Lock retention mode (GOVERNANCE or COMPLIANCE)
	RetainUntilDate         *time.Time        // Object Lock retain until date
	EventHold               EventHold         // Rolling event hold
	LegalHoldStatus         string            // Object Lock legal hold (ON or OFF)
	StorageClass            string            // Storage class (e.g., STANDARD)
	ServerSideEncryption    string            // Server-side encryption algorithm
	SSEKMSKeyId             string            // KMS key ID for SSE-KMS
	SSECustomerAlgorithm    string            // AES256 (for SSE-C)
	SSECustomerKeyMD5       string            // MD5 of customer-provided key (for SSE-C)
	WebsiteRedirectLocation string            // x-amz-website-redirect-location
	ChecksumAlgorithm       string            // S3 checksum algorithm
	ChecksumCRC32           string            // Client-provided CRC32 checksum
	ChecksumCRC32C          string            // Client-provided CRC32C checksum
	ChecksumCRC64NVME       string            // Client-provided CRC64NVME checksum
	ChecksumSHA1            string            // Client-provided SHA1 checksum
	ChecksumMD5             string            // Client-provided MD5 checksum
	ChecksumXXHASH3         string            // Client-provided XXHASH3 checksum
	ChecksumXXHASH64        string            // Client-provided XXHASH64 checksum
	ChecksumXXHASH128       string            // Client-provided XXHASH128 checksum
	ChecksumSHA512          string            // Client-provided SHA512 checksum
	ChecksumSHA256          string            // Client-provided SHA256 checksum
}

var (
	ErrBucketNotFound            = errors.New("bucket not found")
	ErrBucketNotEmpty            = errors.New("bucket not empty")
	ErrBucketAlreadyExists       = errors.New("bucket already exists")
	ErrBucketAlreadyOwnedByYou   = errors.New("bucket already owned by you")
	ErrInvalidBucketName         = errors.New("invalid bucket name")
	ErrObjectNotFound            = errors.New("object not found")
	ErrSourceBucketNotFound      = errors.New("source bucket not found")
	ErrDestinationBucketNotFound = errors.New("destination bucket not found")
	ErrSourceObjectNotFound      = errors.New("source object not found")
	ErrVersionNotFound           = errors.New("version not found")
	ErrMethodNotAllowed          = errors.New("method not allowed")
	ErrCopySourceDeleteMarker    = errors.New(
		"the source of a copy request may not specifically refer to a delete marker by version id",
	)
	ErrMFADeleteRequired       = errors.New("MFA delete required")
	ErrNoSuchTagSet            = errors.New("the TagSet does not exist")
	ErrNoSuchBucketPolicy      = errors.New("the bucket policy does not exist")
	ErrMalformedPolicy         = errors.New("malformed policy document")
	ErrMalformedPolicyDocument = errors.New("malformed IAM policy document")
	ErrInvalidRequest          = errors.New("invalid request")
	ErrNoSuchUpload            = errors.New("the specified upload does not exist")
	ErrInvalidPart             = errors.New(
		"one or more of the specified parts could not be found",
	)
	ErrInvalidPartOrder = errors.New("the list of parts was not in ascending order")
	ErrEntityTooSmall   = errors.New(
		"your proposed upload is smaller than the minimum allowed object size",
	)
	ErrObjectLockNotEnabled = errors.New(
		"object lock is not enabled for this bucket",
	)
	ErrNoSuchObjectLockConfig = errors.New(
		"the object lock configuration does not exist",
	)
	ErrObjectLocked            = errors.New("object is locked")
	ErrInvalidObjectLockConfig = errors.New(
		"invalid object lock configuration",
	)
	ErrInvalidRetentionPeriod = errors.New(
		"the retention period must be extended, not shortened",
	)
	ErrInvalidRange = errors.New(
		"the requested range is not satisfiable",
	)
	ErrNoSuchLifecycleConfiguration = errors.New(
		"the lifecycle configuration does not exist",
	)
	ErrDirectoryKeyChange = errors.New(
		"cannot replace a directory bucket KMS key",
	)
	ErrServerSideEncryptionConfigurationNotFound = errors.New(
		"the server side encryption configuration was not found",
	)
	ErrNoSuchCORSConfiguration = errors.New(
		"the CORS configuration does not exist",
	)
	ErrNoSuchWebsiteConfiguration = errors.New(
		"the website configuration does not exist",
	)
	ErrNoSuchPublicAccessBlockConfiguration = errors.New(
		"the public access block configuration was not found",
	)
	ErrOwnershipControlsNotFound = errors.New(
		"the ownership controls were not found",
	)
	ErrAccessControlListNotSupported = errors.New(
		"the bucket does not allow ACLs",
	)
	ErrInvalidBucketAclWithObjectOwnership = errors.New(
		"bucket acl is incompatible with object ownership",
	)
	ErrPreconditionFailed = errors.New("precondition failed")
	ErrInvalidWriteOffset = errors.New("invalid write offset")
	ErrEncryptionMismatch = errors.New("encryption type mismatch")
	ErrTooManyParts       = errors.New("too many parts")
	ErrBadDigest          = errors.New(
		"the content-md5 you specified did not match what we received",
	)
	ErrInvalidObjectState = errors.New(
		"the operation is not valid for the object's storage class",
	)
	ErrRestoreAlreadyInProgress = errors.New(
		"object restore is already in progress",
	)
)

func New() *Backend {
	return &Backend{
		buckets:          make(map[string]*Bucket),
		uploads:          make(map[string]*MultipartUpload),
		completedUploads: make(map[string]*completedUpload),
		managedTables:    make(map[string]*ManagedTableBucket),
		iamRoles:         make(map[string]*IAMRole),
		roleSessions:     make(map[string]RoleSession),
		iamUsers:         make(map[string]*IAMUser),
		iamAccessKeys:    make(map[string]*IAMAccessKey),
		iamKeysByUser:    make(map[string][]string),
		iamUserPolicies:  make(map[string]map[string]string),
	}
}

// --- IAM user management ---

var (
	ErrIAMUserAlreadyExists = errors.New("IAM user already exists")
	ErrIAMUserNotFound      = errors.New("IAM user not found")
	ErrIAMAccessKeyNotFound = errors.New("IAM access key not found")
	ErrIAMPolicyNotFound    = errors.New("IAM policy not found")
)

func generateRandomID(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// CreateIAMUser creates a new IAM user.
func (b *Backend) CreateIAMUser(userName, path string) (*IAMUser, error) {
	return b.CreateIAMUserInAccount(iamAccountID, userName, path)
}

// CreateIAMUserInAccount associates API-created users with their signing account.
func (b *Backend) CreateIAMUserInAccount(account, userName, path string) (*IAMUser, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if _, exists := b.iamUsers[userName]; exists {
		return nil, ErrIAMUserAlreadyExists
	}

	userID := "AIDA" + rand.Text()[:17]
	arn := fmt.Sprintf("arn:aws:iam::%s:user%s%s", account, path, userName)

	user := &IAMUser{
		UserName:   userName,
		Path:       path,
		UserID:     userID,
		Arn:        arn,
		CreateDate: time.Now().UTC(),
	}
	b.iamUsers[userName] = user

	return snapshot(user), nil
}

// CreateIAMAccessKey creates a new access key pair for an IAM user.
func (b *Backend) CreateIAMAccessKey(userName string) (*IAMAccessKey, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if _, exists := b.iamUsers[userName]; !exists {
		return nil, ErrIAMUserNotFound
	}

	accessKeyID := "AKIA" + strings.ToUpper(generateRandomID(8))
	secretKey := generateRandomID(20)

	key := &IAMAccessKey{
		UserName:        userName,
		AccessKeyId:     accessKeyID,
		SecretAccessKey: secretKey,
		Status:          "Active",
		CreateDate:      time.Now().UTC(),
	}
	b.iamAccessKeys[accessKeyID] = key
	b.iamKeysByUser[userName] = append(b.iamKeysByUser[userName], accessKeyID)

	return snapshot(key), nil
}

// UpdateIAMAccessKey keeps an inactive key available for listing and reactivation.
func (b *Backend) UpdateIAMAccessKey(account, userName, id, status string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	key := b.iamAccessKeys[id]
	user := b.iamUsers[userName]
	if key == nil || key.UserName != userName || user == nil ||
		!strings.HasPrefix(user.Arn, "arn:aws:iam::"+account+":user/") {
		return ErrIAMAccessKeyNotFound
	}
	if status != "Active" && status != "Inactive" {
		return ErrInvalidRequest
	}
	key.Status = status
	return nil
}

// DeleteIAMAccessKey deletes an access key.
func (b *Backend) DeleteIAMAccessKey(userName, accessKeyID string) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	// The key must belong to the named user (IAM returns NoSuchEntity
	// otherwise), so one user cannot delete another user's key.
	key, exists := b.iamAccessKeys[accessKeyID]
	if !exists || key.UserName != userName {
		return ErrIAMAccessKeyNotFound
	}
	delete(b.iamAccessKeys, accessKeyID)

	keys := b.iamKeysByUser[userName]
	for i, k := range keys {
		if k == accessKeyID {
			b.iamKeysByUser[userName] = append(keys[:i], keys[i+1:]...)
			break
		}
	}

	return nil
}

// DeleteIAMUser deletes an IAM user.
func (b *Backend) DeleteIAMUser(userName string) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	if _, exists := b.iamUsers[userName]; !exists {
		return ErrIAMUserNotFound
	}

	// Clean up associated access keys
	for _, kid := range b.iamKeysByUser[userName] {
		delete(b.iamAccessKeys, kid)
	}
	delete(b.iamKeysByUser, userName)
	delete(b.iamUserPolicies, userName)
	delete(b.iamUsers, userName)

	return nil
}

// iamPolicyUser returns the IAM user for user-policy operations,
// materializing well-known identities addressed by canonical ID. S3 test
// suites address static identities (e.g. the alt user) by canonical ID the
// way RGW addresses users by UID. Unknown identities yield
// ErrIAMUserNotFound. Callers must hold b.mu for writing.
func (b *Backend) iamPolicyUser(userName string) (*IAMUser, error) {
	if user, exists := b.iamUsers[userName]; exists {
		return user, nil
	}
	owner := OwnerForCanonicalID(userName)
	if owner == nil {
		return nil, ErrIAMUserNotFound
	}
	user := &IAMUser{
		UserName:   userName,
		Path:       "/",
		UserID:     owner.ID,
		Arn:        fmt.Sprintf("arn:aws:iam::123456789012:user/%s", owner.DisplayName),
		CreateDate: time.Now().UTC(),
	}
	b.iamUsers[userName] = user
	return user, nil
}

// PutIAMUserPolicy stores an inline policy for an IAM user, overwriting any
// policy with the same name.
func (b *Backend) PutIAMUserPolicy(userName, policyName, document string) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	if _, err := b.iamPolicyUser(userName); err != nil {
		return err
	}

	policies, exists := b.iamUserPolicies[userName]
	if !exists {
		policies = make(map[string]string)
		b.iamUserPolicies[userName] = policies
	}
	policies[policyName] = document
	return nil
}

// GetIAMUserPolicy returns a stored inline policy for an IAM user.
func (b *Backend) GetIAMUserPolicy(userName, policyName string) (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if _, err := b.iamPolicyUser(userName); err != nil {
		return "", err
	}
	document, exists := b.iamUserPolicies[userName][policyName]
	if !exists {
		return "", ErrIAMPolicyNotFound
	}
	return document, nil
}

// DeleteIAMUserPolicy removes an inline policy from an IAM user.
func (b *Backend) DeleteIAMUserPolicy(userName, policyName string) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	if _, err := b.iamPolicyUser(userName); err != nil {
		return err
	}
	if _, exists := b.iamUserPolicies[userName][policyName]; !exists {
		return ErrIAMPolicyNotFound
	}
	delete(b.iamUserPolicies[userName], policyName)
	return nil
}

// ListIAMUserPolicies returns the names of stored inline policies for an IAM user.
func (b *Backend) ListIAMUserPolicies(userName string) ([]string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if _, err := b.iamPolicyUser(userName); err != nil {
		return nil, err
	}
	names := make([]string, 0, len(b.iamUserPolicies[userName]))
	for name := range b.iamUserPolicies[userName] {
		names = append(names, name)
	}
	sort.Strings(names)
	return names, nil
}

// ListIAMUsers returns IAM users optionally filtered by path prefix.
func (b *Backend) ListIAMUsers(pathPrefix string) []*IAMUser {
	b.mu.RLock()
	defer b.mu.RUnlock()

	var users []*IAMUser
	for _, u := range b.iamUsers {
		if pathPrefix == "" || strings.HasPrefix(u.Path, pathPrefix) {
			users = append(users, u)
		}
	}
	return snapshot(users)
}

// ListIAMAccessKeys returns access keys for a user.
func (b *Backend) ListIAMAccessKeys(userName string) []*IAMAccessKey {
	b.mu.RLock()
	defer b.mu.RUnlock()

	var keys []*IAMAccessKey
	for _, kid := range b.iamKeysByUser[userName] {
		if k, ok := b.iamAccessKeys[kid]; ok {
			keys = append(keys, k)
		}
	}
	return snapshot(keys)
}

// LookupCredential looks up a secret key for an access key,
// checking both static (DefaultCredentials-equivalent) and dynamic IAM credentials.
func (b *Backend) LookupCredential(accessKey string) (string, bool) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	if k, ok := b.iamAccessKeys[accessKey]; ok && k.Status == "Active" {
		return k.SecretAccessKey, true
	}
	return "", false
}

// PrincipalForAccessKey returns the policy identity for an access key,
// resolving keys of IAM users created through the IAM API to those users.
func (b *Backend) PrincipalForAccessKey(accessKey string) *PolicyPrincipal {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.principalForAccessKeyLocked(accessKey)
}

func (b *Backend) principalForAccessKeyLocked(accessKey string) *PolicyPrincipal {
	if s, ok := b.roleSessions[accessKey]; ok && time.Now().Before(s.Expiration) {
		return &PolicyPrincipal{
			AccessKey:   accessKey,
			AccountID:   s.Account,
			ARN:         s.RoleARN,
			CanonicalID: OwnerForAccessKey(accessKey).ID,
		}
	}
	if k, ok := b.iamAccessKeys[accessKey]; ok {
		if user, ok := b.iamUsers[k.UserName]; ok {
			return PrincipalForIAMUser(user, accessKey)
		}
	}
	return PrincipalForAccessKey(accessKey)
}

func WriteError(w http.ResponseWriter, code int, s3Code, message string) {
	writeError(w, code, s3Code, message, xml.Marshal, log.Fatalf)
}

// writeError is WriteError with its marshaller and fatal logger passed in,
// so a test can make marshalling fail.
func writeError(
	w http.ResponseWriter,
	code int,
	s3Code, message string,
	xmlMarshal func(any) ([]byte, error),
	logFatalf func(string, ...any),
) {
	writeErrorResponse(
		w,
		code,
		ErrorResponse{Code: s3Code, Message: message},
		xmlMarshal,
		logFatalf,
	)
}

func WriteInvalidArgument(w http.ResponseWriter, name string, value *string, message string) {
	writeErrorResponse(
		w,
		http.StatusBadRequest,
		ErrorResponse{
			Code:          "InvalidArgument",
			Message:       message,
			ArgumentName:  name,
			ArgumentValue: value,
		},
		xml.Marshal,
		log.Fatalf,
	)
}

func writeErrorResponse(
	w http.ResponseWriter,
	code int,
	resp ErrorResponse,
	xmlMarshal func(any) ([]byte, error),
	logFatalf func(string, ...any),
) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(code)
	resp.RequestID = w.Header().Get("x-amz-request-id")
	resp.HostId = w.Header().Get("x-amz-id-2")
	switch resp.Code {
	case "NoSuchCORSConfiguration":
		resp.Message = "The CORS configuration does not exist"
	case "NoSuchWebsiteConfiguration":
		resp.Message = "The specified bucket does not have a website configuration"
	case "NoSuchTagSet":
		resp.Message = "The TagSet does not exist"
	case "NoSuchPublicAccessBlockConfiguration":
		resp.Message = "The public access block configuration was not found"
	case "NoSuchBucket":
		resp.Message = "The specified bucket does not exist"
	case "NoSuchKey":
		resp.Message = "The specified key does not exist."
	case "InvalidBucketName":
		resp.Message = "The specified bucket is not valid."
	case "MalformedXML":
		resp.Message = "The XML you provided was not well-formed or did not validate against our published schema"
	case "PreconditionFailed":
		resp.Message = "At least one of the pre-conditions you specified did not hold"
	case "NoSuchBucketPolicy":
		resp.Message = "The bucket policy does not exist"
	case "NoSuchLifecycleConfiguration":
		resp.Message = "The lifecycle configuration does not exist"
	case "InvalidStorageClass":
		resp.Message = "The storage class you specified is not valid"
	case "NoSuchUpload":
		resp.Message = "The specified upload does not exist. The upload ID may be invalid, or the upload may have been aborted or completed."
	}
	if details, ok := w.(interface{ PopulateError(*ErrorResponse) }); ok {
		details.PopulateError(&resp)
	}
	output, err := xmlMarshal(resp)
	if err != nil {
		logFatalf("Failed to marshal XML error response: %v", err)
		return
	}
	// Ignore write errors as we cannot recover from them here.
	_, _ = w.Write([]byte(xml.Header))
	_, _ = w.Write(output)
}

// WriteDetailedError includes operation-specific fields in the S3 error document.
func WriteDetailedError(w http.ResponseWriter, status int, resp ErrorResponse) {
	writeErrorResponse(w, status, resp, xml.Marshal, log.Fatalf)
}

// NewUUID returns a random version 4 identifier for AWS resources.
func NewUUID() string {
	var id [16]byte
	_, _ = rand.Read(id[:])
	id[6] = id[6]&0x0f | 0x40
	id[8] = id[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", id[:4], id[4:6], id[6:8], id[8:10], id[10:])
}
