package backend

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"hash/crc64"
	"maps"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/cespare/xxhash/v2"
	"github.com/zeebo/xxh3"
)

// Inverted NVME polynomial value used by Go's crc64 implementation.
const crc64NVME = 0x9a6c9329ac4bc9b5

// isObjectLocked checks whether an object is locked and cannot be deleted.
func isObjectLocked(obj *Object, bypassGovernance bool) bool {
	if obj.LegalHoldStatus == LegalHoldStatusOn || obj.EventHold.Status == "ON" {
		return true
	}
	if obj.RetainUntilDate != nil && obj.RetainUntilDate.After(time.Now().UTC()) {
		if obj.RetentionMode == RetentionModeCompliance {
			return true
		}
		if obj.RetentionMode == RetentionModeGovernance && !bypassGovernance {
			return true
		}
	}
	return false
}

// getLatestVersion returns the latest non-DeleteMarker version of an object.
// Returns nil if no such version exists.
func (ov *ObjectVersions) getLatestVersion() *Object {
	for _, v := range ov.Versions {
		if !v.IsDeleteMarker {
			return v
		}
	}
	return nil
}

// getCurrentVisibleVersion returns the current version only when it is not a delete marker.
// This is used by list APIs where a current delete marker should hide the key.
func (ov *ObjectVersions) getCurrentVisibleVersion() *Object {
	if ov == nil || len(ov.Versions) == 0 {
		return nil
	}
	if ov.Versions[0].IsDeleteMarker {
		return nil
	}
	return ov.Versions[0]
}

// addVersionToObject adds a new version to an object's version list.
// This handles versioning-enabled buckets (prepend new version) and
// unset/suspended buckets (replace null version).
// Caller must hold the lock.
func addVersionToObject(bucket *Bucket, key string, obj *Object) {
	// Get or create ObjectVersions
	versions, exists := bucket.Objects[key]
	if !exists {
		versions = &ObjectVersions{}
		bucket.Objects[key] = versions
	}

	// Update IsLatest for all existing versions
	for _, v := range versions.Versions {
		v.IsLatest = false
	}

	if bucket.VersioningStatus == VersioningEnabled {
		// Versioning enabled: prepend new version
		versions.Versions = append([]*Object{obj}, versions.Versions...)
	} else {
		// Unset or Suspended: replace null version or add if none exists
		newVersions := make([]*Object, 0, len(versions.Versions))
		for _, v := range versions.Versions {
			if v.VersionId != NullVersionId {
				newVersions = append(newVersions, v)
			}
		}
		// Prepend new null version
		versions.Versions = append([]*Object{obj}, newVersions...)
	}
}

func checksumCRC64NVMEBase64(data []byte) string {
	table := crc64.MakeTable(crc64NVME)
	sum := crc64.Checksum(data, table)
	buf := []byte{
		byte(sum >> 56), byte(sum >> 48), byte(sum >> 40), byte(sum >> 32),
		byte(sum >> 24), byte(sum >> 16), byte(sum >> 8), byte(sum),
	}
	return base64.StdEncoding.EncodeToString(buf)
}

func checksumForAlgorithm(algorithm string, data []byte) (string, bool) {
	switch strings.ToUpper(strings.TrimSpace(algorithm)) {
	case "CRC32":
		h := crc32.NewIEEE()
		_, _ = h.Write(data)
		return base64.StdEncoding.EncodeToString(h.Sum(nil)), true
	case "CRC32C":
		h := crc32.New(crc32.MakeTable(crc32.Castagnoli))
		_, _ = h.Write(data)
		return base64.StdEncoding.EncodeToString(h.Sum(nil)), true
	case "CRC64NVME":
		return checksumCRC64NVMEBase64(data), true
	case "SHA1":
		sum := sha1.Sum(data)
		return base64.StdEncoding.EncodeToString(sum[:]), true
	case "MD5":
		sum := md5.Sum(data)
		return base64.StdEncoding.EncodeToString(sum[:]), true
	case "XXHASH64":
		return base64.StdEncoding.EncodeToString(
			binary.BigEndian.AppendUint64(nil, xxhash.Sum64(data)),
		), true
	case "XXHASH3":
		return base64.StdEncoding.EncodeToString(
			binary.BigEndian.AppendUint64(nil, xxh3.Hash(data)),
		), true
	case "XXHASH128":
		sum := xxh3.Hash128(data).Bytes()
		return base64.StdEncoding.EncodeToString(sum[:]), true
	case "SHA512":
		sum := sha512.Sum512(data)
		return base64.StdEncoding.EncodeToString(sum[:]), true
	case "SHA256":
		sum := sha256.Sum256(data)
		return base64.StdEncoding.EncodeToString(sum[:]), true
	default:
		return "", false
	}
}

// ComputeChecksumBase64 computes a base64 checksum value for a supported algorithm.
// It returns false when the algorithm is unsupported.
func ComputeChecksumBase64(algorithm string, data []byte) (string, bool) {
	return checksumForAlgorithm(algorithm, data)
}

func providedChecksumForPut(algorithm string, opts PutObjectOptions) string {
	switch strings.ToUpper(strings.TrimSpace(algorithm)) {
	case "CRC32":
		return opts.ChecksumCRC32
	case "CRC32C":
		return opts.ChecksumCRC32C
	case "CRC64NVME":
		return opts.ChecksumCRC64NVME
	case "SHA1":
		return opts.ChecksumSHA1
	case "MD5":
		return opts.ChecksumMD5
	case "XXHASH3":
		return opts.ChecksumXXHASH3
	case "XXHASH64":
		return opts.ChecksumXXHASH64
	case "XXHASH128":
		return opts.ChecksumXXHASH128
	case "SHA512":
		return opts.ChecksumSHA512
	case "SHA256":
		return opts.ChecksumSHA256
	default:
		return ""
	}
}

// createDeleteMarkerUnlocked creates a delete marker based on the bucket's versioning status.
// Returns the result of the delete operation.
// Caller must hold the lock.
func createDeleteMarkerUnlocked(bucket *Bucket, key string) *DeleteObjectVersionResult {
	versions, exists := bucket.Objects[key]

	switch bucket.VersioningStatus {
	case VersioningEnabled:
		// Create DeleteMarker
		if !exists {
			versions = &ObjectVersions{}
			bucket.Objects[key] = versions
		}

		// Update IsLatest for existing versions
		for _, v := range versions.Versions {
			v.IsLatest = false
		}

		deleteMarker := &Object{
			Key:            key,
			VersionId:      GenerateVersionId(),
			IsLatest:       true,
			IsDeleteMarker: true,
			LastModified:   time.Now().UTC(),
		}
		versions.Versions = append([]*Object{deleteMarker}, versions.Versions...)

		return &DeleteObjectVersionResult{
			VersionId:      deleteMarker.VersionId,
			IsDeleteMarker: true,
			DeletedObject:  deleteMarker,
		}

	case VersioningSuspended:
		// Delete null version if exists, create null DeleteMarker
		if !exists {
			versions = &ObjectVersions{}
			bucket.Objects[key] = versions
		}

		// Remove existing null version
		var deletedObj *Object
		newVersions := make([]*Object, 0, len(versions.Versions))
		for _, v := range versions.Versions {
			if v.VersionId == NullVersionId {
				deletedObj = v
			} else {
				v.IsLatest = false
				newVersions = append(newVersions, v)
			}
		}

		// Create null DeleteMarker
		deleteMarker := &Object{
			Key:            key,
			VersionId:      NullVersionId,
			IsLatest:       true,
			IsDeleteMarker: true,
			LastModified:   time.Now().UTC(),
		}
		versions.Versions = append([]*Object{deleteMarker}, newVersions...)

		result := &DeleteObjectVersionResult{
			VersionId:      NullVersionId,
			IsDeleteMarker: true,
			DeletedObject:  deleteMarker,
		}
		if deletedObj != nil {
			result.DeletedObject = deletedObj
		}
		return result

	default:
		// VersioningUnset: physically delete
		if exists {
			delete(bucket.Objects, key)
		}
		return &DeleteObjectVersionResult{}
	}
}

func (obj *Object) finalizeEncryption(bucket *Bucket) {
	obj.applyEncryptionRule(bucket)
	if obj.SSEKMSKeyId != "" {
		// KMS ETags are opaque, not a digest of the plaintext.
		obj.ETag = `"` + generateRandomID(16) + `"`
	}
}

func (obj *Object) applyEncryptionRule(bucket *Bucket) {
	if obj.ServerSideEncryption != "" || obj.SSECustomerAlgorithm != "" {
		return
	}
	obj.ServerSideEncryption = "AES256"
	if config := bucket.EncryptionConfiguration; config != nil && len(config.Rules) > 0 {
		if rule := config.Rules[0].ApplyServerSideEncryptionByDefault; rule != nil {
			obj.ServerSideEncryption = rule.SSEAlgorithm
			obj.SSEKMSKeyId = rule.KMSMasterKeyID
		}
	}
}

// setFullChecksum populates a new single-part object with its stored checksum.
func (obj *Object) setFullChecksum(algorithm string) string {
	algorithm = strings.ToUpper(strings.TrimSpace(algorithm))
	if algorithm == "" {
		algorithm = "CRC64NVME"
	}
	value, ok := checksumForAlgorithm(algorithm, obj.Data)
	if !ok {
		return ""
	}
	obj.ChecksumAlgorithm = algorithm
	obj.ChecksumType = "FULL_OBJECT"
	switch algorithm {
	case "CRC32":
		obj.ChecksumCRC32 = value
	case "CRC32C":
		obj.ChecksumCRC32C = value
	case "CRC64NVME":
		obj.ChecksumCRC64NVME = value
	case "SHA1":
		obj.ChecksumSHA1 = value
	case "MD5":
		obj.ChecksumMD5 = value
	case "XXHASH3":
		obj.ChecksumXXHASH3 = value
	case "XXHASH64":
		obj.ChecksumXXHASH64 = value
	case "XXHASH128":
		obj.ChecksumXXHASH128 = value
	case "SHA512":
		obj.ChecksumSHA512 = value
	case "SHA256":
		obj.ChecksumSHA256 = value
	}
	return value
}

// PutObject stores an object in a bucket.
// Returns the created object with its version ID.
func (b *Backend) PutObject(
	bucketName, key string,
	data []byte,
	opts PutObjectOptions,
) (*Object, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	bucket, ok := b.buckets[bucketName]
	if !ok {
		return nil, ErrBucketNotFound
	}
	if err := checkWriteConditions(bucket, key, opts.IfMatch, opts.IfNoneMatch); err != nil {
		return nil, err
	}
	opts = snapshot(opts)

	md5Hash := md5.New()
	_, _ = md5Hash.Write(data)

	// Determine version ID based on versioning status
	var versionId string
	switch bucket.VersioningStatus {
	case VersioningEnabled:
		versionId = GenerateVersionId()
	default:
		// VersioningUnset or VersioningSuspended: use "null"
		versionId = NullVersionId
	}

	contentType := opts.ContentType
	if contentType == "" {
		contentType = "binary/octet-stream"
	}

	storageClass := bucket.storageClass(opts.StorageClass)
	owner := opts.Owner
	if owner == nil {
		owner = OwnerForAccessKey(bucket.OwnerAccessKey)
	}
	if strings.EqualFold(bucket.ObjectOwnership, ObjectOwnershipBucketOwnerEnforced) {
		owner = OwnerForAccessKey(bucket.OwnerAccessKey)
	}

	obj := &Object{
		Key:                     key,
		VersionId:               versionId,
		IsLatest:                true,
		IsDeleteMarker:          false,
		LastModified:            time.Now().UTC(),
		ETag:                    fmt.Sprintf("\"%x\"", md5Hash.Sum(nil)),
		Size:                    int64(len(data)),
		ContentType:             contentType,
		Data:                    data,
		ChecksumAlgorithm:       strings.ToUpper(strings.TrimSpace(opts.ChecksumAlgorithm)),
		Metadata:                opts.Metadata,
		Owner:                   owner,
		ACL:                     initialObjectACL(owner, opts.ACL),
		CacheControl:            opts.CacheControl,
		Expires:                 opts.Expires,
		ContentEncoding:         opts.ContentEncoding,
		ContentLanguage:         opts.ContentLanguage,
		ContentDisposition:      opts.ContentDisposition,
		Tags:                    opts.Tags,
		StorageClass:            storageClass,
		ServerSideEncryption:    opts.ServerSideEncryption,
		KMSSettings:             opts.KMSSettings,
		SSEKMSKeyId:             opts.SSEKMSKeyId,
		SSECustomerAlgorithm:    opts.SSECustomerAlgorithm,
		SSECustomerKeyMD5:       opts.SSECustomerKeyMD5,
		WebsiteRedirectLocation: opts.WebsiteRedirectLocation,
	}

	obj.finalizeEncryption(bucket)
	computed := obj.setFullChecksum(obj.ChecksumAlgorithm)
	if provided := providedChecksumForPut(
		obj.ChecksumAlgorithm,
		opts,
	); provided != "" &&
		provided != computed {
		return nil, ErrBadDigest
	}

	if opts.WriteOffset != nil {
		if err := obj.appendAtOffset(bucket, *opts.WriteOffset); err != nil {
			return nil, err
		}
	}
	if err := obj.applyWriteLock(
		bucket,
		opts.RetentionMode,
		opts.RetainUntilDate,
		opts.LegalHoldStatus,
		opts.EventHold,
	); err != nil {
		return nil, err
	}

	addVersionToObject(bucket, key, obj)
	b.replicateLocked(bucket, obj)
	b.notifyLocked(bucket, obj, "ObjectCreated:Put")

	return snapshot(obj), nil
}

// GetObject retrieves the latest version of an object from a bucket.
func (b *Backend) GetObject(bucketName, key string) (*Object, error) {
	return b.GetObjectVersion(bucketName, key, "")
}

// GetObjectVersion retrieves a specific version of an object.
// If versionId is empty, returns the latest version (which may be a DeleteMarker).
// Callers should check IsDeleteMarker and handle appropriately.
func (b *Backend) GetObjectVersion(bucketName, key, versionId string) (*Object, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	obj, err := b.objectVersionLocked(bucketName, key, versionId)
	if err != nil {
		return nil, err
	}
	out := snapshot(obj)
	if !out.RestoreReadyAt.IsZero() {
		now := time.Now()
		out.RestoreOngoing = out.RestoreReadyAt.After(now)
		if out.RestoreExpiryDate != nil && !out.RestoreExpiryDate.After(now) {
			out.RestoreExpiryDate = nil
		}
	}
	return out, nil
}

// objectVersionLocked returns the stored version, including delete markers.
// Callers must hold the backend lock and never return this pointer to clients.
func (b *Backend) objectVersionLocked(bucketName, key, versionId string) (*Object, error) {
	bucket, ok := b.buckets[bucketName]
	if !ok {
		return nil, ErrBucketNotFound
	}

	versions, ok := bucket.Objects[key]
	if !ok || len(versions.Versions) == 0 {
		if versionId != "" && versionId != NullVersionId {
			return nil, ErrVersionNotFound
		}
		return nil, ErrObjectNotFound
	}

	if versionId == "" {
		// Return the latest version (may be a DeleteMarker)
		// Caller should check IsDeleteMarker
		return versions.Versions[0], nil
	}

	// Find specific version
	for _, v := range versions.Versions {
		if v.VersionId == versionId {
			return v, nil
		}
	}

	return nil, ErrVersionNotFound
}

// DeletePreconditionTarget returns the object that DeleteObject (without a
// version ID) preconditions are evaluated against: the current version, or
// nil when the key does not exist or only delete markers remain, in which
// case the delete is idempotent and preconditions are ignored.
func (b *Backend) DeletePreconditionTarget(bucketName, key string) *Object {
	b.mu.RLock()
	defer b.mu.RUnlock()

	bucket, ok := b.buckets[bucketName]
	if !ok {
		return nil
	}
	return snapshot(deleteTarget(bucket.Objects[key], ""))
}

func deleteTarget(versions *ObjectVersions, id string) *Object {
	if versions == nil {
		return nil
	}
	if id == "" {
		if versions.getLatestVersion() == nil {
			return nil
		}
		return versions.Versions[0]
	}
	for _, v := range versions.Versions {
		if v.VersionId == id {
			return v
		}
	}
	return nil
}

// DeleteObjectResult contains the result of deleting an object or version.
type DeleteObjectVersionResult struct {
	VersionId      string
	IsDeleteMarker bool
	DeletedObject  *Object // The object that was deleted/created
}

// DeleteObject removes an object from a bucket.
// With versioning enabled, creates a DeleteMarker instead of deleting.
// Returns information about the deletion.
func (b *Backend) DeleteObject(
	bucketName, key string,
	bypassGovernance bool,
) (*DeleteObjectVersionResult, error) {
	return b.DeleteObjectVersion(bucketName, key, "", bypassGovernance)
}

// DeleteObjectVersion deletes a specific version or creates a DeleteMarker.
// If versionId is empty and versioning is enabled, creates a DeleteMarker.
// If versionId is specified, physically deletes that version.
// Object Lock is only checked when deleting a specific version (not when creating a delete marker).
func (b *Backend) DeleteObjectVersion(
	bucketName, key, versionId string, bypassGovernance bool,
) (*DeleteObjectVersionResult, error) {
	return b.DeleteObjectChecked(bucketName, key, versionId, bypassGovernance, nil)
}

// DeleteObjectChecked evaluates the predicate and removes the same version
// under a single lock so an intervening PUT cannot bypass the conditions.
func (b *Backend) DeleteObjectChecked(
	bucketName, key, versionId string,
	bypassGovernance bool,
	check func(*Object) error,
) (*DeleteObjectVersionResult, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	bucket, ok := b.buckets[bucketName]
	if !ok {
		return nil, ErrBucketNotFound
	}

	versions, exists := bucket.Objects[key]

	if check != nil {
		obj := deleteTarget(versions, versionId)
		if err := check(snapshot(obj)); err != nil {
			return nil, err
		}
	}
	if versionId != "" {
		// Delete specific version
		if !exists {
			return nil, ErrObjectNotFound
		}

		// Find and remove the version
		var deletedObj *Object
		var isDeleteMarker bool
		newVersions := make([]*Object, 0, len(versions.Versions))
		for _, v := range versions.Versions {
			if v.VersionId == versionId {
				deletedObj = v
				isDeleteMarker = v.IsDeleteMarker
			} else {
				newVersions = append(newVersions, v)
			}
		}

		if deletedObj == nil {
			return nil, ErrVersionNotFound
		}

		// Check Object Lock before allowing physical deletion of a specific version
		if !deletedObj.IsDeleteMarker && isObjectLocked(deletedObj, bypassGovernance) {
			return nil, ErrObjectLocked
		}

		b.notifyLocked(bucket, deletedObj, "ObjectRemoved:Delete")
		versions.Versions = newVersions

		// Update IsLatest for remaining versions
		if len(versions.Versions) > 0 {
			versions.Versions[0].IsLatest = true
		}

		// Clean up empty ObjectVersions
		if len(versions.Versions) == 0 {
			delete(bucket.Objects, key)
		}

		return &DeleteObjectVersionResult{
			VersionId:      versionId,
			IsDeleteMarker: isDeleteMarker,
			DeletedObject:  snapshot(deletedObj),
		}, nil
	}

	// No versionId specified: create delete marker or physically delete
	removed := deleteTarget(versions, "")
	result := createDeleteMarkerUnlocked(bucket, key)
	b.recordRemovalLocked(bucket, removed, result)
	return snapshot(result), nil
}

// CopyObjectOptions contains options for CopyObject operation.
type CopyObjectOptions struct {
	IfMatch, IfNoneMatch string
	ACL                  *AccessControlPolicy
	KMSSettings
	ExcludeAnnotations bool
	MetadataDirective  string            // "COPY" (default) or "REPLACE"
	Metadata           map[string]string // Used when MetadataDirective is "REPLACE"
	ContentType        string            // Used when MetadataDirective is "REPLACE"
	CacheControl       string
	Expires            *time.Time
	ContentEncoding    string
	ContentLanguage    string
	ContentDisposition string
	TaggingDirective   string            // "COPY" (default) or "REPLACE"
	Tags               map[string]string // Used when TaggingDirective is "REPLACE"
	// Object Lock fields (override source object's lock settings)
	RetentionMode   string
	RetainUntilDate *time.Time
	EventHold       EventHold
	LegalHoldStatus string
	// Server-Side Encryption fields
	ServerSideEncryption string
	SSEKMSKeyId          string
	SSECustomerAlgorithm string
	SSECustomerKeyMD5    string
	// Storage class
	StorageClass string
	// Website redirect
	WebsiteRedirectLocation string
	// Checksum
	ChecksumAlgorithm string
	// Owner of the new object (the requester, or the bucket owner under
	// bucket-owner ownership). Nil keeps the source object's owner.
	Owner *Owner
}

// CopyObject copies an object from source to destination.
// If srcVersionId is specified, copies that specific version.
// Returns the copied object and the source version ID that was used.
func (b *Backend) CopyObject(
	srcBucket, srcKey, srcVersionId, dstBucket, dstKey string,
	opts CopyObjectOptions,
) (*Object, string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	srcBkt, ok := b.buckets[srcBucket]
	if !ok {
		return nil, "", ErrSourceBucketNotFound
	}

	srcVersions, ok := srcBkt.Objects[srcKey]
	if !ok || len(srcVersions.Versions) == 0 {
		return nil, "", ErrSourceObjectNotFound
	}

	var srcObj *Object
	var actualVersionId string

	if srcVersionId != "" {
		// Find specific version
		for _, v := range srcVersions.Versions {
			if v.VersionId == srcVersionId {
				srcObj = v
				actualVersionId = v.VersionId
				break
			}
		}
		if srcObj == nil {
			return nil, "", ErrVersionNotFound
		}
		if srcObj.IsDeleteMarker {
			return nil, "", ErrCopySourceDeleteMarker
		}
	} else {
		srcObj = srcVersions.getCurrentVisibleVersion()
		if srcObj == nil {
			return nil, "", ErrSourceObjectNotFound
		}
		actualVersionId = srcObj.VersionId
	}

	dstBkt, ok := b.buckets[dstBucket]
	if !ok {
		return nil, "", ErrDestinationBucketNotFound
	}
	// Destination preconditions and publication must observe the same version.
	if err := checkWriteConditions(dstBkt, dstKey, opts.IfMatch, opts.IfNoneMatch); err != nil {
		return nil, "", err
	}
	opts = snapshot(opts)

	copiedData := make([]byte, len(srcObj.Data))
	copy(copiedData, srcObj.Data)

	// Determine version ID for destination
	var versionId string
	switch dstBkt.VersioningStatus {
	case VersioningEnabled:
		versionId = GenerateVersionId()
	default:
		versionId = NullVersionId
	}

	obj := &Object{
		Key:            dstKey,
		VersionId:      versionId,
		IsLatest:       true,
		IsDeleteMarker: false,
		LastModified:   time.Now().UTC(),
		ETag:           copyETag(srcObj.ETag, copiedData),
		Size:           srcObj.Size,
		Data:           copiedData,
		Owner:          snapshot(srcObj.Owner),
		ACL:            snapshot(srcObj.ACL),
	}
	if opts.Owner != nil {
		// A copy is a new object owned by its writer; ACLs are not copied.
		obj.Owner = opts.Owner
		obj.ACL = initialObjectACL(opts.Owner, opts.ACL)
	}

	// CopyObject produces a single part, even for a multipart source.
	algorithm := opts.ChecksumAlgorithm
	if algorithm == "" {
		algorithm = srcObj.ChecksumAlgorithm
	}
	obj.setFullChecksum(algorithm)

	// Handle metadata directive
	if opts.MetadataDirective == "REPLACE" {
		// Use new metadata from options
		contentType := opts.ContentType
		if contentType == "" {
			contentType = "binary/octet-stream"
		}
		obj.ContentType = contentType
		obj.Metadata = opts.Metadata
		obj.CacheControl = opts.CacheControl
		obj.Expires = opts.Expires
		obj.ContentEncoding = opts.ContentEncoding
		obj.ContentLanguage = opts.ContentLanguage
		obj.ContentDisposition = opts.ContentDisposition
	} else {
		// Default: COPY - copy metadata from source
		obj.ContentType = srcObj.ContentType
		obj.CacheControl = srcObj.CacheControl
		obj.ContentEncoding = srcObj.ContentEncoding
		obj.ContentLanguage = srcObj.ContentLanguage
		obj.ContentDisposition = srcObj.ContentDisposition
		if srcObj.Expires != nil {
			expires := *srcObj.Expires
			obj.Expires = &expires
		}
		if srcObj.Metadata != nil {
			obj.Metadata = make(map[string]string, len(srcObj.Metadata))
			for k, v := range srcObj.Metadata {
				obj.Metadata[k] = v
			}
		}
	}

	// Handle tagging directive
	if opts.TaggingDirective == "REPLACE" {
		obj.Tags = opts.Tags
	} else {
		// Default: COPY - copy tags from source
		if srcObj.Tags != nil {
			obj.Tags = make(map[string]string, len(srcObj.Tags))
			for k, v := range srcObj.Tags {
				obj.Tags[k] = v
			}
		}
	}

	if err := obj.applyWriteLock(
		dstBkt,
		opts.RetentionMode,
		opts.RetainUntilDate,
		opts.LegalHoldStatus,
		opts.EventHold,
	); err != nil {
		return nil, "", err
	}

	// Website redirects are only applied when explicitly restated on a copy.
	obj.WebsiteRedirectLocation = opts.WebsiteRedirectLocation

	if !opts.ExcludeAnnotations {
		obj.Annotations = maps.Clone(srcObj.Annotations)
	}
	obj.StorageClass = dstBkt.storageClass(opts.StorageClass)

	// Encryption is a property of the destination, never inherited from the source.
	obj.ServerSideEncryption = opts.ServerSideEncryption
	obj.KMSSettings = opts.KMSSettings
	obj.SSEKMSKeyId = opts.SSEKMSKeyId
	obj.SSECustomerAlgorithm = opts.SSECustomerAlgorithm
	obj.SSECustomerKeyMD5 = opts.SSECustomerKeyMD5
	obj.finalizeEncryption(dstBkt)
	if strings.EqualFold(dstBkt.ObjectOwnership, ObjectOwnershipBucketOwnerEnforced) {
		obj.Owner = OwnerForAccessKey(dstBkt.OwnerAccessKey)
		obj.ACL = NewDefaultACLForOwner(obj.Owner)
	}

	addVersionToObject(dstBkt, dstKey, obj)
	b.replicateLocked(dstBkt, obj)
	b.notifyLocked(dstBkt, obj, "ObjectCreated:Copy")

	return snapshot(obj), actualVersionId, nil
}

// copyETag returns the ETag of a CopyObject result. CopyObject writes a
// single-part object, so a multipart source ETag ("md5-of-md5s-N") is
// replaced with the MD5 of the copied data; other ETags carry over.
func copyETag(srcETag string, data []byte) string {
	if !strings.Contains(srcETag, "-") {
		return srcETag
	}
	return fmt.Sprintf("\"%x\"", md5.Sum(data))
}

// DeleteObjects deletes multiple objects from a bucket.
// If VersionId is specified for an object, that specific version is deleted.
// If VersionId is empty, behavior depends on versioning:
//   - Enabled: creates a delete marker
//   - Suspended: creates a null delete marker
//   - Unset: physically deletes the object
func (b *Backend) DeleteObjects(
	bucketName string,
	objects []ObjectIdentifier,
	bypassGovernance bool,
) ([]DeleteObjectsResult, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	bucket, ok := b.buckets[bucketName]
	if !ok {
		return nil, ErrBucketNotFound
	}

	results := make([]DeleteObjectsResult, 0, len(objects))
	for _, obj := range objects {
		result := DeleteObjectsResult{
			Key:       obj.Key,
			VersionId: obj.VersionId,
		}
		versions, exists := bucket.Objects[obj.Key]
		var targetObj *Object
		if exists && len(versions.Versions) > 0 {
			if obj.VersionId == "" {
				targetObj = versions.Versions[0]
			} else {
				for _, v := range versions.Versions {
					if v.VersionId == obj.VersionId {
						targetObj = v
						break
					}
				}
			}
		}
		if obj.ETag != "" {
			if targetObj != nil {
				if strings.TrimSpace(obj.ETag) != "*" &&
					(targetObj.IsDeleteMarker || !matchesDeleteETag(obj.ETag, targetObj.ETag)) {
					result.Error = ErrPreconditionFailed
					results = append(results, result)
					continue
				}
			}
		}
		if obj.LastModifiedTime != "" {
			t, err := parseDeletePreconditionTime(obj.LastModifiedTime)
			if err != nil {
				result.Error = ErrPreconditionFailed
				results = append(results, result)
				continue
			}
			if targetObj != nil &&
				!targetObj.LastModified.UTC().
					Truncate(time.Second).
					Equal(t.UTC().Truncate(time.Second)) {
				result.Error = ErrPreconditionFailed
				results = append(results, result)
				continue
			}
		}
		if obj.Size != nil {
			if targetObj != nil && targetObj.Size != *obj.Size {
				result.Error = ErrPreconditionFailed
				results = append(results, result)
				continue
			}
		}

		if obj.VersionId != "" {
			// Delete specific version
			if !exists {
				// S3 returns success even if key doesn't exist when VersionId is specified
				results = append(results, result)
				continue
			}

			// Find and remove the version
			found := false
			var foundObj *Object
			newVersions := make([]*Object, 0, len(versions.Versions))
			for _, v := range versions.Versions {
				if v.VersionId == obj.VersionId {
					found = true
					foundObj = v
					result.DeleteMarker = v.IsDeleteMarker
					if v.IsDeleteMarker {
						result.DeleteMarkerVersionId = v.VersionId
					}
				} else {
					newVersions = append(newVersions, v)
				}
			}

			if !found {
				// Version not found, but S3 returns success
				results = append(results, result)
				continue
			}

			// Check Object Lock before allowing physical deletion
			if foundObj != nil && !foundObj.IsDeleteMarker &&
				isObjectLocked(foundObj, bypassGovernance) {
				result.Error = ErrObjectLocked
				results = append(results, result)
				continue
			}

			b.notifyLocked(bucket, foundObj, "ObjectRemoved:Delete")
			versions.Versions = newVersions

			// Update IsLatest for remaining versions
			if len(versions.Versions) > 0 {
				versions.Versions[0].IsLatest = true
			}

			// Clean up empty ObjectVersions
			if len(versions.Versions) == 0 {
				delete(bucket.Objects, obj.Key)
			}
		} else {
			// No VersionId specified: create delete marker or physically delete
			deleteResult := createDeleteMarkerUnlocked(bucket, obj.Key)
			b.recordRemovalLocked(bucket, targetObj, deleteResult)
			if deleteResult != nil {
				result.DeleteMarker = deleteResult.IsDeleteMarker
				if deleteResult.IsDeleteMarker {
					result.DeleteMarkerVersionId = deleteResult.VersionId
				}
			}
		}

		results = append(results, result)
	}

	return results, nil
}

func matchesDeleteETag(conditionETag, objectETag string) bool {
	if conditionETag == "*" {
		return true
	}
	normalizedObjectETag := objectETag
	if !strings.HasPrefix(normalizedObjectETag, "\"") {
		normalizedObjectETag = "\"" + normalizedObjectETag + "\""
	}
	for _, candidate := range strings.Split(conditionETag, ",") {
		candidate = strings.TrimSpace(candidate)
		if candidate == "" {
			continue
		}
		normalizedCandidate := candidate
		if !strings.HasPrefix(normalizedCandidate, "\"") {
			normalizedCandidate = "\"" + normalizedCandidate + "\""
		}
		if normalizedCandidate == normalizedObjectETag || candidate == objectETag {
			return true
		}
	}
	return false
}

func parseDeletePreconditionTime(value string) (time.Time, error) {
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, http.TimeFormat} {
		if t, err := time.Parse(layout, value); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("invalid timestamp")
}

// ListObjectsV1 lists objects with support for prefix, delimiter, marker, and max-keys.
func (b *Backend) ListObjectsV1(
	bucketName, prefix, delimiter, marker string,
	maxKeys int,
) (*ListObjectsV1Result, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	bucket, ok := b.buckets[bucketName]
	if !ok {
		return nil, ErrBucketNotFound
	}

	// Collect all keys with their current visible version.
	allKeys := make([]string, 0, len(bucket.Objects))
	keyToObj := make(map[string]*Object)
	for key, versions := range bucket.Objects {
		obj := versions.getCurrentVisibleVersion()
		if obj != nil {
			allKeys = append(allKeys, key)
			keyToObj[key] = obj
		}
	}
	sort.Strings(allKeys)

	type listEntry struct {
		key            string
		isCommonPrefix bool
		object         *Object
	}

	var entries []listEntry
	commonPrefixSet := make(map[string]struct{})

	for _, key := range allKeys {
		if marker != "" && key <= marker {
			continue
		}
		if prefix != "" && !strings.HasPrefix(key, prefix) {
			continue
		}

		if delimiter != "" {
			subKey := key[len(prefix):]
			if idx := strings.Index(subKey, delimiter); idx != -1 {
				commonPrefix := prefix + subKey[:idx+len(delimiter)]
				commonPrefixSet[commonPrefix] = struct{}{}
				continue
			}
		}
		entries = append(entries, listEntry{key: key, object: keyToObj[key]})
	}

	for cp := range commonPrefixSet {
		// Skip common prefixes that were already returned in previous pages.
		if marker != "" && cp <= marker {
			continue
		}
		entries = append(entries, listEntry{key: cp, isCommonPrefix: true})
	}

	sort.Slice(entries, func(i, j int) bool {
		return entries[i].key < entries[j].key
	})

	result := &ListObjectsV1Result{}
	// Only truncate if maxKeys > 0 and there are more entries than maxKeys
	if maxKeys > 0 && len(entries) > maxKeys {
		result.IsTruncated = true
		if delimiter != "" {
			result.NextMarker = entries[maxKeys-1].key
		}
		entries = entries[:maxKeys]
	} else if maxKeys == 0 {
		// max-keys=0: return no entries, IsTruncated=false
		entries = nil
	}

	for _, entry := range entries {
		if entry.isCommonPrefix {
			result.CommonPrefixes = append(result.CommonPrefixes, entry.key)
		} else {
			result.Objects = append(result.Objects, entry.object)
		}
	}

	return snapshot(result), nil
}

// ListObjectsV2 lists objects with support for prefix, delimiter, continuation token, and max-keys.
func (b *Backend) ListObjectsV2(
	bucketName, prefix, delimiter, continuationToken, startAfter string,
	maxKeys int,
) (*ListObjectsV2Result, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	bucket, ok := b.buckets[bucketName]
	if !ok {
		return nil, ErrBucketNotFound
	}

	// Collect all keys with their current visible version.
	keys := make([]string, 0, len(bucket.Objects))
	keyToObj := make(map[string]*Object)
	for key, versions := range bucket.Objects {
		obj := versions.getCurrentVisibleVersion()
		if obj != nil {
			keys = append(keys, key)
			keyToObj[key] = obj
		}
	}
	sort.Strings(keys)

	result := &ListObjectsV2Result{}
	commonPrefixSet := make(map[string]struct{})

	// Determine the start marker (continuationToken takes precedence over startAfter)
	marker := continuationToken
	if marker == "" {
		marker = startAfter
	}

	for _, key := range keys {
		// Apply marker filter
		if marker != "" && key <= marker {
			continue
		}

		if prefix != "" && !strings.HasPrefix(key, prefix) {
			continue
		}

		if delimiter != "" {
			afterPrefix := key[len(prefix):]
			delimIdx := strings.Index(afterPrefix, delimiter)
			if delimIdx >= 0 {
				commonPrefix := prefix + afterPrefix[:delimIdx+len(delimiter)]
				commonPrefixSet[commonPrefix] = struct{}{}
				continue
			}
		}

		result.Objects = append(result.Objects, keyToObj[key])
	}

	// Directory listings also expose prefixes of active uploads, never their keys.
	if bucket.DirectoryZone != "" && delimiter != "" {
		for _, u := range b.uploads {
			if u.Bucket != bucketName || !strings.HasPrefix(u.Key, prefix) {
				continue
			}
			if i := strings.Index(u.Key[len(prefix):], delimiter); i >= 0 {
				cp := u.Key[:len(prefix)+i+len(delimiter)]
				if cp > marker {
					commonPrefixSet[cp] = struct{}{}
				}
			}
		}
	}
	commonPrefixes := make([]string, 0, len(commonPrefixSet))
	for cp := range commonPrefixSet {
		// Filter out common prefixes that are <= marker (already returned in previous page)
		if marker != "" && cp <= marker {
			continue
		}
		commonPrefixes = append(commonPrefixes, cp)
	}
	sort.Strings(commonPrefixes)

	type listEntry struct {
		key            string
		isCommonPrefix bool
		object         *Object
	}

	entries := make([]listEntry, 0, len(result.Objects)+len(commonPrefixes))
	for _, obj := range result.Objects {
		entries = append(entries, listEntry{key: obj.Key, isCommonPrefix: false, object: obj})
	}
	for _, cp := range commonPrefixes {
		entries = append(entries, listEntry{key: cp, isCommonPrefix: true})
	}

	sort.Slice(entries, func(i, j int) bool {
		return entries[i].key < entries[j].key
	})

	totalCount := len(entries)
	// Only truncate if maxKeys > 0 and there are more entries than maxKeys
	if maxKeys > 0 && totalCount > maxKeys {
		result.IsTruncated = true
		// Set NextContinuationToken to the last key in the truncated result
		result.NextContinuationToken = entries[maxKeys-1].key
		entries = entries[:maxKeys]
	} else if maxKeys == 0 {
		// max-keys=0: return no entries, IsTruncated=false
		entries = nil
	}

	result.Objects = nil
	result.CommonPrefixes = nil
	for _, entry := range entries {
		if entry.isCommonPrefix {
			result.CommonPrefixes = append(result.CommonPrefixes, entry.key)
		} else {
			result.Objects = append(result.Objects, entry.object)
		}
	}

	result.KeyCount = len(result.Objects) + len(result.CommonPrefixes)
	return snapshot(result), nil
}

// ListObjectVersions lists all versions of objects in a bucket.
func (b *Backend) ListObjectVersions(
	bucketName, prefix, delimiter, keyMarker, versionIdMarker string,
	maxKeys int,
) (*ListObjectVersionsResult, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	bucket, ok := b.buckets[bucketName]
	if !ok {
		return nil, ErrBucketNotFound
	}

	// Collect all keys
	allKeys := make([]string, 0, len(bucket.Objects))
	for key := range bucket.Objects {
		allKeys = append(allKeys, key)
	}
	sort.Strings(allKeys)

	// Build one ordered entry stream in which every rolled-up common prefix
	// occupies a single slot. AWS counts CommonPrefixes toward MaxKeys and
	// pages them like versions, so prefixes must not be returned again on
	// every page.
	type versionEntry struct {
		key            string
		versionId      string
		object         *Object
		isCommonPrefix bool
	}

	var entries []versionEntry
	lastPrefix := ""
	for _, key := range allKeys {
		if prefix != "" && !strings.HasPrefix(key, prefix) {
			continue
		}

		if delimiter != "" {
			subKey := key[len(prefix):]
			if idx := strings.Index(subKey, delimiter); idx != -1 {
				commonPrefix := prefix + subKey[:idx+len(delimiter)]
				// Keys sharing a prefix are contiguous in sorted order.
				if commonPrefix != lastPrefix {
					entries = append(entries, versionEntry{key: commonPrefix, isCommonPrefix: true})
					lastPrefix = commonPrefix
				}
				continue
			}
		}

		// Versions are stored newest first. Keep that order stable for
		// equal LastModified values (same-millisecond puts, clock skew) so
		// paging stays deterministic without depending on the VersionId
		// format.
		versions := append([]*Object(nil), bucket.Objects[key].Versions...)
		sort.SliceStable(versions, func(i, j int) bool {
			return versions[i].LastModified.After(versions[j].LastModified)
		})
		for _, v := range versions {
			entries = append(entries, versionEntry{key: key, versionId: v.VersionId, object: v})
		}
	}

	// Apply key-marker and version-id-marker.
	// AWS spec (ListObjectVersions KeyMarker/VersionIdMarker):
	// - keyMarker alone skips all versions of the marker key and starts
	//   at the first entry with key greater than the marker.
	// - keyMarker with versionIdMarker starts right after the exact
	//   (key, version-id) entry; if the version id is unknown, start at
	//   the first entry with a greater key.
	startIdx := 0
	if keyMarker != "" {
		startIdx = len(entries)
		for i, ve := range entries {
			if versionIdMarker != "" && !ve.isCommonPrefix &&
				ve.key == keyMarker && ve.versionId == versionIdMarker {
				startIdx = i + 1
				break
			}
			if ve.key > keyMarker {
				startIdx = i
				break
			}
		}
	}

	result := &ListObjectVersionsResult{}
	if maxKeys <= 0 {
		// max-keys=0: return no entries, IsTruncated=false (same as ListObjects).
		return snapshot(result), nil
	}

	endIdx := startIdx + maxKeys
	if endIdx >= len(entries) {
		endIdx = len(entries)
	} else {
		result.IsTruncated = true
	}

	for _, ve := range entries[startIdx:endIdx] {
		switch {
		case ve.isCommonPrefix:
			result.CommonPrefixes = append(result.CommonPrefixes, ve.key)
		case ve.object.IsDeleteMarker:
			result.DeleteMarkers = append(result.DeleteMarkers, ve.object)
		default:
			result.Versions = append(result.Versions, ve.object)
		}
	}

	if result.IsTruncated {
		lastEntry := entries[endIdx-1]
		result.NextKeyMarker = lastEntry.key
		result.NextVersionIdMarker = lastEntry.versionId
	}

	return snapshot(result), nil
}

// GetObjectTagging retrieves tags for an object.
// If versionId is empty, returns tags for the latest version.
// Returns the tags, the actual versionId used, and any error.
func (b *Backend) GetObjectTagging(
	bucketName, key, versionId string,
) (map[string]string, string, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	obj, err := b.taggingTargetLocked(bucketName, key, versionId)
	if err == ErrMethodNotAllowed {
		return nil, obj.VersionId, err
	}
	if err != nil {
		return nil, "", err
	}
	// Return empty map if no tags (not an error)
	tags := snapshot(obj.Tags)
	if tags == nil {
		tags = make(map[string]string)
	}

	return tags, obj.VersionId, nil
}

// PutObjectTagging sets tags for an object (replaces existing tags).
// If versionId is empty, sets tags on the latest version.
// Returns the actual versionId used and any error.
func (b *Backend) PutObjectTagging(
	bucketName, key, versionId string,
	tags map[string]string,
) (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	obj, err := b.taggingTargetLocked(bucketName, key, versionId)
	if err == ErrMethodNotAllowed {
		return obj.VersionId, err
	}
	if err != nil {
		return "", err
	}
	obj.Tags = snapshot(tags)
	b.syncReplicaTagsLocked(bucketName, obj)
	return obj.VersionId, nil
}

// DeleteObjectTagging removes all tags from an object.
// If versionId is empty, deletes tags from the latest version.
// Returns the actual versionId used and any error.
func (b *Backend) DeleteObjectTagging(bucketName, key, versionId string) (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	obj, err := b.taggingTargetLocked(bucketName, key, versionId)
	if err == ErrMethodNotAllowed {
		return obj.VersionId, err
	}
	if err != nil {
		return "", err
	}
	obj.Tags = nil
	b.syncReplicaTagsLocked(bucketName, obj)
	return obj.VersionId, nil
}

func (b *Backend) taggingTargetLocked(bucket, key, version string) (*Object, error) {
	obj, err := b.objectVersionLocked(bucket, key, version)
	if err != nil {
		return nil, err
	}
	if obj.IsDeleteMarker {
		return obj, ErrMethodNotAllowed
	}
	return obj, nil
}

func initialObjectACL(owner *Owner, acl *AccessControlPolicy) *AccessControlPolicy {
	if acl != nil {
		return normalizeACL(acl)
	}
	return NewDefaultACLForOwner(owner)
}

// IsLocked reports whether retention or a legal hold prohibits changes without bypass.
func (obj *Object) IsLocked() bool { return isObjectLocked(obj, false) }

// MatchesETag compares a wildcard or comma-separated condition with an object ETag.
func MatchesETag(header, etag string) bool {
	// Handle wildcard
	if header == "*" {
		return true
	}

	// Normalize the object's ETag (ensure it has quotes)
	normalizedETag := etag
	if !strings.HasPrefix(etag, "\"") {
		normalizedETag = "\"" + etag + "\""
	}

	// Handle comma-separated ETags
	for _, candidate := range strings.Split(header, ",") {
		candidate = strings.TrimSpace(candidate)
		// Remove quotes for comparison if present, then compare
		candidateNormalized := candidate
		if !strings.HasPrefix(candidate, "\"") {
			candidateNormalized = "\"" + candidate + "\""
		}
		if candidateNormalized == normalizedETag || candidate == etag {
			return true
		}
	}

	return false
}

// checkWriteConditions must run under the same lock as publication.
func checkWriteConditions(bucket *Bucket, key, ifMatch, ifNoneMatch string) error {
	dst := bucket.Objects[key].getCurrentVisibleVersion()
	if ifMatch != "" {
		if dst == nil {
			return ErrObjectNotFound
		}
		if !MatchesETag(ifMatch, dst.ETag) {
			return ErrPreconditionFailed
		}
	}
	if ifNoneMatch != "" && dst != nil && MatchesETag(ifNoneMatch, dst.ETag) {
		return ErrPreconditionFailed
	}
	return nil
}

// appendAtOffset runs under the bucket write lock, after validating the
// checksum of the incoming bytes and before publishing the new object.
func (obj *Object) appendAtOffset(bucket *Bucket, offset int64) error {
	if bucket.DirectoryZone == "" {
		return ErrInvalidWriteOffset
	}
	current := bucket.Objects[obj.Key].getCurrentVisibleVersion()
	obj.AppendParts = 1
	if current == nil {
		if offset != 0 {
			return ErrInvalidWriteOffset
		}
		return nil
	}
	if offset != current.Size {
		return ErrInvalidWriteOffset
	}
	if current.ServerSideEncryption != obj.ServerSideEncryption ||
		current.SSEKMSKeyId != obj.SSEKMSKeyId {
		return ErrEncryptionMismatch
	}
	obj.AppendParts += max(1, current.AppendParts, len(current.Parts))
	if obj.AppendParts > 10000 {
		return ErrTooManyParts
	}
	obj.Data = append(current.Data[:len(current.Data):len(current.Data)], obj.Data...)
	obj.Size = int64(len(obj.Data))
	obj.Metadata = current.Metadata
	obj.ContentType = current.ContentType
	obj.CacheControl = current.CacheControl
	obj.ContentDisposition = current.ContentDisposition
	obj.ContentEncoding = current.ContentEncoding
	obj.ContentLanguage = current.ContentLanguage
	obj.Expires = current.Expires
	if obj.SSEKMSKeyId == "" {
		obj.ETag = fmt.Sprintf("\"%x\"", md5.Sum(obj.Data))
	}
	obj.setFullChecksum(obj.ChecksumAlgorithm)
	return nil
}
