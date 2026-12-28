package backend

import (
	"crypto/md5"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// CreateMultipartUploadOptions contains options for CreateMultipartUpload.
type CreateMultipartUploadOptions struct {
	ACL       *AccessControlPolicy
	Initiator *Owner
	KMSSettings
	WebsiteRedirectLocation string
	ContentTypeSet          bool
	ContentType             string
	Owner                   *Owner
	Metadata                map[string]string
	Tags                    map[string]string
	CacheControl            string
	Expires                 string
	ContentEncoding         string
	ContentLanguage         string
	ContentDisposition      string
	RetentionMode           string
	RetainUntilDate         *time.Time
	EventHold               EventHold
	LegalHoldStatus         string
	StorageClass            string
	ServerSideEncryption    string
	SSEKMSKeyId             string
	SSECustomerAlgorithm    string
	SSECustomerKeyMD5       string
	ChecksumAlgorithm       string
	ChecksumType            string
	ChecksumCRC32           string
	ChecksumCRC32C          string
	ChecksumCRC64NVME       string
	ChecksumSHA1            string
	ChecksumSHA256          string
}

// CreateMultipartUpload initiates a multipart upload and returns an upload ID.
func (b *Backend) CreateMultipartUpload(
	bucketName, key string,
	opts CreateMultipartUploadOptions,
) (*MultipartUpload, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	bucket, ok := b.buckets[bucketName]
	if !ok {
		return nil, ErrBucketNotFound
	}

	if err := bucket.validateWriteLock(
		opts.RetentionMode,
		opts.RetainUntilDate,
		opts.LegalHoldStatus,
		opts.EventHold,
	); err != nil {
		return nil, err
	}

	opts = snapshot(opts)
	uploadId := b.generateUploadIdLocked()
	owner := opts.Owner
	if owner == nil {
		owner = DefaultOwner()
	}
	if strings.EqualFold(bucket.ObjectOwnership, ObjectOwnershipBucketOwnerEnforced) {
		owner = OwnerForAccessKey(bucket.OwnerAccessKey)
	}
	if opts.Initiator == nil {
		opts.Initiator = owner
	}
	var versionID string
	if bucket.VersioningStatus == VersioningEnabled {
		versionID = GenerateVersionId()
	}
	upload := &MultipartUpload{
		VersionId:               versionID,
		UploadId:                uploadId,
		Bucket:                  bucketName,
		Key:                     key,
		Initiator:               opts.Initiator,
		Owner:                   owner,
		ACL:                     opts.ACL,
		Initiated:               time.Now().UTC().Format(time.RFC3339),
		Parts:                   make(map[int]*PartInfo),
		ContentType:             opts.ContentType,
		ContentTypeSet:          opts.ContentTypeSet,
		WebsiteRedirectLocation: opts.WebsiteRedirectLocation,
		Metadata:                opts.Metadata,
		Tags:                    opts.Tags,
		CacheControl:            opts.CacheControl,
		Expires:                 opts.Expires,
		ContentEncoding:         opts.ContentEncoding,
		ContentLanguage:         opts.ContentLanguage,
		ContentDisposition:      opts.ContentDisposition,
		RetentionMode:           opts.RetentionMode,
		RetainUntilDate:         opts.RetainUntilDate,
		EventHold:               opts.EventHold,
		LegalHoldStatus:         opts.LegalHoldStatus,
		StorageClass:            bucket.storageClass(opts.StorageClass),
		ServerSideEncryption:    opts.ServerSideEncryption,
		KMSSettings:             opts.KMSSettings,
		SSEKMSKeyId:             opts.SSEKMSKeyId,
		SSECustomerAlgorithm:    opts.SSECustomerAlgorithm,
		SSECustomerKeyMD5:       opts.SSECustomerKeyMD5,
		ChecksumAlgorithm:       strings.ToUpper(strings.TrimSpace(opts.ChecksumAlgorithm)),
		ChecksumType:            strings.ToUpper(strings.TrimSpace(opts.ChecksumType)),
		ChecksumCRC32:           opts.ChecksumCRC32,
		ChecksumCRC32C:          opts.ChecksumCRC32C,
		ChecksumCRC64NVME:       opts.ChecksumCRC64NVME,
		ChecksumSHA1:            opts.ChecksumSHA1,
		ChecksumSHA256:          opts.ChecksumSHA256,
	}

	// Apply bucket default encryption if no explicit SSE is specified
	if upload.ServerSideEncryption == "" && upload.SSECustomerAlgorithm == "" {
		if bucket.EncryptionConfiguration != nil && len(bucket.EncryptionConfiguration.Rules) > 0 {
			rule := bucket.EncryptionConfiguration.Rules[0]
			if rule.ApplyServerSideEncryptionByDefault != nil {
				upload.ServerSideEncryption = rule.ApplyServerSideEncryptionByDefault.SSEAlgorithm
				if upload.SSEKMSKeyId == "" {
					upload.SSEKMSKeyId = rule.ApplyServerSideEncryptionByDefault.KMSMasterKeyID
				}
			}
		}
	}

	if upload.ServerSideEncryption == "" && upload.SSECustomerAlgorithm == "" {
		upload.ServerSideEncryption = "AES256"
	}
	b.uploads[uploadId] = upload
	return snapshot(upload), nil
}

// UploadPart uploads a part for a multipart upload.
func (b *Backend) UploadPart(
	bucketName, key, uploadId string,
	partNumber int,
	data []byte,
) (*PartInfo, error) {
	return b.UploadPartBody(bucketName, key, uploadId, partNumber, bytesBody(data))
}

// UploadPartBody computes digests from an immutable body without holding the
// write lock. Abort or completion racing the digest must prevent publication.
func (b *Backend) UploadPartBody(
	bucketName, key, uploadId string,
	partNumber int,
	data Body,
) (*PartInfo, error) {
	b.mu.RLock()
	upload := b.uploads[uploadId]
	if upload == nil || upload.Bucket != bucketName || upload.Key != key {
		b.mu.RUnlock()
		return nil, ErrNoSuchUpload
	}
	algorithm := upload.ChecksumAlgorithm
	b.mu.RUnlock()
	if partNumber < 1 || partNumber > 10000 {
		return nil, ErrInvalidRequest
	}
	part := newPart(partNumber, data, algorithm)
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.uploads[uploadId] != upload {
		return nil, ErrNoSuchUpload
	}
	upload.Parts[partNumber] = part
	return snapshot(part), nil
}

func newPart(partNumber int, data Body, algorithm string) *PartInfo {
	part := &PartInfo{
		PartNumber:   partNumber,
		ETag:         data.etag(),
		Size:         data.Size(),
		LastModified: time.Now().UTC().Format(time.RFC3339),
	}
	part.Data, part.segments = data.storage()
	setPartChecksum(part, algorithm, data)
	return part
}

// UnmarshalXML distinguishes a missing part number (invalid document)
// from a supplied zero (invalid argument).
func (p *CompletePart) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	type wirePart CompletePart
	var value struct {
		wirePart
		Number  *int       `xml:"PartNumber"`
		Unknown []xml.Name `xml:",any"`
	}
	if err := d.DecodeElement(&value, &start); err != nil {
		return err
	}
	if value.Number == nil || value.ETag == "" || len(value.Unknown) > 0 {
		return errors.New("invalid completion part")
	}
	*p = CompletePart(value.wirePart)
	p.PartNumber = *value.Number
	return nil
}

// MultipartPartError identifies the rejected part without exposing its payload.
type MultipartPartError struct {
	Cause  error
	Number int
	ETag   string
	Size   int64
}

func (e *MultipartPartError) Error() string { return e.Cause.Error() }
func (e *MultipartPartError) Unwrap() error { return e.Cause }

// CompleteMultipartUpload completes a multipart upload by assembling previously uploaded parts.
func (b *Backend) CompleteMultipartUpload(
	bucketName, key, uploadId string,
	parts []CompletePart,
) (*Object, error) {
	return b.CompleteMultipartUploadChecked(bucketName, key, uploadId, parts, CompletionCheck{})
}

// CompletionCheck separates request preconditions from final payload checks.
// Both run against the same private upload under the write lock, so neither
// may call back into the backend. Payload may set the final checksum.
type CompletionCheck struct {
	Request func(currentETag string, upload *MultipartUpload, parts []CompletePart) error
	Payload func(upload *MultipartUpload, parts []CompletePart, data Body) error
}

// CompleteMultipartUploadChecked validates the same parts and current version
// that will be used for the write, so no concurrent writer can invalidate a check.
func (b *Backend) CompleteMultipartUploadChecked(
	bucketName, key, uploadId string,
	parts []CompletePart,
	check CompletionCheck,
) (*Object, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	// AWS reports a missing bucket before a missing upload.
	bucket, ok := b.buckets[bucketName]
	if !ok {
		return nil, ErrBucketNotFound
	}

	upload, ok := b.uploads[uploadId]
	if !ok {
		return nil, ErrNoSuchUpload
	}

	if upload.Bucket != bucketName || upload.Key != key {
		return nil, ErrNoSuchUpload
	}

	if len(parts) == 0 {
		return nil, ErrInvalidPart
	}
	if bucket.DirectoryZone != "" {
		for i, p := range parts {
			if p.PartNumber != i+1 {
				return nil, ErrInvalidPartOrder
			}
		}
	}
	if !orderedCompleteParts(parts) {
		return nil, ErrInvalidPartOrder
	}
	if check.Request != nil || check.Payload != nil {
		upload = snapshot(upload)
	}
	if check.Request != nil {
		currentETag := ""
		if current := bucket.Objects[key].getCurrentVisibleVersion(); current != nil {
			currentETag = current.ETag
		}

		if err := check.Request(currentETag, upload, parts); err != nil {
			return nil, err
		}
	}
	var body Body
	var partETags []string

	for _, p := range parts {
		uploadedPart, exists := upload.Parts[p.PartNumber]
		if !exists {
			return nil, &MultipartPartError{
				Cause:  ErrInvalidPart,
				Number: p.PartNumber,
				ETag:   strings.Trim(p.ETag, `"`),
			}
		}

		// Normalize ETags for comparison (remove quotes if present)
		requestETag := strings.Trim(p.ETag, "\"")
		uploadedETag := strings.Trim(uploadedPart.ETag, "\"")

		if requestETag != uploadedETag {
			return nil, &MultipartPartError{
				Cause:  ErrInvalidPart,
				Number: p.PartNumber,
				ETag:   strings.Trim(p.ETag, `"`),
			}
		}

		// Check minimum part size (5MB) for all parts except the last one
		if p.PartNumber != parts[len(parts)-1].PartNumber &&
			uploadedPart.Size < 5*1024*1024 {
			return nil, &MultipartPartError{
				Cause:  ErrEntityTooSmall,
				Number: p.PartNumber,
				ETag:   uploadedETag,
				Size:   uploadedPart.Size,
			}
		}

		partBody := uploadedPart.Body()
		body.chunks = append(body.chunks, partBody.chunks...)
		body.size += partBody.size
		partETags = append(partETags, uploadedETag)
	}

	if check.Payload != nil {
		if err := check.Payload(upload, parts, body); err != nil {
			return nil, err
		}
	}
	// Calculate final ETag (S3 multipart ETag format: MD5-of-MD5s-numberOfParts)
	md5Hash := md5.New()
	for _, etag := range partETags {
		decoded, err := hex.DecodeString(etag)
		if err != nil {
			return nil, ErrInvalidPart
		}
		md5Hash.Write(decoded)
	}
	finalETag := fmt.Sprintf("\"%x-%d\"", md5Hash.Sum(nil), len(parts))

	if bucket.DirectoryZone != "" {
		// Directory bucket ETags are opaque, even for multipart objects.
		finalETag = fmt.Sprintf("\"%s-%d\"", generateRandomID(16), len(parts))
	}
	data, segments := body.storage()

	// Determine version ID
	var versionId string
	switch bucket.VersioningStatus {
	case VersioningEnabled:
		versionId = upload.VersionId
		// Versioning may have been enabled after initiation.
		if versionId == "" {
			versionId = GenerateVersionId()
		}
	default:
		versionId = NullVersionId
	}

	storageClass := upload.StorageClass
	if storageClass == "" {
		storageClass = "STANDARD"
	}

	obj := &Object{
		Key:                     key,
		VersionId:               versionId,
		IsLatest:                true,
		IsDeleteMarker:          false,
		LastModified:            time.Now().UTC(),
		ETag:                    finalETag,
		Size:                    body.Size(),
		segments:                segments,
		ContentType:             storedContentType(upload.ContentType, upload.ContentTypeSet),
		WebsiteRedirectLocation: upload.WebsiteRedirectLocation,
		Data:                    data,
		Metadata:                upload.Metadata,
		Tags:                    upload.Tags,
		CacheControl:            upload.CacheControl,
		Expires:                 upload.Expires,
		ContentEncoding:         upload.ContentEncoding,
		ContentLanguage:         upload.ContentLanguage,
		ContentDisposition:      upload.ContentDisposition,
		StorageClass:            storageClass,
		ServerSideEncryption:    upload.ServerSideEncryption,
		KMSSettings:             upload.KMSSettings,
		SSEKMSKeyId:             upload.SSEKMSKeyId,
		SSECustomerAlgorithm:    upload.SSECustomerAlgorithm,
		SSECustomerKeyMD5:       upload.SSECustomerKeyMD5,
		Owner:                   upload.Owner,
		ACL:                     initialObjectACL(upload.Owner, upload.ACL),
	}
	if strings.EqualFold(bucket.ObjectOwnership, ObjectOwnershipBucketOwnerEnforced) {
		obj.Owner = OwnerForAccessKey(bucket.OwnerAccessKey)
		obj.ACL = NewDefaultACLForOwner(obj.Owner)
	}
	if upload.ChecksumAlgorithm == "" {
		upload.ChecksumAlgorithm, upload.ChecksumType = "CRC64NVME", "FULL_OBJECT"
	}
	obj.ChecksumAlgorithm = upload.ChecksumAlgorithm
	obj.ChecksumType = upload.ChecksumType
	// Keep the validated composite digest, or compute a full checksum
	// for uploads without an explicit digest at completion.
	var digest *string
	switch obj.ChecksumAlgorithm {
	case "CRC32":
		digest = &obj.ChecksumCRC32
		*digest = upload.ChecksumCRC32
	case "CRC32C":
		digest = &obj.ChecksumCRC32C
		*digest = upload.ChecksumCRC32C
	case "CRC64NVME":
		digest = &obj.ChecksumCRC64NVME
		*digest = upload.ChecksumCRC64NVME
	case "SHA1":
		digest = &obj.ChecksumSHA1
		*digest = upload.ChecksumSHA1
	case "SHA256":
		digest = &obj.ChecksumSHA256
		*digest = upload.ChecksumSHA256
	case "MD5":
		digest = &obj.ChecksumMD5
		*digest = upload.ChecksumMD5
	case "SHA512":
		digest = &obj.ChecksumSHA512
		*digest = upload.ChecksumSHA512
	case "XXHASH3":
		digest = &obj.ChecksumXXHASH3
		*digest = upload.ChecksumXXHASH3
	case "XXHASH64":
		digest = &obj.ChecksumXXHASH64
		*digest = upload.ChecksumXXHASH64
	case "XXHASH128":
		digest = &obj.ChecksumXXHASH128
		*digest = upload.ChecksumXXHASH128
	}
	if digest != nil && *digest == "" {
		*digest, _ = body.Checksum(obj.ChecksumAlgorithm)
	}

	// Save part information for PartNumber support in GetObject/HeadObject
	var objectParts []ObjectPart
	// Completed parts are addressed by position, including sparse uploads.
	for i, p := range parts {
		uploadedPart := upload.Parts[p.PartNumber]
		objectParts = append(objectParts, uploadedPart.ObjectPart(i+1))
		obj.SparseUpload = obj.SparseUpload || p.PartNumber != i+1

	}
	obj.Parts = objectParts

	if err := obj.applyWriteLock(
		bucket,
		upload.RetentionMode,
		upload.RetainUntilDate,
		upload.LegalHoldStatus,
		upload.EventHold,
	); err != nil {
		return nil, err
	}

	addVersionToObject(bucket, key, obj)
	b.replicateLocked(bucket, obj)
	b.notifyLocked(bucket, obj, "ObjectCreated:CompleteMultipartUpload")

	// Clean up the upload
	delete(b.uploads, uploadId)
	b.completedUploads[uploadId] = &completedUpload{
		Bucket:    bucketName,
		Key:       key,
		VersionId: obj.VersionId,
		ETag:      obj.ETag,
	}

	return snapshot(obj), nil
}

// completedUpload records which object version a completed upload produced.
type completedUpload struct {
	Bucket    string
	Key       string
	VersionId string
	// ETag tells the produced object apart from a later object that
	// reuses its version ID (the "null" version in unversioned buckets).
	ETag string
}

// GetCompletedUploadObject returns the object version produced by an upload
// that was already completed, so a retried CompleteMultipartUpload can be
// answered idempotently. It reports false for unknown upload IDs, for a
// different bucket/key, and when the produced version no longer exists.
func (b *Backend) GetCompletedUploadObject(bucketName, key, uploadId string) (*Object, bool) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	done, ok := b.completedUploads[uploadId]
	if !ok || done.Bucket != bucketName || done.Key != key || done.ETag == "" {
		return nil, false
	}
	bucket, ok := b.buckets[bucketName]
	if !ok {
		return nil, false
	}
	versions, ok := bucket.Objects[key]
	if !ok {
		return nil, false
	}
	for _, v := range versions.Versions {
		if v.VersionId == done.VersionId && v.ETag == done.ETag {
			return snapshot(v), true
		}
	}
	return nil, false
}

// UpdateUpload runs fn with exclusive access to an in-progress upload, so
// callers can read parts and record final checksums without racing
// concurrent UploadPart calls.
func (b *Backend) UpdateUpload(uploadId string, fn func(*MultipartUpload) error) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	upload, ok := b.uploads[uploadId]
	if !ok {
		return ErrNoSuchUpload
	}
	return fn(upload)
}

// setPartChecksum stores the part checksum for the upload's algorithm.
func setPartChecksum(part *PartInfo, algorithm string, data Body) {
	value, ok := data.Checksum(algorithm)
	if !ok {
		return
	}
	switch strings.ToUpper(strings.TrimSpace(algorithm)) {
	case "CRC32":
		part.ChecksumCRC32 = value
	case "CRC32C":
		part.ChecksumCRC32C = value
	case "CRC64NVME":
		part.ChecksumCRC64NVME = value
	case "SHA1":
		part.ChecksumSHA1 = value
	case "SHA256":
		part.ChecksumSHA256 = value
	case "MD5":
		part.ChecksumMD5 = value
	case "SHA512":
		part.ChecksumSHA512 = value
	case "XXHASH3":
		part.ChecksumXXHASH3 = value
	case "XXHASH64":
		part.ChecksumXXHASH64 = value
	case "XXHASH128":
		part.ChecksumXXHASH128 = value
	}
}

// generateUploadIdLocked returns a new upload ID. IDs start with a
// fixed-width hex counter so they sort lexicographically in creation order:
// AWS lists uploads of the same key by ascending initiation time and pages
// them with upload-id-marker using lexicographic comparison, and this keeps
// both rules consistent. Caller must hold b.mu for writing.
func (b *Backend) generateUploadIdLocked() string {
	b.uploadSeq++
	return fmt.Sprintf("%016x", b.uploadSeq) + generateRandomID(12)
}

// UploadPart can replace an earlier part, but completion must name
// each selected part exactly once in strictly ascending order.
func orderedCompleteParts(parts []CompletePart) bool {
	for i := 1; i < len(parts); i++ {
		if parts[i-1].PartNumber >= parts[i].PartNumber {
			return false
		}
	}
	return true
}

// AbortMultipartUpload aborts a multipart upload.
func (b *Backend) AbortMultipartUpload(bucketName, key, uploadId string) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	// Retrying an abort of an issued upload is idempotent, including
	// when a completion won the race. Unknown IDs still fail.
	if done := b.completedUploads[uploadId]; done != nil && done.Bucket == bucketName &&
		done.Key == key {
		return nil
	}
	upload, ok := b.uploads[uploadId]
	if !ok {
		return ErrNoSuchUpload
	}

	if upload.Bucket != bucketName || upload.Key != key {
		return ErrNoSuchUpload
	}

	delete(b.uploads, uploadId)
	b.completedUploads[uploadId] = &completedUpload{Bucket: bucketName, Key: key}
	return nil
}

// ListMultipartUploadsOptions contains options for ListMultipartUploads.
type ListMultipartUploadsOptions struct {
	Prefix         string
	Delimiter      string
	KeyMarker      string
	UploadIdMarker string
	MaxUploads     int
}

// ListMultipartUploadsResult contains the result of ListMultipartUploads.
type ListMultipartUploadsInternalResult struct {
	Uploads            []*MultipartUpload
	CommonPrefixes     []string
	IsTruncated        bool
	NextKeyMarker      string
	NextUploadIdMarker string
}

// ListMultipartUploads lists in-progress multipart uploads.
func (b *Backend) ListMultipartUploads(
	bucketName string,
	opts ListMultipartUploadsOptions,
) (*ListMultipartUploadsInternalResult, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	if _, ok := b.buckets[bucketName]; !ok {
		return nil, ErrBucketNotFound
	}

	// Collect uploads for this bucket
	var uploads []*MultipartUpload
	for _, upload := range b.uploads {
		if upload.Bucket != bucketName {
			continue
		}
		uploads = append(uploads, upload)
	}

	// Sort by key, then by upload ID. Upload IDs are generated in
	// lexicographically increasing order, so for a single key this is also
	// ascending initiation time as AWS documents.
	sort.Slice(uploads, func(i, j int) bool {
		if uploads[i].Key != uploads[j].Key {
			return uploads[i].Key < uploads[j].Key
		}
		return uploads[i].UploadId < uploads[j].UploadId
	})

	// Build one ordered entry stream where each rolled-up common prefix
	// occupies a single slot; AWS counts CommonPrefixes toward MaxUploads.
	type uploadEntry struct {
		key          string
		upload       *MultipartUpload
		commonPrefix bool
	}
	var entries []uploadEntry
	lastPrefix := ""
	for _, upload := range uploads {
		if opts.Prefix != "" && !strings.HasPrefix(upload.Key, opts.Prefix) {
			continue
		}
		if opts.Delimiter != "" {
			subKey := upload.Key[len(opts.Prefix):]
			if idx := strings.Index(subKey, opts.Delimiter); idx != -1 {
				commonPrefix := opts.Prefix + subKey[:idx+len(opts.Delimiter)]
				if commonPrefix != lastPrefix {
					entries = append(entries, uploadEntry{key: commonPrefix, commonPrefix: true})
					lastPrefix = commonPrefix
				}
				continue
			}
		}
		entries = append(entries, uploadEntry{key: upload.Key, upload: upload})
	}

	// Apply markers: key-marker alone skips every upload of that key;
	// with upload-id-marker, uploads of the marker key with a greater
	// upload ID are included.
	startIdx := 0
	if opts.KeyMarker != "" {
		startIdx = len(entries)
		for i, e := range entries {
			if e.key > opts.KeyMarker ||
				(opts.UploadIdMarker != "" && !e.commonPrefix &&
					e.key == opts.KeyMarker && e.upload.UploadId > opts.UploadIdMarker) {
				startIdx = i
				break
			}
		}
	}
	entries = entries[startIdx:]

	// Apply max uploads limit
	maxUploads := opts.MaxUploads
	if maxUploads <= 0 {
		maxUploads = 1000
	}

	result := &ListMultipartUploadsInternalResult{}
	if len(entries) > maxUploads {
		result.IsTruncated = true
		entries = entries[:maxUploads]
	}
	if len(entries) > 0 {
		last := entries[len(entries)-1]
		result.NextKeyMarker = last.key
		if !last.commonPrefix {
			result.NextUploadIdMarker = last.upload.UploadId
		}
	}

	for _, e := range entries {
		if e.commonPrefix {
			result.CommonPrefixes = append(result.CommonPrefixes, e.key)
		} else {
			result.Uploads = append(result.Uploads, e.upload)
		}
	}

	return snapshot(result), nil
}

// ListPartsOptions contains options for ListParts.
type ListPartsOptions struct {
	PartNumberMarker int
	MaxParts         int
}

// ListPartsInternalResult contains the result of ListParts.
type ListPartsInternalResult struct {
	Parts                []*PartInfo
	IsTruncated          bool
	NextPartNumberMarker int
}

// ListParts lists parts that have been uploaded for a specific multipart upload.
func (b *Backend) ListParts(
	bucketName, key, uploadId string,
	opts ListPartsOptions,
) (*ListPartsInternalResult, *MultipartUpload, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	upload, ok := b.uploads[uploadId]
	if !ok {
		return nil, nil, ErrNoSuchUpload
	}

	if upload.Bucket != bucketName || upload.Key != key {
		return nil, nil, ErrNoSuchUpload
	}

	// Collect and sort parts
	var parts []*PartInfo
	for _, part := range upload.Parts {
		if part.PartNumber > opts.PartNumberMarker {
			parts = append(parts, part)
		}
	}

	sort.Slice(parts, func(i, j int) bool {
		return parts[i].PartNumber < parts[j].PartNumber
	})

	result := &ListPartsInternalResult{}

	// Apply max parts limit
	maxParts := opts.MaxParts
	if maxParts <= 0 {
		maxParts = 1000
	}

	if len(parts) > maxParts {
		result.IsTruncated = true
		parts = parts[:maxParts]
	}

	if len(parts) > 0 {
		result.NextPartNumberMarker = parts[len(parts)-1].PartNumber
	}
	result.Parts = parts
	return snapshot(result), snapshot(upload), nil
}

// CopyPart copies a part from an existing object.
func (b *Backend) CopyPart(
	srcBucket, srcKey, srcVersionId, dstBucket, dstKey, uploadId string,
	partNumber int,
	rangeStart, rangeEnd int64, // -1 means not specified
) (*PartInfo, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	// Verify upload exists
	upload, ok := b.uploads[uploadId]
	if !ok {
		return nil, ErrNoSuchUpload
	}

	if upload.Bucket != dstBucket || upload.Key != dstKey {
		return nil, ErrNoSuchUpload
	}

	// Validate part number (1-10000)
	if partNumber < 1 || partNumber > 10000 {
		return nil, ErrInvalidRequest
	}

	// Get source object
	srcBkt, ok := b.buckets[srcBucket]
	if !ok {
		return nil, ErrSourceBucketNotFound
	}

	srcVersions, ok := srcBkt.Objects[srcKey]
	if !ok || len(srcVersions.Versions) == 0 {
		return nil, ErrSourceObjectNotFound
	}

	var srcObj *Object
	if srcVersionId != "" {
		for _, v := range srcVersions.Versions {
			if v.VersionId == srcVersionId {
				srcObj = v
				break
			}
		}
		if srcObj == nil {
			return nil, ErrVersionNotFound
		}
		if srcObj.IsDeleteMarker {
			return nil, ErrCopySourceDeleteMarker
		}
	} else {
		srcObj = srcVersions.getCurrentVisibleVersion()
		if srcObj == nil {
			return nil, ErrSourceObjectNotFound
		}
	}

	data, err := srcObj.CopyRange(rangeStart, rangeEnd)
	if err != nil {
		return nil, err
	}
	part := newPart(partNumber, data, upload.ChecksumAlgorithm)
	upload.Parts[partNumber] = part
	return snapshot(part), nil
}

// CopyRange returns the inclusive range of this immutable object snapshot.
// A negative start means that no copy range was requested.
func (o *Object) CopyRange(start, end int64) (Body, error) {
	if start < 0 {
		start, end = 0, o.Size-1
	} else {
		if end < 0 {
			end = o.Size - 1
		}
		if start > end || end >= o.Size || end >= o.Body().Size() {
			return Body{}, ErrInvalidRange
		}
	}
	if end-start+1 > MaxCopySize {
		return Body{}, ErrCopyTooLarge
	}
	return o.Body().Slice(start, end+1), nil
}

// UploadSettings returns creation parameters without copying existing parts
// on every write. Scope the lookup to the destination before disclosing SSE
// and checksum settings.
func (b *Backend) UploadSettings(bucket, key, id string) *MultipartUpload {
	b.mu.RLock()
	defer b.mu.RUnlock()
	upload := b.uploads[id]
	if upload == nil || upload.Bucket != bucket || upload.Key != key {
		return nil
	}
	settings := *upload
	settings.Parts = nil
	return snapshot(&settings)
}

// GetUpload returns a multipart upload by its upload ID.
func (b *Backend) GetUpload(uploadId string) (*MultipartUpload, bool) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	upload, ok := b.uploads[uploadId]
	return snapshot(upload), ok
}

// ObjectPart describes the part at its position in an upload or completed object.
func (uploadedPart *PartInfo) ObjectPart(number int) ObjectPart {
	return ObjectPart{
		PartNumber:        number,
		Size:              uploadedPart.Size,
		ETag:              uploadedPart.ETag,
		ChecksumCRC32:     uploadedPart.ChecksumCRC32,
		ChecksumCRC32C:    uploadedPart.ChecksumCRC32C,
		ChecksumCRC64NVME: uploadedPart.ChecksumCRC64NVME,
		ChecksumSHA1:      uploadedPart.ChecksumSHA1,
		ChecksumSHA256:    uploadedPart.ChecksumSHA256,
		ChecksumMD5:       uploadedPart.ChecksumMD5,
		ChecksumSHA512:    uploadedPart.ChecksumSHA512,
		ChecksumXXHASH3:   uploadedPart.ChecksumXXHASH3,
		ChecksumXXHASH64:  uploadedPart.ChecksumXXHASH64,
		ChecksumXXHASH128: uploadedPart.ChecksumXXHASH128,
	}
}
