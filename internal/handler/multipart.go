package handler

import (
	"bytes"
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/yashikota/minis3/internal/backend"
)

func normalizeChecksumType(algorithm, checksumType string) string {
	algorithm = strings.ToUpper(strings.TrimSpace(algorithm))
	checksumType = strings.ToUpper(strings.TrimSpace(checksumType))
	if checksumType != "" {
		return checksumType
	}
	switch algorithm {
	case "CRC32", "CRC32C", "SHA1", "SHA256", "SHA512", "MD5", "XXHASH3", "XXHASH64", "XXHASH128":
		return "COMPOSITE"
	default:
		return "FULL_OBJECT"
	}
}

func checksumFromCompletePart(algorithm string, p backend.CompletePart) string {
	switch strings.ToUpper(algorithm) {
	case "CRC32":
		return p.ChecksumCRC32
	case "CRC32C":
		return p.ChecksumCRC32C
	case "CRC64NVME":
		return p.ChecksumCRC64NVME
	case "SHA1":
		return p.ChecksumSHA1
	case "SHA256":
		return p.ChecksumSHA256
	case "MD5":
		return p.ChecksumMD5
	case "SHA512":
		return p.ChecksumSHA512
	case "XXHASH3":
		return p.ChecksumXXHASH3
	case "XXHASH64":
		return p.ChecksumXXHASH64
	case "XXHASH128":
		return p.ChecksumXXHASH128
	default:
		return ""
	}
}

func checksumFromPartInfo(algorithm string, p *backend.PartInfo) string {
	if p == nil {
		return ""
	}
	switch strings.ToUpper(algorithm) {
	case "CRC32":
		return p.ChecksumCRC32
	case "CRC32C":
		return p.ChecksumCRC32C
	case "CRC64NVME":
		return p.ChecksumCRC64NVME
	case "SHA1":
		return p.ChecksumSHA1
	case "SHA256":
		return p.ChecksumSHA256
	case "MD5":
		return p.ChecksumMD5
	case "SHA512":
		return p.ChecksumSHA512
	case "XXHASH3":
		return p.ChecksumXXHASH3
	case "XXHASH64":
		return p.ChecksumXXHASH64
	case "XXHASH128":
		return p.ChecksumXXHASH128
	default:
		return ""
	}
}

func checksumFromCompleteHeaders(algorithm string, r *http.Request) string {
	for _, c := range checksumHeaders {
		if strings.EqualFold(algorithm, c.algorithm) {
			return r.Header.Get(c.header)
		}
	}
	return ""
}

func setUploadFinalChecksum(upload *backend.MultipartUpload, algorithm, value string) {
	switch strings.ToUpper(algorithm) {
	case "CRC32":
		upload.ChecksumCRC32 = value
	case "CRC32C":
		upload.ChecksumCRC32C = value
	case "CRC64NVME":
		upload.ChecksumCRC64NVME = value
	case "SHA1":
		upload.ChecksumSHA1 = value
	case "SHA256":
		upload.ChecksumSHA256 = value
	case "MD5":
		upload.ChecksumMD5 = value
	case "SHA512":
		upload.ChecksumSHA512 = value
	case "XXHASH3":
		upload.ChecksumXXHASH3 = value
	case "XXHASH64":
		upload.ChecksumXXHASH64 = value
	case "XXHASH128":
		upload.ChecksumXXHASH128 = value
	}
}

func validateMultipartSSECustomerHeaders(
	upload *backend.MultipartUpload,
	r *http.Request,
) (string, string) {
	if upload == nil || upload.SSECustomerAlgorithm == "" {
		return "", ""
	}

	reqAlgo := r.Header.Get("x-amz-server-side-encryption-customer-algorithm")
	reqKeyMD5 := r.Header.Get("x-amz-server-side-encryption-customer-key-md5")
	if reqAlgo == "" || reqKeyMD5 == "" {
		return "InvalidArgument",
			"The SSE-C key provided does not match the key used to initiate the upload."
	}
	if !strings.EqualFold(reqAlgo, upload.SSECustomerAlgorithm) ||
		reqKeyMD5 != upload.SSECustomerKeyMD5 {
		return "InvalidArgument",
			"The SSE-C key provided does not match the key used to initiate the upload."
	}
	return "", ""
}

func validateCopySourceSSECustomerHeaders(
	source *backend.Object,
	r *http.Request,
) (string, string) {
	if source == nil || source.SSECustomerAlgorithm == "" {
		return "", ""
	}

	reqAlgo := r.Header.Get("x-amz-copy-source-server-side-encryption-customer-algorithm")
	reqKeyMD5 := r.Header.Get("x-amz-copy-source-server-side-encryption-customer-key-md5")
	if reqAlgo == "" || reqKeyMD5 == "" {
		return "InvalidArgument",
			"The SSE-C key provided for the copy source is invalid."
	}
	if !strings.EqualFold(reqAlgo, source.SSECustomerAlgorithm) ||
		reqKeyMD5 != source.SSECustomerKeyMD5 {
		return "InvalidArgument",
			"The SSE-C key provided for the copy source is invalid."
	}
	return "", ""
}

func computeCompositeChecksum(algorithm string, partChecksums []string) (string, bool) {
	algorithm = strings.ToUpper(algorithm)
	if len(partChecksums) == 0 {
		return "", false
	}
	if normalizeChecksumType(algorithm, "") != "COMPOSITE" {
		return "", false
	}
	decoded := make([]byte, 0, len(partChecksums)*32)
	for _, v := range partChecksums {
		b, err := base64.StdEncoding.DecodeString(v)
		if err != nil {
			return "", false
		}
		decoded = append(decoded, b...)
	}
	sum, ok := backend.ComputeChecksumBase64(algorithm, decoded)
	if !ok {
		return "", false
	}
	return sum + "-" + strconv.Itoa(len(partChecksums)), true
}

func computeFullObjectChecksum(algorithm string, data []byte) (string, bool) {
	return backend.ComputeChecksumBase64(algorithm, data)
}

// handleCreateMultipartUpload handles CreateMultipartUpload requests.
func (h *Handler) handleCreateMultipartUpload(
	w http.ResponseWriter,
	r *http.Request,
	bucketName, key string,
) {
	if code, msg := validateTaggingHeader(r.Header.Get("x-amz-tagging")); code != "" {
		backend.WriteError(w, http.StatusBadRequest, code, msg)
		return
	}
	opts := backend.CreateMultipartUploadOptions{
		ContentType:        r.Header.Get("Content-Type"),
		Owner:              h.requesterOwner(r),
		Metadata:           extractMetadata(r),
		Tags:               parseTaggingHeader(r.Header.Get("x-amz-tagging")),
		CacheControl:       r.Header.Get("Cache-Control"),
		Expires:            parseExpires(r.Header.Get("Expires")),
		ContentEncoding:    r.Header.Get("Content-Encoding"),
		ContentLanguage:    r.Header.Get("Content-Language"),
		ContentDisposition: r.Header.Get("Content-Disposition"),
	}
	var metadataBytes int
	for k, v := range opts.Metadata {
		metadataBytes += len(k) + len(v)
	}
	if metadataBytes > 2048 {
		backend.WriteDetailedError(w, 400, backend.ErrorResponse{Code: "MetadataTooLarge", Message: "Your metadata headers exceed the maximum allowed metadata size", Size: metadataBytes, MaxSizeAllowed: 2048})
		return
	}
	if redirect := r.Header.Get("x-amz-website-redirect-location"); redirect != "" {
		if !strings.HasPrefix(redirect, "/") && !strings.HasPrefix(redirect, "http://") && !strings.HasPrefix(redirect, "https://") {
			backend.WriteError(w, 400, "InvalidRedirectLocation", "The website redirect location must have a prefix of 'http://' or 'https://' or '/'.")
			return
		}
		opts.WebsiteRedirectLocation = redirect
	}
	bucketOwnership := backend.ObjectOwnershipObjectWriter
	if bucket, ok := h.backend.GetBucket(bucketName); ok && bucket.ObjectOwnership != "" {
		bucketOwnership = bucket.ObjectOwnership
	}
	grantHeadersPresent := r.Header.Get("x-amz-grant-full-control") != "" ||
		r.Header.Get("x-amz-grant-read") != "" ||
		r.Header.Get("x-amz-grant-write") != "" ||
		r.Header.Get("x-amz-grant-read-acp") != "" ||
		r.Header.Get("x-amz-grant-write-acp") != ""
	if strings.EqualFold(bucketOwnership, backend.ObjectOwnershipBucketOwnerEnforced) &&
		(grantHeadersPresent ||
			(r.Header.Get("x-amz-acl") != "" &&
				!strings.EqualFold(r.Header.Get("x-amz-acl"), string(backend.ACLBucketOwnerFull)))) {
		backend.WriteError(
			w,
			http.StatusBadRequest,
			"AccessControlListNotSupported",
			"The bucket does not allow ACLs",
		)
		return
	}
	if strings.EqualFold(bucketOwnership, backend.ObjectOwnershipBucketOwnerEnforced) {
		opts.Owner = h.bucketOwner(bucketName)
	} else if strings.EqualFold(bucketOwnership, backend.ObjectOwnershipBucketOwnerPreferred) &&
		strings.EqualFold(r.Header.Get("x-amz-acl"), string(backend.ACLBucketOwnerFull)) {
		opts.Owner = h.bucketOwner(bucketName)
	}
	checksumAlgo := r.Header.Get("x-amz-checksum-algorithm")
	if checksumAlgo == "" {
		checksumAlgo = r.Header.Get("x-amz-sdk-checksum-algorithm")
	}
	if checksumAlgo != "" {
		checksumAlgo = strings.ToUpper(checksumAlgo)
		opts.ChecksumAlgorithm = checksumAlgo
	}
	if checksumType := r.Header.Get("x-amz-checksum-type"); checksumType != "" {
		opts.ChecksumType = strings.ToUpper(checksumType)
	}
	if msg := validateMultipartChecksumMode(checksumAlgo, opts.ChecksumType); msg != "" {
		backend.WriteError(w, http.StatusBadRequest, "InvalidRequest", msg)
		return
	}
	if checksumAlgo != "" {
		opts.ChecksumType = normalizeChecksumType(checksumAlgo, opts.ChecksumType)
	}
	if v := r.Header.Get("x-amz-checksum-crc32"); v != "" {
		opts.ChecksumCRC32 = v
	}
	if v := r.Header.Get("x-amz-checksum-crc32c"); v != "" {
		opts.ChecksumCRC32C = v
	}
	if v := r.Header.Get("x-amz-checksum-crc64nvme"); v != "" {
		opts.ChecksumCRC64NVME = v
	}
	if v := r.Header.Get("x-amz-checksum-sha1"); v != "" {
		opts.ChecksumSHA1 = v
	}
	if v := r.Header.Get("x-amz-checksum-sha256"); v != "" {
		opts.ChecksumSHA256 = v
	}

	// Extract Object Lock headers
	if lockMode := r.Header.Get("x-amz-object-lock-mode"); lockMode != "" {
		opts.RetentionMode = lockMode
	}
	if retainUntil := r.Header.Get("x-amz-object-lock-retain-until-date"); retainUntil != "" {
		t, parseErr := backend.ParseRetainUntilDate(retainUntil)
		if parseErr != nil {
			backend.WriteError(
				w,
				http.StatusBadRequest,
				"InvalidArgument",
				"Invalid x-amz-object-lock-retain-until-date header. Expected RFC3339 format.",
			)
			return
		}
		t = t.UTC().Truncate(time.Second)
		opts.RetainUntilDate = &t
	}
	if legalHold := r.Header.Get("x-amz-object-lock-legal-hold"); legalHold != "" {
		opts.LegalHoldStatus = legalHold
	}

	// Extract Storage Class header
	if storageClass := r.Header.Get("x-amz-storage-class"); storageClass != "" {
		if code, msg := validateStorageClass(storageClass); code != "" {
			backend.WriteError(w, http.StatusBadRequest, code, msg)
			return
		}
		opts.StorageClass = storageClass
	}

	// Validate Server-Side Encryption headers
	if errCode, errMsg := validateSSEHeaders(r); errCode != "" {
		backend.WriteError(w, http.StatusBadRequest, errCode, errMsg)
		return
	}

	// Extract Server-Side Encryption headers
	if sse := r.Header.Get("x-amz-server-side-encryption"); sse != "" {
		opts.ServerSideEncryption = sse
	}
	if sseKmsKeyId := r.Header.Get(
		"x-amz-server-side-encryption-aws-kms-key-id",
	); sseKmsKeyId != "" {
		opts.SSEKMSKeyId = sseKmsKeyId
	}
	// SSE-C headers
	if sseCA := r.Header.Get("x-amz-server-side-encryption-customer-algorithm"); sseCA != "" {
		opts.SSECustomerAlgorithm = sseCA
	}
	if sseCKMD5 := r.Header.Get("x-amz-server-side-encryption-customer-key-md5"); sseCKMD5 != "" {
		opts.SSECustomerKeyMD5 = sseCKMD5
	}

	upload, err := h.hooks.createMultipartUpload(h, bucketName, key, opts)
	if err != nil {
		if errors.Is(err, backend.ErrBucketNotFound) {
			backend.WriteError(
				w,
				http.StatusNotFound,
				"NoSuchBucket",
				"The specified bucket does not exist.",
			)
		} else if errors.Is(err, backend.ErrInvalidRequest) {
			backend.WriteError(
				w,
				http.StatusBadRequest,
				"InvalidRequest",
				"Bucket is missing ObjectLockConfiguration",
			)
		} else {
			backend.WriteError(w, http.StatusInternalServerError, "InternalError", err.Error())
		}
		return
	}

	resp := backend.InitiateMultipartUploadResult{
		Xmlns:             backend.S3Xmlns,
		Bucket:            bucketName,
		Key:               key,
		UploadId:          upload.UploadId,
		ChecksumAlgorithm: upload.ChecksumAlgorithm,
		ChecksumType:      upload.ChecksumType,
	}

	// Return SSE headers
	if upload.ServerSideEncryption != "" {
		w.Header().Set("x-amz-server-side-encryption", upload.ServerSideEncryption)
	}
	if upload.SSEKMSKeyId != "" {
		w.Header().Set("x-amz-server-side-encryption-aws-kms-key-id", upload.SSEKMSKeyId)
	}
	if upload.SSECustomerAlgorithm != "" {
		w.Header().
			Set("x-amz-server-side-encryption-customer-algorithm", upload.SSECustomerAlgorithm)
	}
	if upload.SSECustomerKeyMD5 != "" {
		w.Header().Set("x-amz-server-side-encryption-customer-key-md5", upload.SSECustomerKeyMD5)
	}
	if upload.ChecksumAlgorithm != "" {
		w.Header().Set("x-amz-checksum-algorithm", upload.ChecksumAlgorithm)
	}
	if upload.ChecksumType != "" {
		w.Header().Set("x-amz-checksum-type", upload.ChecksumType)
	}

	w.Header().Set("Content-Type", "application/xml")
	_, _ = w.Write([]byte(xml.Header))
	output, err := h.hooks.xmlMarshal(resp)
	if err != nil {
		backend.WriteError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	_, _ = w.Write(output)
}

// handleUploadPart handles UploadPart requests.
func (h *Handler) handleUploadPart(
	w http.ResponseWriter,
	r *http.Request,
	bucketName, key string,
) {
	query := r.URL.Query()
	uploadId := query.Get("uploadId")
	partNumberStr := query.Get("partNumber")

	partNumber, err := strconv.Atoi(partNumberStr)
	if err != nil || partNumber < 1 || partNumber > 10000 {
		backend.WriteInvalidArgument(w, "partNumber", &partNumberStr, "Part number must be an integer between 1 and 10000, inclusive")
		return
	}

	// Validate SSE-C headers against the upload's SSE-C config
	if errCode, errMsg := validateSSEHeaders(r); errCode != "" {
		backend.WriteError(w, http.StatusBadRequest, errCode, errMsg)
		return
	}
	if upload, ok := h.backend.GetUpload(uploadId); ok && upload.SSECustomerAlgorithm != "" {
		if errCode, errMsg := validateMultipartSSECustomerHeaders(upload, r); errCode != "" {
			backend.WriteError(w, http.StatusBadRequest, errCode, errMsg)
			return
		}
	}

	var data []byte
	var trailer http.Header
	if isAWSChunkedEncoding(r.Header.Get("Content-Encoding")) {
		data, trailer, err = decodeAWSChunkedBodyWithTrailer(r.Body)
	} else {
		data, err = h.hooks.readAll(r.Body)
	}
	if err != nil {
		backend.WriteError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	defer func() { _ = r.Body.Close() }()

	if hash := r.Header.Get("x-amz-content-sha256"); len(hash) == sha256.Size*2 {
		sum := sha256.Sum256(data)
		if !strings.EqualFold(hash, hex.EncodeToString(sum[:])) {
			backend.WriteError(w, 400, "XAmzContentSHA256Mismatch", "The provided 'x-amz-content-sha256' header does not match what was computed.")
			return
		}
	}
	if _, present := r.Header["Content-Md5"]; present {
		v := r.Header.Get("Content-MD5")
		if code, msg := validateContentMD5(v, data); code != "" {
			detail := backend.ErrorResponse{Code: code, Message: msg}
			if code == "BadDigest" {
				sum := md5.Sum(data)
				detail.CalculatedDigest = base64.StdEncoding.EncodeToString(sum[:])
				detail.ExpectedDigest = v
			} else {
				detail.ContentMD5 = v
			}
			backend.WriteDetailedError(w, http.StatusBadRequest, detail)
			return
		}
	}
	upload, _ := h.backend.GetUpload(uploadId)
	if msg := validatePartChecksumHeaders(upload, r.Header, trailer); msg != "" {
		backend.WriteError(w, http.StatusBadRequest, "InvalidRequest", msg)
		return
	}
	if code, msg := verifyChecksums(r.Header, trailer, data); code != "" {
		backend.WriteError(w, http.StatusBadRequest, code, msg)
		return
	}

	part, err := h.hooks.uploadPart(h, bucketName, key, uploadId, partNumber, data)
	if err != nil {
		if errors.Is(err, backend.ErrNoSuchUpload) {
			backend.WriteError(
				w,
				http.StatusNotFound,
				"NoSuchUpload",
				noSuchUploadMessage,
			)
		} else {
			backend.WriteError(w, http.StatusInternalServerError, "InternalError", err.Error())
		}
		return
	}

	w.Header().Set("ETag", part.ETag)
	if upload != nil && upload.ChecksumAlgorithm == "" {
		for _, c := range checksumHeaders {
			if value := r.Header.Get(c.header); value != "" {
				w.Header().Set(c.header, value)
			} else if value := trailer.Get(c.header); value != "" {
				w.Header().Set(c.header, value)
			}
		}
	}
	for _, c := range checksumHeaders {
		if value := checksumFromPartInfo(c.algorithm, part); value != "" {
			w.Header().Set(c.header, value)
		}
	}

	// Return SSE headers from the multipart upload
	if upload != nil {
		if upload.ServerSideEncryption != "" {
			w.Header().Set("x-amz-server-side-encryption", upload.ServerSideEncryption)
		}
		if upload.SSEKMSKeyId != "" {
			w.Header().Set("x-amz-server-side-encryption-aws-kms-key-id", upload.SSEKMSKeyId)
		}
		if upload.SSECustomerAlgorithm != "" {
			w.Header().
				Set("x-amz-server-side-encryption-customer-algorithm", upload.SSECustomerAlgorithm)
		}
		if upload.SSECustomerKeyMD5 != "" {
			w.Header().
				Set("x-amz-server-side-encryption-customer-key-md5", upload.SSECustomerKeyMD5)
		}
	}

	w.WriteHeader(http.StatusOK)
}

// handleCompleteMultipartUpload handles CompleteMultipartUpload requests.
func (h *Handler) handleCompleteMultipartUpload(
	w http.ResponseWriter,
	r *http.Request,
	bucketName, key string,
) {
	uploadId := r.URL.Query().Get("uploadId")
	body, err := h.hooks.readAll(r.Body)
	if err != nil {
		backend.WriteError(
			w,
			http.StatusBadRequest,
			"InvalidRequest",
			"Failed to read request body",
		)
		return
	}
	defer func() { _ = r.Body.Close() }()

	if len(body) == 0 {
		backend.WriteError(w, http.StatusBadRequest, "InvalidRequest", "You must specify at least one part")
		return
	}
	var completeReq backend.CompleteMultipartUploadRequest
	if err := xml.Unmarshal(body, &completeReq); err != nil || len(completeReq.Parts) == 0 {
		backend.WriteError(w, http.StatusBadRequest, "MalformedXML", "The XML you provided was not well-formed or did not validate against our published schema")
		return
	}
	for _, p := range completeReq.Parts {
		if p.PartNumber <= 0 {
			value := strconv.Itoa(p.PartNumber)
			backend.WriteInvalidArgument(w, "PartNumber", &value, "PartNumber must be >= 1")
			return
		}
		if invalid := invalidPartChecksums(p); invalid != "" {
			backend.WriteInvalidArgument(w, "Checksum", &invalid, "Invalid Base64 or multiple checksums present in request")
			return
		}
	}
	if v := r.Header.Get("If-None-Match"); v != "" && v != "*" {
		backend.WriteDetailedError(w, http.StatusNotImplemented, backend.ErrorResponse{Code: "NotImplemented", Message: "A header you provided implies functionality that is not implemented", Header: "If-None-Match", AdditionalMessage: "We don't accept the provided value of If-None-Match header for this API"})
		return
	}
	check := func(etag string, u *backend.MultipartUpload, parts []backend.CompletePart) error {
		return validateCompletion(r, etag, u, parts)
	}
	obj, err := h.hooks.completeMultipartUpload(h, bucketName, key, uploadId, completeReq.Parts, check)
	if err != nil {
		var failure *completionError
		if errors.As(err, &failure) {
			backend.WriteError(w, failure.status, failure.code, failure.message)
			return
		}
		if errors.Is(err, backend.ErrNoSuchUpload) {
			// S3 treats repeated completion of the same upload as idempotent
			// success while the object it produced still exists. Unknown
			// upload IDs stay NoSuchUpload even if the key exists.
			if completed, ok := h.hooks.getCompletedUploadObject(h, bucketName, key, uploadId); ok {
				obj = completed
			} else {
				backend.WriteError(
					w,
					http.StatusNotFound,
					"NoSuchUpload",
					noSuchUploadMessage,
				)
				return
			}
		} else if errors.Is(err, backend.ErrInvalidPart) || errors.Is(err, backend.ErrEntityTooSmall) || errors.Is(err, backend.ErrInvalidPartOrder) {
			detail := backend.ErrorResponse{Code: "InvalidPart", Message: "One or more of the specified parts could not be found.  The part may not have been uploaded, or the specified entity tag may not match the part's entity tag.", UploadId: uploadId}
			if errors.Is(err, backend.ErrInvalidPartOrder) {
				detail.Code = "InvalidPartOrder"
				detail.Message = "The list of parts was not in ascending order. Parts must be ordered by part number."
			}
			var part *backend.MultipartPartError
			if errors.As(err, &part) {
				detail.PartNumber = part.Number
				detail.ETag = part.ETag
			}
			if errors.Is(err, backend.ErrEntityTooSmall) {
				detail.Code = "EntityTooSmall"
				detail.Message = "Your proposed upload is smaller than the minimum allowed size"
				detail.UploadId = ""
				detail.MinSizeAllowed = 5 << 20
				if part != nil {
					detail.ProposedSize = &part.Size
				}
			}
			backend.WriteDetailedError(w, http.StatusBadRequest, detail)
			return
		} else if errors.Is(err, backend.ErrBucketNotFound) {
			backend.WriteError(
				w,
				http.StatusNotFound,
				"NoSuchBucket",
				"The specified bucket does not exist.",
			)
			return
		} else if errors.Is(err, backend.ErrInvalidRequest) {
			backend.WriteError(
				w,
				http.StatusBadRequest,
				"InvalidRequest",
				"Bucket is missing ObjectLockConfiguration",
			)
			return
		} else if errors.Is(err, backend.ErrBadDigest) {
			backend.WriteError(
				w,
				http.StatusBadRequest,
				"BadDigest",
				"The Content-MD5 you specified did not match what we received.",
			)
			return
		} else {
			backend.WriteError(w, http.StatusInternalServerError, "InternalError", err.Error())
			return
		}
	}

	// Build location URL
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	location := scheme + "://" + r.Host + "/" + bucketName + "/" + url.QueryEscape(key)

	resp := backend.CompleteMultipartUploadResult{
		Xmlns:             backend.S3Xmlns,
		Location:          location,
		Bucket:            bucketName,
		Key:               key,
		ETag:              obj.ETag,
		ChecksumCRC32:     obj.ChecksumCRC32,
		ChecksumCRC32C:    obj.ChecksumCRC32C,
		ChecksumCRC64NVME: obj.ChecksumCRC64NVME,
		ChecksumSHA1:      obj.ChecksumSHA1,
		ChecksumSHA256:    obj.ChecksumSHA256,
		ChecksumMD5:       obj.ChecksumMD5,
		ChecksumSHA512:    obj.ChecksumSHA512,
		ChecksumXXHASH3:   obj.ChecksumXXHASH3,
		ChecksumXXHASH64:  obj.ChecksumXXHASH64,
		ChecksumXXHASH128: obj.ChecksumXXHASH128,
		ChecksumType:      obj.ChecksumType,
	}

	// Add version ID header if versioning is enabled
	if obj.VersionId != backend.NullVersionId {
		w.Header().Set("x-amz-version-id", obj.VersionId)
	}

	// Return SSE headers
	setStorageAndEncryptionHeaders(w, obj)
	setChecksumResponseHeaders(w, obj)

	w.Header().Set("Content-Type", "application/xml")
	_, _ = w.Write([]byte(xml.Header))
	output, err := h.hooks.xmlMarshal(resp)
	if err != nil {
		backend.WriteError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	_, _ = w.Write(output)
}

// handleAbortMultipartUpload handles AbortMultipartUpload requests.
func (h *Handler) handleAbortMultipartUpload(
	w http.ResponseWriter,
	r *http.Request,
	bucketName, key string,
) {
	uploadId := r.URL.Query().Get("uploadId")

	err := h.hooks.abortMultipartUpload(h, bucketName, key, uploadId)
	if err != nil {
		if errors.Is(err, backend.ErrNoSuchUpload) {
			backend.WriteError(
				w,
				http.StatusNotFound,
				"NoSuchUpload",
				noSuchUploadMessage,
			)
		} else {
			backend.WriteError(w, http.StatusInternalServerError, "InternalError", err.Error())
		}
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// handleListMultipartUploads handles ListMultipartUploads requests.
func (h *Handler) handleListMultipartUploads(
	w http.ResponseWriter,
	r *http.Request,
	bucketName string,
) {
	query := r.URL.Query()

	maxUploads, msg := multipartListInt(query, "max-uploads", 1000)
	if msg != "" {
		v := query.Get("max-uploads")
		backend.WriteInvalidArgument(w, "max-uploads", &v, msg)
		return
	}
	maxUploads = min(maxUploads, 1000)
	encoding := query.Get("encoding-type")
	if encoding != "" && encoding != "url" {
		backend.WriteInvalidArgument(w, "encoding-type", &encoding, "Invalid Encoding Method specified in Request")
		return
	}
	if marker := query.Get("upload-id-marker"); marker != "" && query.Get("key-marker") != "" {
		if u, ok := h.backend.GetUpload(marker); !ok || u.Bucket != bucketName {
			backend.WriteInvalidArgument(w, "upload-id-marker", &marker, "Invalid uploadId marker")
			return
		}
	}
	encode := func(v string) string {
		if encoding == "url" {
			return strings.ReplaceAll(s3URLEncode(v), "%20", "+")
		}
		return v
	}
	opts := backend.ListMultipartUploadsOptions{
		Prefix:         query.Get("prefix"),
		Delimiter:      query.Get("delimiter"),
		KeyMarker:      query.Get("key-marker"),
		UploadIdMarker: query.Get("upload-id-marker"),
		MaxUploads:     maxUploads,
	}

	result, err := h.hooks.listMultipartUploads(h, bucketName, opts)
	if err != nil {
		if errors.Is(err, backend.ErrBucketNotFound) {
			backend.WriteError(
				w,
				http.StatusNotFound,
				"NoSuchBucket",
				"The specified bucket does not exist.",
			)
		} else {
			backend.WriteError(w, http.StatusInternalServerError, "InternalError", err.Error())
		}
		return
	}

	if maxUploads == 0 {
		result = &backend.ListMultipartUploadsInternalResult{}
	}
	resp := backend.ListMultipartUploadsResult{
		Xmlns:              backend.S3Xmlns,
		Bucket:             bucketName,
		KeyMarker:          encode(opts.KeyMarker),
		UploadIdMarker:     opts.UploadIdMarker,
		NextKeyMarker:      encode(result.NextKeyMarker),
		NextUploadIdMarker: result.NextUploadIdMarker,
		MaxUploads:         maxUploads,
		EncodingType:       encoding,
		IsTruncated:        result.IsTruncated,
		Prefix:             encode(opts.Prefix),
		Delimiter:          encode(opts.Delimiter),
	}

	for _, upload := range result.Uploads {
		initiator := upload.Initiator
		if initiator == nil {
			initiator = backend.DefaultOwner()
		}
		owner := upload.Owner
		if owner == nil {
			owner = backend.DefaultOwner()
		}
		storageClass := upload.StorageClass
		if storageClass == "" {
			storageClass = "STANDARD"
		}
		resp.Uploads = append(resp.Uploads, backend.UploadInfo{
			Key:               encode(upload.Key),
			UploadId:          upload.UploadId,
			Initiator:         initiator,
			Owner:             owner,
			StorageClass:      storageClass,
			Initiated:         upload.Initiated,
			ChecksumAlgorithm: upload.ChecksumAlgorithm,
			ChecksumType:      upload.ChecksumType,
		})
	}

	for _, cp := range result.CommonPrefixes {
		resp.CommonPrefixes = append(resp.CommonPrefixes, backend.CommonPrefix{
			Prefix: encode(cp),
		})
	}

	w.Header().Set("Content-Type", "application/xml")
	_, _ = w.Write([]byte(xml.Header))
	output, err := h.hooks.xmlMarshal(resp)
	if err != nil {
		backend.WriteError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	_, _ = w.Write(output)
}

// handleListParts handles ListParts requests.
func (h *Handler) handleListParts(
	w http.ResponseWriter,
	r *http.Request,
	bucketName, key string,
) {
	query := r.URL.Query()
	uploadId := query.Get("uploadId")

	partNumberMarker, msg := multipartListInt(query, "part-number-marker", 0)
	if msg != "" {
		v := query.Get("part-number-marker")
		backend.WriteInvalidArgument(w, "part-number-marker", &v, msg)
		return
	}
	maxParts, msg := multipartListInt(query, "max-parts", 1000)
	if msg != "" {
		v := query.Get("max-parts")
		backend.WriteInvalidArgument(w, "max-parts", &v, msg)
		return
	}
	maxParts = min(maxParts, 1000)
	opts := backend.ListPartsOptions{
		PartNumberMarker: partNumberMarker,
		MaxParts:         maxParts,
	}

	result, upload, err := h.hooks.listParts(h, bucketName, key, uploadId, opts)
	if err != nil {
		if errors.Is(err, backend.ErrNoSuchUpload) {
			backend.WriteError(
				w,
				http.StatusNotFound,
				"NoSuchUpload",
				noSuchUploadMessage,
			)
		} else {
			backend.WriteError(w, http.StatusInternalServerError, "InternalError", err.Error())
		}
		return
	}

	initiator := upload.Initiator
	if initiator == nil {
		initiator = backend.DefaultOwner()
	}
	owner := upload.Owner
	if owner == nil {
		owner = backend.DefaultOwner()
	}
	storageClass := upload.StorageClass
	if storageClass == "" {
		storageClass = "STANDARD"
	}
	if maxParts == 0 {
		result = &backend.ListPartsInternalResult{}
	}
	resp := backend.ListPartsResult{
		Xmlns:                backend.S3Xmlns,
		Bucket:               bucketName,
		Key:                  key,
		UploadId:             uploadId,
		Initiator:            initiator,
		Owner:                owner,
		StorageClass:         storageClass,
		PartNumberMarker:     partNumberMarker,
		NextPartNumberMarker: result.NextPartNumberMarker,
		MaxParts:             maxParts,
		ChecksumAlgorithm:    upload.ChecksumAlgorithm,
		ChecksumType:         upload.ChecksumType,
		IsTruncated:          result.IsTruncated,
	}

	for _, part := range result.Parts {
		resp.Parts = append(resp.Parts, backend.PartItem{
			PartNumber:        part.PartNumber,
			LastModified:      part.LastModified,
			ETag:              part.ETag,
			Size:              part.Size,
			ChecksumCRC32:     part.ChecksumCRC32,
			ChecksumCRC32C:    part.ChecksumCRC32C,
			ChecksumCRC64NVME: part.ChecksumCRC64NVME,
			ChecksumSHA1:      part.ChecksumSHA1,
			ChecksumSHA256:    part.ChecksumSHA256,
			ChecksumMD5:       part.ChecksumMD5,
			ChecksumSHA512:    part.ChecksumSHA512,
			ChecksumXXHASH3:   part.ChecksumXXHASH3,
			ChecksumXXHASH64:  part.ChecksumXXHASH64,
			ChecksumXXHASH128: part.ChecksumXXHASH128,
		})
	}

	w.Header().Set("Content-Type", "application/xml")
	_, _ = w.Write([]byte(xml.Header))
	output, err := h.hooks.xmlMarshal(resp)
	if err != nil {
		backend.WriteError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	_, _ = w.Write(output)
}

// handleUploadPartCopy handles UploadPartCopy requests.
func (h *Handler) handleUploadPartCopy(
	w http.ResponseWriter,
	r *http.Request,
	bucketName, key, copySource string,
) {
	query := r.URL.Query()
	uploadId := query.Get("uploadId")
	partNumberStr := query.Get("partNumber")

	partNumber, err := strconv.Atoi(partNumberStr)
	if err != nil || partNumber < 1 || partNumber > 10000 {
		backend.WriteInvalidArgument(w, "partNumber", &partNumberStr, "Part number must be an integer between 1 and 10000, inclusive")
		return
	}

	if errCode, errMsg := validateSSEHeaders(r); errCode != "" {
		backend.WriteError(w, http.StatusBadRequest, errCode, errMsg)
		return
	}
	if upload, ok := h.backend.GetUpload(uploadId); ok && upload.SSECustomerAlgorithm != "" {
		if errCode, errMsg := validateMultipartSSECustomerHeaders(upload, r); errCode != "" {
			backend.WriteError(w, http.StatusBadRequest, errCode, errMsg)
			return
		}
	}

	// Decode copy source
	decodedCopySource, err := h.decodeAndParseCopySource(copySource)
	if err != nil {
		backend.WriteError(
			w,
			http.StatusBadRequest,
			"InvalidArgument",
			"Invalid x-amz-copy-source header: "+err.Error(),
		)
		return
	}

	srcObj, errCode, errMsg, statusCode := h.loadCopySourceObjectForUploadPart(decodedCopySource)
	if errCode != "" {
		backend.WriteError(w, statusCode, errCode, errMsg)
		return
	}
	if errCode, errMsg := validateCopySourceSSECustomerHeaders(srcObj, r); errCode != "" {
		backend.WriteError(w, http.StatusBadRequest, errCode, errMsg)
		return
	}

	if !h.authorizeCopySource(
		r,
		decodedCopySource.bucket,
		decodedCopySource.key,
		decodedCopySource.versionId,
	) {
		backend.WriteError(w, http.StatusForbidden, "AccessDenied", "Access Denied")
		return
	}

	if isArchivedStorageClass(srcObj.StorageClass) && !isObjectRestored(srcObj) {
		backend.WriteError(w, http.StatusForbidden, "InvalidObjectState", "Operation is not valid for the source object's storage class")
		return
	}
	if cond := evaluateCopySourceConditionals(r, srcObj); cond.ShouldReturn {
		backend.WriteError(w, http.StatusPreconditionFailed, "PreconditionFailed", "At least one of the pre-conditions you specified did not hold")
		return
	}

	// Parse byte range header
	rangeStart, rangeEnd := int64(-1), int64(-1)
	if rangeHeader := r.Header.Get("x-amz-copy-source-range"); rangeHeader != "" {
		var parseErr error
		rangeStart, rangeEnd, parseErr = parseByteRange(rangeHeader)
		if parseErr != nil {
			backend.WriteError(
				w,
				http.StatusBadRequest,
				"InvalidArgument",
				"Invalid x-amz-copy-source-range header: "+parseErr.Error(),
			)
			return
		}
	}

	part, err := h.hooks.copyPart(
		h,
		decodedCopySource.bucket,
		decodedCopySource.key,
		decodedCopySource.versionId,
		bucketName,
		key,
		uploadId,
		partNumber,
		rangeStart,
		rangeEnd,
	)
	if err != nil {
		if errors.Is(err, backend.ErrNoSuchUpload) {
			backend.WriteError(
				w,
				http.StatusNotFound,
				"NoSuchUpload",
				noSuchUploadMessage,
			)
		} else if errors.Is(err, backend.ErrSourceBucketNotFound) {
			backend.WriteError(
				w,
				http.StatusNotFound,
				"NoSuchBucket",
				"The specified bucket does not exist",
			)
		} else if errors.Is(err, backend.ErrSourceObjectNotFound) {
			backend.WriteError(
				w,
				http.StatusNotFound,
				"NoSuchKey",
				"The specified key does not exist.",
			)
		} else if errors.Is(err, backend.ErrVersionNotFound) {
			backend.WriteError(
				w,
				http.StatusNotFound,
				"NoSuchVersion",
				"The specified version does not exist.",
			)
		} else if errors.Is(err, backend.ErrCopySourceDeleteMarker) {
			backend.WriteError(
				w,
				http.StatusBadRequest,
				"InvalidRequest",
				"The source of a copy request may not specifically refer to a delete marker by version id.",
			)
		} else if errors.Is(err, backend.ErrInvalidRange) {
			v := r.Header.Get("x-amz-copy-source-range")
			backend.WriteInvalidArgument(w, "x-amz-copy-source-range", &v,
				fmt.Sprintf("Range specified is not valid for source object of size: %d", srcObj.Size),
			)
		} else if errors.Is(err, backend.ErrInvalidRequest) {
			backend.WriteError(
				w,
				http.StatusBadRequest,
				"InvalidRequest",
				"Part number must be an integer between 1 and 10000, inclusive",
			)
		} else {
			backend.WriteError(w, http.StatusInternalServerError, "InternalError", err.Error())
		}
		return
	}

	if srcObj.VersionId != "" && srcObj.VersionId != backend.NullVersionId {
		w.Header().Set("x-amz-copy-source-version-id", srcObj.VersionId)
	}
	copyPartResp := backend.CopyPartResult{
		Xmlns:             backend.S3Xmlns,
		ChecksumCRC32:     part.ChecksumCRC32,
		ChecksumCRC32C:    part.ChecksumCRC32C,
		ChecksumCRC64NVME: part.ChecksumCRC64NVME,
		ChecksumSHA1:      part.ChecksumSHA1,
		ChecksumSHA256:    part.ChecksumSHA256,
		ChecksumMD5:       part.ChecksumMD5,
		ChecksumSHA512:    part.ChecksumSHA512,
		ChecksumXXHASH3:   part.ChecksumXXHASH3,
		ChecksumXXHASH64:  part.ChecksumXXHASH64,
		ChecksumXXHASH128: part.ChecksumXXHASH128,
		ETag:              part.ETag,
		LastModified:      part.LastModified,
	}

	// Return SSE headers from the multipart upload
	if upload, ok := h.backend.GetUpload(uploadId); ok {
		if upload.ServerSideEncryption != "" {
			w.Header().Set("x-amz-server-side-encryption", upload.ServerSideEncryption)
		}
		if upload.SSEKMSKeyId != "" {
			w.Header().Set("x-amz-server-side-encryption-aws-kms-key-id", upload.SSEKMSKeyId)
		}
		if upload.SSECustomerAlgorithm != "" {
			w.Header().
				Set("x-amz-server-side-encryption-customer-algorithm", upload.SSECustomerAlgorithm)
		}
		if upload.SSECustomerKeyMD5 != "" {
			w.Header().
				Set("x-amz-server-side-encryption-customer-key-md5", upload.SSECustomerKeyMD5)
		}
	}

	w.Header().Set("Content-Type", "application/xml")
	_, _ = w.Write([]byte(xml.Header))
	copyPartOutput, err := h.hooks.xmlMarshal(copyPartResp)
	if err != nil {
		backend.WriteError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	_, _ = w.Write(copyPartOutput)
}

// copySourceInfo holds parsed copy source information.
type copySourceInfo struct {
	bucket    string
	key       string
	versionId string
}

func (h *Handler) loadCopySourceObjectForUploadPart(
	source *copySourceInfo,
) (*backend.Object, string, string, int) {
	if source == nil {
		return nil, "NoSuchKey", "The specified key does not exist.", http.StatusNotFound
	}
	if _, ok := h.backend.GetBucket(source.bucket); !ok {
		return nil, "NoSuchBucket", "The specified bucket does not exist", http.StatusNotFound
	}
	if source.versionId != "" {
		obj, err := h.backend.GetObjectVersion(source.bucket, source.key, source.versionId)
		if err != nil {
			if errors.Is(err, backend.ErrVersionNotFound) {
				return nil, "NoSuchVersion", "The specified version does not exist.", http.StatusNotFound
			}
			return nil, "NoSuchKey", "The specified key does not exist.", http.StatusNotFound
		}
		return obj, "", "", 0
	}
	obj, err := h.backend.GetObject(source.bucket, source.key)
	if err != nil {
		return nil, "NoSuchKey", "The specified key does not exist.", http.StatusNotFound
	}
	return obj, "", "", 0
}

// decodeAndParseCopySource decodes and parses x-amz-copy-source header.
func (h *Handler) decodeAndParseCopySource(copySource string) (*copySourceInfo, error) {
	// Extract versionId query parameter BEFORE URL-decoding
	var versionId string
	pathPart := copySource
	if qIdx := strings.Index(copySource, "?"); qIdx != -1 {
		queryStr := copySource[qIdx+1:]
		pathPart = copySource[:qIdx]
		if values, parseErr := url.ParseQuery(queryStr); parseErr == nil {
			versionId = values.Get("versionId")
		}
	}

	// URL decode the path part only
	decoded, err := h.hooks.decodeURI(pathPart)
	if err != nil {
		return nil, err
	}

	// Remove leading slash
	decoded = trimLeadingSlash(decoded)

	// Split into bucket and key
	idx := indexByte(decoded, '/')
	if idx < 0 {
		return nil, errors.New("invalid format")
	}

	return &copySourceInfo{
		bucket:    decoded[:idx],
		key:       decoded[idx+1:],
		versionId: versionId,
	}, nil
}

// decodeURI decodes a URI-encoded string.
func decodeURI(s string) (string, error) {
	// Simple URL decode implementation
	result := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			hi := unhex(s[i+1])
			lo := unhex(s[i+2])
			if hi >= 0 && lo >= 0 {
				result = append(result, byte(hi<<4|lo))
				i += 2
				continue
			}
		}
		result = append(result, s[i])
	}
	return string(result), nil
}

func unhex(c byte) int {
	switch {
	case '0' <= c && c <= '9':
		return int(c - '0')
	case 'a' <= c && c <= 'f':
		return int(c - 'a' + 10)
	case 'A' <= c && c <= 'F':
		return int(c - 'A' + 10)
	}
	return -1
}

func trimLeadingSlash(s string) string {
	if len(s) > 0 && s[0] == '/' {
		return s[1:]
	}
	return s
}

func indexByte(s string, c byte) int {
	for i := 0; i < len(s); i++ {
		if s[i] == c {
			return i
		}
	}
	return -1
}

// parseByteRange parses x-amz-copy-source-range header.
// Format: bytes=start-end
func parseByteRange(rangeHeader string) (int64, int64, error) {
	const prefix = "bytes="
	if len(rangeHeader) <= len(prefix) {
		return 0, 0, errors.New("invalid format")
	}
	if rangeHeader[:len(prefix)] != prefix {
		return 0, 0, errors.New("invalid prefix")
	}

	rangeSpec := rangeHeader[len(prefix):]
	dashIdx := indexByte(rangeSpec, '-')
	if dashIdx < 0 {
		return 0, 0, errors.New("missing dash")
	}

	startStr := rangeSpec[:dashIdx]
	endStr := rangeSpec[dashIdx+1:]

	// Positions are plain digits: strconv.ParseInt would also take "+1".
	start, ok := parseRangeDigits(startStr)
	if !ok {
		return 0, 0, errors.New("invalid start")
	}

	end, ok := parseRangeDigits(endStr)
	if !ok {
		return 0, 0, errors.New("invalid end")
	}

	if start > end {
		return 0, 0, errors.New("start > end")
	}

	return start, end, nil
}

// applyCompleteChecksums records the digest only on the candidate upload.
func applyCompleteChecksums(
	r *http.Request,
	upload *backend.MultipartUpload,
	parts []backend.CompletePart,
) error {
	algorithm := strings.ToUpper(strings.TrimSpace(upload.ChecksumAlgorithm))
	for _, c := range checksumHeaders {
		if r.Header.Get(c.header) == "" || algorithm == c.algorithm {
			continue
		}
		expected := strings.ToLower(algorithm)
		if expected == "" {
			expected = "null"
		}
		return invalidCompletion("Checksum Type mismatch occurred, expected checksum Type: " + expected + ", actual checksum Type: " + strings.ToLower(c.algorithm))
	}
	if algorithm == "" {
		return nil
	}
	checksumType := normalizeChecksumType(algorithm, upload.ChecksumType)
	upload.ChecksumType = checksumType

	partChecksums := make([]string, 0, len(parts))
	partsData := make([][]byte, 0, len(parts))
	canValidate := true
	for _, p := range parts {
		part, exists := upload.Parts[p.PartNumber]
		if !exists {
			canValidate = false
			break
		}
		expected := checksumFromPartInfo(algorithm, part)
		if expected == "" {
			canValidate = false
			break
		}
		for _, candidate := range checksumHeaders {
			if candidate.algorithm != algorithm && checksumFromCompletePart(candidate.algorithm, p) != "" {
				return &completionError{400, "BadDigest", fmt.Sprintf("The %s you specified for part %d did not match what we received.", strings.ToLower(candidate.algorithm), p.PartNumber)}
			}
		}
		provided := checksumFromCompletePart(algorithm, p)
		if provided == "" && checksumType == "COMPOSITE" {
			return invalidCompletion(fmt.Sprintf("The upload was created using a %s checksum. The complete request must include the checksum for each part. It was missing for part %d in the request.", strings.ToLower(algorithm), p.PartNumber))
		}
		if provided != "" && provided != expected {
			return &backend.MultipartPartError{Cause: backend.ErrInvalidPart, Number: p.PartNumber, ETag: strings.Trim(p.ETag, `"`)}
		}
		partChecksums = append(partChecksums, expected)
		partsData = append(partsData, part.Data)
	}

	if canValidate {
		finalChecksum := ""
		computed := false
		if checksumType == "COMPOSITE" {
			finalChecksum, computed = computeCompositeChecksum(algorithm, partChecksums)
		}
		if !computed {
			finalChecksum, computed = computeFullObjectChecksum(algorithm, bytes.Join(partsData, nil))
		}
		if computed {
			if provided := checksumFromCompleteHeaders(algorithm, r); provided != "" &&
				provided != finalChecksum {
				return &completionError{400, "BadDigest", "The " + strings.ToLower(algorithm) + " you specified did not match the calculated checksum."}
			}
			setUploadFinalChecksum(upload, algorithm, finalChecksum)
		}
	}
	return nil
}
