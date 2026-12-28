package handler

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"math"
	"mime"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/yashikota/minis3/internal/backend"
)

// extractMetadata extracts x-amz-meta-* headers from the request.
// AWS S3 lowercases all metadata keys, so we do the same for compatibility.
// Normalize RFC 2047 words to a mail-safe representation. Ordinary ASCII
// values (including percent escapes) are not URL query parameters.
func extractMetadata(r *http.Request) map[string]string {
	metadata := make(map[string]string)
	for key, values := range r.Header {
		metaKey, ok := strings.CutPrefix(strings.ToLower(key), "x-amz-meta-")
		if ok && len(values) > 0 {
			value := strings.Join(values, ",")
			// RFC 2047 encoding preserves raw Latin-1 metadata in the stored
			// representation and on subsequent HEAD and GET responses.
			if strings.IndexFunc(value, func(r rune) bool { return r > 127 }) >= 0 {
				runes := make([]rune, len(value))
				for i, c := range []byte(value) {
					runes[i] = rune(c)
				}
				value = encodeMetadataWord(string(runes), mime.QEncoding)
			} else if decoded, err := new(mime.WordDecoder).DecodeHeader(value); err == nil && decoded != value {
				value = encodeMetadataWord(decoded, mime.BEncoding)
			}
			metadata[metaKey] = value
		}
	}
	if len(metadata) == 0 {
		return nil
	}
	return metadata
}

func encodeMetadataWord(text string, encoding mime.WordEncoder) string {
	encoded := encoding.Encode("UTF-8", text)
	return strings.ReplaceAll(
		encoded,
		"=?UTF-8?"+string(encoding)+"?",
		"=?UTF-8?"+strings.ToUpper(string(encoding))+"?",
	)
}

// setMetadataHeaders sets x-amz-meta-* response headers without Go's canonicalization.
// This preserves lowercase keys as required by S3 API compatibility.
func setMetadataHeaders(w http.ResponseWriter, metadata map[string]string) {
	for k, v := range metadata {
		// Use direct map access to avoid Go's header canonicalization
		// This ensures "x-amz-meta-foo" stays lowercase, not "X-Amz-Meta-Foo"
		w.Header()["x-amz-meta-"+k] = []string{encodeHeaderMetadataValue(v)}
	}
}

// encodeHeaderMetadataValue encodes metadata values to Latin-1 bytes when possible.
// boto3/botocore decodes response header bytes as Latin-1, so returning UTF-8 bytes
// for non-ASCII characters causes mojibake (e.g., "é" -> "Ã©").
func encodeHeaderMetadataValue(v string) string {
	needsNonASCII := false
	for _, r := range v {
		if r > 127 {
			needsNonASCII = true
			break
		}
	}
	if !needsNonASCII {
		return v
	}

	buf := make([]byte, 0, len(v))
	for _, r := range v {
		if r > 255 {
			// Fallback: keep the original UTF-8 value for characters outside Latin-1.
			return v
		}
		buf = append(buf, byte(r))
	}
	return string(buf)
}

// parseTaggingHeader parses the x-amz-tagging header value.
// Format: key1=value1&key2=value2 (URL-encoded)
func parseTaggingHeader(header string) map[string]string {
	if header == "" {
		return nil
	}
	values, err := url.ParseQuery(header)
	if err != nil {
		return nil
	}
	tags := make(map[string]string, len(values))
	for k, v := range values {
		if len(v) > 0 {
			tags[k] = v[0]
		}
	}
	if len(tags) == 0 {
		return nil
	}
	return tags
}

const (
	maxTagsPerObject = 10
	maxTagKeyLength  = 128
	maxTagValLength  = 256
)

// validateTagSet checks a TagSet (from XML) for S3 limits.
func validateTagSet(tagSet []backend.Tag) (string, string) {
	if len(tagSet) > maxTagsPerObject {
		return "InvalidTag", "Object tags cannot be greater than 10"
	}
	for _, tag := range tagSet {
		if tagLength(tag.Key) > maxTagKeyLength {
			return "InvalidTag", "The TagKey you have provided is too long"
		}
		if tagLength(tag.Value) > maxTagValLength {
			return "InvalidTag", "The TagValue you have provided is too long"
		}
	}
	return "", ""
}

// setObjectLockHeaders sets Object Lock response headers if present on the object.
func setObjectLockHeaders(w http.ResponseWriter, obj *backend.Object) {
	if obj.RetentionMode != "" {
		w.Header().Set("x-amz-object-lock-mode", obj.RetentionMode)
	}
	setEventHoldHeaders(w.Header(), obj.EventHold)
	if until := obj.EffectiveRetainUntil(time.Now()); until != nil {
		date := until.UTC().Truncate(time.Millisecond)
		layout := time.RFC3339
		if date.Nanosecond() != 0 {
			layout = s3Timestamp
		}
		w.Header().Set("x-amz-object-lock-retain-until-date", date.Format(layout))
	}
	if obj.LegalHoldStatus != "" {
		w.Header().Set("x-amz-object-lock-legal-hold", obj.LegalHoldStatus)
	}
}

// setStorageAndEncryptionHeaders sets StorageClass and SSE response headers.
func setStorageAndEncryptionHeaders(w http.ResponseWriter, obj *backend.Object) {
	if obj.StorageClass != "" && obj.StorageClass != "STANDARD" {
		w.Header().Set("x-amz-storage-class", obj.StorageClass)
	}
	setEncryptionHeaders(w, obj)
}

func setEncryptionHeaders(w http.ResponseWriter, obj *backend.Object) {
	if obj.BucketKeyEnabled {
		w.Header().Set(encryptionHeader+"-bucket-key-enabled", "true")
	}
	if obj.SSEKMSEncryptionContext != "" {
		w.Header().Set(encryptionHeader+"-context", obj.SSEKMSEncryptionContext)
	}
	if obj.ServerSideEncryption != "" {
		w.Header().Set("x-amz-server-side-encryption", obj.ServerSideEncryption)
	}
	if obj.SSEKMSKeyId != "" {
		w.Header().Set("x-amz-server-side-encryption-aws-kms-key-id", obj.SSEKMSKeyId)
	}
	if obj.SSECustomerAlgorithm != "" {
		w.Header().Set("x-amz-server-side-encryption-customer-algorithm", obj.SSECustomerAlgorithm)
	}
	if obj.SSECustomerKeyMD5 != "" {
		w.Header().Set("x-amz-server-side-encryption-customer-key-md5", obj.SSECustomerKeyMD5)
	}
}

// isArchivedStorageClass returns true for storage classes that require restore before access.
func isArchivedStorageClass(sc string) bool {
	return sc == "GLACIER" || sc == "DEEP_ARCHIVE"
}

// isObjectRestored returns true if the object has been restored and the restore has not expired.
func isObjectRestored(obj *backend.Object) bool {
	return !obj.RestoreOngoing && obj.RestoreExpiryDate != nil &&
		obj.RestoreExpiryDate.After(time.Now().UTC())
}

// setRestoreHeader sets the x-amz-restore header for objects with restore information.
func setRestoreHeader(w http.ResponseWriter, obj *backend.Object) {
	if obj.RestoreExpiryDate != nil {
		if obj.RestoreOngoing {
			w.Header().Set("x-amz-restore", `ongoing-request="true"`)
		} else {
			expiry := obj.RestoreExpiryDate.Format(http.TimeFormat)
			w.Header().
				Set("x-amz-restore", fmt.Sprintf(`ongoing-request="false", expiry-date="%s"`, expiry))
		}
	}
}

func (h *Handler) setLifecycleExpirationHeader(
	w http.ResponseWriter,
	bucketName, key string,
	obj *backend.Object,
) {
	if obj == nil {
		return
	}
	if strings.HasSuffix(bucketName, "--x-s3") {
		w.Header().Set("x-amz-expiration", "NotImplemented")
		return
	}
	config, err := h.backend.GetBucketLifecycleConfiguration(bucketName)
	if err != nil || config == nil {
		return
	}

	ruleID, expiryDate, ok := findLifecycleExpirationForObject(config, key, obj)
	if !ok || ruleID == "" {
		return
	}
	w.Header().Set(
		"x-amz-expiration",
		fmt.Sprintf(
			`expiry-date="%s", rule-id="%s"`,
			expiryDate.UTC().Format("Mon, 02 Jan 2006 15:04:05 GMT"),
			ruleID,
		),
	)
}

func findLifecycleExpirationForObject(
	config *backend.LifecycleConfiguration,
	key string,
	obj *backend.Object,
) (string, time.Time, bool) {
	if config == nil || obj == nil {
		return "", time.Time{}, false
	}
	var best time.Time
	var id string
	for _, rule := range config.Rules {
		if rule.Status != backend.LifecycleStatusEnabled || rule.Expiration == nil {
			continue
		}
		if !backend.LifecycleRuleMatchesObject(rule, key, obj) {
			continue
		}
		expiryDate, ok := lifecycleExpiryDate(rule.Expiration, obj.LastModified)
		if !ok {
			continue
		}
		if best.IsZero() || expiryDate.Before(best) {
			id, best = rule.ID, expiryDate
		}
	}
	return id, best, !best.IsZero()
}

func lifecycleExpiryDate(
	expiration *backend.LifecycleExpiration,
	base time.Time,
) (time.Time, bool) {
	if expiration == nil {
		return time.Time{}, false
	}
	if expiration.Days > 0 {
		return backend.LifecycleDeadline(base, expiration.Days, 24*time.Hour), true
	}
	if expiration.Date != "" {
		d, err := parseLifecycleExpirationDate(expiration.Date)
		if err != nil {
			return time.Time{}, false
		}
		return d.UTC(), true
	}
	return time.Time{}, false
}

// validateSSEHeaders validates server-side encryption headers on a write request (PutObject, CreateMultipartUpload).
// Returns (errorCode, errorMessage) or ("", "") if valid.
func validateSSEHeaders(r *http.Request) (string, string) {
	sse := r.Header.Get("x-amz-server-side-encryption")
	sseKmsKeyId := r.Header.Get("x-amz-server-side-encryption-aws-kms-key-id")
	sseCA := r.Header.Get("x-amz-server-side-encryption-customer-algorithm")
	// SSE-C and SSE-S3/SSE-KMS are mutually exclusive
	if sseCA != "" && sse != "" {
		return "InvalidArgument", "Server Side Encryption with Customer provided key is incompatible with the encryption method specified"
	}

	if sseCA != "" && sseKmsKeyId != "" {
		return "InvalidArgument", "Multiple server side encryption methods are specified, only one method is allowed"
	}
	// KMS key ID without aws:kms declaration
	if (sseKmsKeyId != "" || r.Header.Get(encryptionHeader+"-context") != "") && sse != "aws:kms" &&
		sse != "aws:kms:dsse" {
		return "InvalidArgument", "Server Side Encryption with AWS KMS managed key requires HTTP header x-amz-server-side-encryption : aws:kms"
	}
	// Validate SSE algorithm value
	if sse != "" && sse != "AES256" && sse != "aws:kms" && sse != "aws:kms:dsse" {
		return "InvalidArgument", "The encryption method specified is not supported"
	}

	// AWS allows omitting the KMS key ID when aws:kms/aws:kms:dsse is specified
	// (the default KMS key is used), so an empty key ID is valid here.

	return validateCustomerKey(r.Header, encryptionHeader+"-customer")
}

// validateSSECAccess checks if the request provides correct SSE-C headers to access an SSE-C encrypted object.
// Returns true after writing an error response.
func (h *Handler) validateSSECAccess(
	w http.ResponseWriter,
	r *http.Request,
	obj *backend.Object,
) bool {
	return checkCustomerKey(
		w,
		r.Header,
		obj,
		encryptionHeader+"-customer",
		r.Method,
		h.options.Ceph,
	)
}

// setChecksumResponseHeaders sets checksum-related response headers based on object's checksum data.
func setChecksumResponseHeaders(w http.ResponseWriter, obj *backend.Object) {
	if obj.ChecksumType != "" {
		w.Header().Set("x-amz-checksum-type", obj.ChecksumType)
	}
	if obj.ChecksumCRC32C != "" {
		w.Header().Set("x-amz-checksum-crc32c", obj.ChecksumCRC32C)
	}
	if obj.ChecksumCRC64NVME != "" {
		w.Header().Set("x-amz-checksum-crc64nvme", obj.ChecksumCRC64NVME)
	}
	if obj.ChecksumSHA1 != "" {
		w.Header().Set("x-amz-checksum-sha1", obj.ChecksumSHA1)
	}
	if obj.ChecksumMD5 != "" {
		w.Header().Set("x-amz-checksum-md5", obj.ChecksumMD5)
	}
	if obj.ChecksumXXHASH3 != "" {
		w.Header().Set("x-amz-checksum-xxhash3", obj.ChecksumXXHASH3)
	}
	if obj.ChecksumXXHASH64 != "" {
		w.Header().Set("x-amz-checksum-xxhash64", obj.ChecksumXXHASH64)
	}
	if obj.ChecksumXXHASH128 != "" {
		w.Header().Set("x-amz-checksum-xxhash128", obj.ChecksumXXHASH128)
	}
	if obj.ChecksumSHA512 != "" {
		w.Header().Set("x-amz-checksum-sha512", obj.ChecksumSHA512)
	}
	if obj.ChecksumSHA256 != "" {
		w.Header().Set("x-amz-checksum-sha256", obj.ChecksumSHA256)
	}
	if obj.ChecksumCRC32 != "" {
		w.Header().Set("x-amz-checksum-crc32", obj.ChecksumCRC32)
	}
}

func setPartChecksumResponseHeaders(
	w http.ResponseWriter,
	checksumType string,
	part *backend.ObjectPart,
) {
	if part == nil {
		return
	}
	if checksumType != "" {
		w.Header().Set("x-amz-checksum-type", checksumType)
	}
	if part.ChecksumCRC32 != "" {
		w.Header().Set("x-amz-checksum-crc32", part.ChecksumCRC32)
	}
	if part.ChecksumCRC32C != "" {
		w.Header().Set("x-amz-checksum-crc32c", part.ChecksumCRC32C)
	}
	if part.ChecksumCRC64NVME != "" {
		w.Header().Set("x-amz-checksum-crc64nvme", part.ChecksumCRC64NVME)
	}
	if part.ChecksumSHA1 != "" {
		w.Header().Set("x-amz-checksum-sha1", part.ChecksumSHA1)
	}
	if part.ChecksumMD5 != "" {
		w.Header().Set("x-amz-checksum-md5", part.ChecksumMD5)
	}
	if part.ChecksumXXHASH3 != "" {
		w.Header().Set("x-amz-checksum-xxhash3", part.ChecksumXXHASH3)
	}
	if part.ChecksumXXHASH64 != "" {
		w.Header().Set("x-amz-checksum-xxhash64", part.ChecksumXXHASH64)
	}
	if part.ChecksumXXHASH128 != "" {
		w.Header().Set("x-amz-checksum-xxhash128", part.ChecksumXXHASH128)
	}
	if part.ChecksumSHA512 != "" {
		w.Header().Set("x-amz-checksum-sha512", part.ChecksumSHA512)
	}
	if part.ChecksumSHA256 != "" {
		w.Header().Set("x-amz-checksum-sha256", part.ChecksumSHA256)
	}
}

// inferChecksumAlgorithmFromTrailer infers the checksum algorithm from the x-amz-trailer header value.
// The trailer header contains the name of the trailing header, e.g. "x-amz-checksum-crc32c".
func inferChecksumAlgorithmFromTrailer(trailer string) string {
	for _, name := range strings.Split(trailer, ",") {
		for _, c := range checksumHeaders {
			if strings.EqualFold(strings.TrimSpace(name), c.header) {
				return c.algorithm
			}
		}
	}
	return ""
}

// getPartData returns the body and size for a specific part number of a multipart object.
// Returns (data, size, partInfo, found). If the object has no parts or the part number is invalid, found is false.
func getPartData(
	obj *backend.Object,
	partNumber int,
) (backend.Body, int64, *backend.ObjectPart, bool) {
	if len(obj.Parts) == 0 {
		// Non-multipart object: PartNumber=1 returns entire object
		if partNumber == 1 {
			return obj.Body(), obj.Size, nil, true
		}
		return backend.Body{}, 0, nil, false
	}

	var offset int64
	for _, p := range obj.Parts {
		if p.PartNumber == partNumber {
			end := offset + p.Size
			partCopy := p
			return obj.Body().Slice(offset, end), p.Size, &partCopy, true
		}
		offset += p.Size
	}
	return backend.Body{}, 0, nil, false
}

// Expires is HTTP metadata, independent of lifecycle expiration. Preserve
// unparseable values such as "0" across reads and copies.
func expiresHeader(value string) string {
	if date := parseExpires(value); date != nil {
		return date.UTC().Format(http.TimeFormat)
	}
	return value
}

// parseExpires parses the Expires header value.
func parseExpires(value string) *time.Time {
	if value == "" {
		return nil
	}
	// Try RFC1123 format first (standard HTTP date)
	t, err := time.Parse(http.TimeFormat, value)
	if err == nil {
		return &t
	}
	// Try RFC3339 format
	t, err = time.Parse(time.RFC3339, value)
	if err == nil {
		return &t
	}
	return nil
}

func stripAWSChunkedContentEncoding(contentEncoding string) string {
	parts := strings.Split(contentEncoding, ",")
	filtered := make([]string, 0, len(parts))
	for _, part := range parts {
		token := strings.TrimSpace(part)
		if token == "" || token == "aws-chunked" {
			continue
		}
		filtered = append(filtered, token)
	}
	return strings.Join(filtered, ", ")
}

// ConditionalResult represents the result of evaluating conditional headers.
type ConditionalResult struct {
	ShouldReturn bool
	StatusCode   int
}

// evaluateConditionalHeaders evaluates conditional request headers against an object.
// Returns whether the request should return early and with what status code.
// Evaluation order follows S3 spec: If-Match, If-Unmodified-Since, If-None-Match, If-Modified-Since.
func evaluateConditionalHeaders(r *http.Request, obj *backend.Object) ConditionalResult {
	failed, status := evaluatePreconditions(
		obj,
		r.Header.Get("If-Match"),
		r.Header.Get("If-Unmodified-Since"),
		r.Header.Get("If-None-Match"),
		r.Header.Get("If-Modified-Since"),
	)
	if !failed {
		return ConditionalResult{false, 0}
	}
	return ConditionalResult{true, status}
}

// evaluateCopySourceConditionals evaluates copy source conditional headers.
// Unlike GET/HEAD, CopyObject returns 412 Precondition Failed for all failures (never 304).
func evaluateCopySourceConditionals(r *http.Request, srcObj *backend.Object) ConditionalResult {
	if copySourceCondition(r, srcObj) != "" {
		return ConditionalResult{true, http.StatusPreconditionFailed}
	}
	return ConditionalResult{}
}

func copySourceCondition(r *http.Request, srcObj *backend.Object) string {
	const prefix = "x-amz-copy-source-"
	conditions := requestPreconditions(r.Header, prefix)

	if failed := failedPrecondition(srcObj, conditions); failed != "" {
		return prefix + failed
	}
	return ""
}

// evaluatePreconditions applies RFC 9110 section 13.2.2 precedence, which
// AWS documents for GetObject, HeadObject and CopyObject:
//   - If-Match is evaluated first; when present, If-Unmodified-Since is
//     ignored (If-Match true + If-Unmodified-Since false returns 200).
//   - If-None-Match is evaluated next; when present, If-Modified-Since is
//     ignored (If-None-Match true + If-Modified-Since false returns 200).
//
// Dates are compared at the one-second resolution of HTTP dates, so the
// Last-Modified value returned for an object satisfies its own
// If-Unmodified-Since and If-Modified-Since round trips. It reports whether
// a precondition failed and the GET/HEAD status for that failure (412 or 304).
func evaluatePreconditions(
	obj *backend.Object,
	ifMatch, ifUnmodifiedSince, ifNoneMatch, ifModifiedSince string,
) (bool, int) {
	lastModified := obj.LastModified.Truncate(time.Second)

	if ifMatch != "" {
		if !matchesETag(strings.TrimPrefix(ifMatch, "W/"), obj.ETag) {
			return true, http.StatusPreconditionFailed
		}
	} else if ifUnmodifiedSince != "" {
		t, err := time.Parse(http.TimeFormat, ifUnmodifiedSince)
		if err == nil && lastModified.After(t) {
			return true, http.StatusPreconditionFailed
		}
	}

	if ifNoneMatch != "" {
		if matchesETag(strings.TrimPrefix(ifNoneMatch, "W/"), obj.ETag) {
			return true, http.StatusNotModified
		}
	} else if ifModifiedSince != "" {
		t, err := time.Parse(http.TimeFormat, ifModifiedSince)
		if err == nil && !t.After(time.Now()) && !lastModified.After(t) {
			return true, http.StatusNotModified
		}
	}

	return false, 0
}

func parseTimestampFlexible(value string) (*time.Time, error) {
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, http.TimeFormat} {
		if t, err := time.Parse(layout, value); err == nil {
			return &t, nil
		}
	}
	return nil, fmt.Errorf("invalid timestamp")
}

type deleteConditionError struct {
	status        int
	code, message string
}

func (e *deleteConditionError) Error() string { return e.message }

func evaluateDeletePreconditions(
	r *http.Request,
	obj *backend.Object,
) (int, string, string) {
	if err := backend.CheckDeleteETag(
		strings.Join(r.Header.Values("If-Match"), ","),
		obj,
	); err != nil {
		if errors.Is(err, backend.ErrObjectNotFound) {
			return http.StatusNotFound, "NoSuchKey", "The specified key does not exist."
		}
		return http.StatusPreconditionFailed, "PreconditionFailed",
			"At least one of the pre-conditions you specified did not hold"
	}
	if obj == nil {
		return 0, "", ""
	}
	if v := strings.TrimSpace(r.Header.Get("x-amz-if-match-last-modified-time")); v != "" {
		t, err := parseTimestampFlexible(v)
		if err != nil {
			return http.StatusBadRequest, "InvalidArgument", "Invalid last-modified-time value."
		}
		if !obj.LastModified.UTC().Truncate(time.Second).Equal(t.UTC().Truncate(time.Second)) {
			return http.StatusPreconditionFailed, "PreconditionFailed",
				"At least one of the pre-conditions you specified did not hold"
		}
	}
	if v := strings.TrimSpace(r.Header.Get("x-amz-if-match-size")); v != "" {
		size, err := strconv.ParseInt(v, 10, 64)
		if err != nil || size < 0 {
			return http.StatusBadRequest, "InvalidArgument", "Invalid size value."
		}
		if obj.Size != size {
			return http.StatusPreconditionFailed, "PreconditionFailed",
				"At least one of the pre-conditions you specified did not hold"
		}
	}
	return 0, "", ""
}

func computePartChecksums(data []byte, algorithm string) backend.GetObjectAttributesPartItem {
	item := backend.GetObjectAttributesPartItem{}
	value, _ := backend.ComputeChecksumBase64(algorithm, data)
	switch strings.ToUpper(algorithm) {
	case "CRC32":
		item.ChecksumCRC32 = value
	case "CRC32C":
		item.ChecksumCRC32C = value
	case "CRC64NVME":
		item.ChecksumCRC64NVME = value
	case "SHA1":
		item.ChecksumSHA1 = value
	case "SHA256":
		item.ChecksumSHA256 = value
	case "MD5":
		item.ChecksumMD5 = value
	case "XXHASH3":
		item.ChecksumXXHASH3 = value
	case "XXHASH64":
		item.ChecksumXXHASH64 = value
	case "XXHASH128":
		item.ChecksumXXHASH128 = value
	case "SHA512":
		item.ChecksumSHA512 = value
	}
	return item
}

// matchesETag checks if the given header value matches the object's ETag.
// Supports wildcard "*" and comma-separated ETags.
func matchesETag(header, etag string) bool { return backend.MatchesETag(header, etag) }

var responseOverrideHeaders = map[string]string{
	"response-content-type":        "Content-Type",
	"response-content-disposition": "Content-Disposition",
	"response-content-language":    "Content-Language",
	"response-expires":             "Expires",
	"response-cache-control":       "Cache-Control",
	"response-content-encoding":    "Content-Encoding",
}

func validResponseOverrides(w http.ResponseWriter, query url.Values) bool {
	for name := range query {
		if strings.HasPrefix(name, "response-") && responseOverrideHeaders[name] == "" {
			backend.WriteInvalidArgument(
				w,
				name,
				new(query.Get(name)),
				name+" is not in the set of overridable response headers. Please refer to the S3 API documentation for a complete list of overridable response headers.",
			)
			return false
		}
	}
	return true
}

func applyResponseOverrides(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	for param, header := range responseOverrideHeaders {
		if query.Has(param) {
			w.Header().Set(header, query.Get(param))
		}
	}
}

// errRangeIgnored reports a Range header that GetObject ignores, serving
// the whole object with 200: one that is not a single well-formed byte
// range. That includes multiple ranges, which S3 does not support ("Amazon
// S3 doesn't support retrieving multiple ranges of data per GET request")
// and answers with the whole object rather than the first range, as do
// reversed ranges, other units and other malformed values.
var errRangeIgnored = errors.New("range header ignored")

// parseRangeHeader parses a GetObject Range header: "bytes=first-last",
// "bytes=first-" or "bytes=-suffix" (RFC 9110 section 14.1.2). It returns
// the inclusive start and end of the range to serve, errRangeIgnored when
// the header is to be ignored, or backend.ErrInvalidRange (416) when a
// well-formed range cannot be satisfied: the first byte is past the end of
// the object, the suffix is empty, or the object is empty.
//
// TestParseRangeHeaderMatchesAWS checks it against responses recorded from
// Amazon S3.
func parseRangeHeader(rangeHeader string, size int64) (int64, int64, error) {
	spec, ok := strings.CutPrefix(rangeHeader, "bytes=")
	if !ok {
		return 0, 0, errRangeIgnored
	}
	firstStr, lastStr, ok := strings.Cut(spec, "-")
	if !ok || strings.Contains(lastStr, "-") {
		return 0, 0, errRangeIgnored
	}
	if firstStr == "" {
		// bytes=-suffix: the last suffix bytes.
		suffix, ok := parseRangeDigits(lastStr)
		if !ok {
			return 0, 0, errRangeIgnored
		}
		if suffix == 0 || size == 0 {
			return 0, 0, backend.ErrInvalidRange
		}
		return max(size-suffix, 0), size - 1, nil
	}
	first, ok := parseRangeDigits(firstStr)
	if !ok {
		return 0, 0, errRangeIgnored
	}
	last := int64(math.MaxInt64)
	if lastStr != "" {
		if last, ok = parseRangeDigits(lastStr); !ok || last < first {
			return 0, 0, errRangeIgnored
		}
	}
	if first >= size {
		return 0, 0, backend.ErrInvalidRange
	}
	return first, min(last, size-1), nil
}

// parseRangeDigits rejects non-decimal and overflowing positions as malformed.
func parseRangeDigits(s string) (int64, bool) {
	if s == "" {
		return 0, false
	}
	var n int64
	for _, c := range []byte(s) {
		if c < '0' || c > '9' {
			return 0, false
		}
		d := int64(c - '0')
		if n > (math.MaxInt64-d)/10 {
			return 0, false
		}
		n = n*10 + d
	}
	return n, true
}

// GET, HEAD and GetObjectAttributes share version lookup and delete-marker semantics.
func (h *Handler) objectForRead(
	w http.ResponseWriter,
	r *http.Request,
	bucket, key string,
) *backend.Object {
	v := r.URL.Query().Get("versionId")
	obj, err := h.backend.GetObjectVersion(bucket, key, v)
	if !errors.Is(err, backend.ErrBucketNotFound) && !validRequestedVersion(w, r, v) {
		return nil
	}
	if err != nil {
		if h.validateSSECAccess(w, r, nil) {
			return nil
		}
		switch {
		case err == backend.ErrBucketNotFound:
			backend.WriteError(w, 404, "NoSuchBucket", "The specified bucket does not exist.")
		case v == "" && !h.checkAccess(r, bucket, "s3:ListBucket", ""):
			h.writeDeniedOperation(w, r, bucket, "s3:ListBucket", "")
		case v != "":
			backend.WriteError(w, 404, "NoSuchVersion", "The specified version does not exist.")
		default:
			if h.options.Ceph && r.Method == http.MethodHead {
				w.Header().Set("x-amz-delete-marker", "false")
			}
			backend.WriteError(w, 404, "NoSuchKey", "The specified key does not exist.")
		}
		return nil
	}
	if !obj.IsDeleteMarker {
		return obj
	}
	writeMarkerError(w, r, obj, v)
	return nil
}

func writeMarkerError(w http.ResponseWriter, r *http.Request, obj *backend.Object, v string) {
	w.Header().Set("x-amz-delete-marker", "true")
	w.Header().Set("x-amz-version-id", obj.VersionId)
	w.Header().Set("Last-Modified", obj.LastModified.Format(http.TimeFormat))
	if v == "" {
		backend.WriteError(w, 404, "NoSuchKey", "The specified key does not exist.")
	} else {
		w.Header().Set("Allow", "DELETE")
		backend.WriteDetailedError(
			w,
			405,
			backend.ErrorResponse{
				Code:         "MethodNotAllowed",
				Message:      "The specified method is not allowed against this resource.",
				Method:       r.Method,
				ResourceType: "DeleteMarker",
			},
		)
	}
}

func validRequestedVersion(w http.ResponseWriter, r *http.Request, v string) bool {
	if v == "" && r.URL.Query().Has("versionId") {
		backend.WriteInvalidArgument(w, "versionId", &v, "Version id cannot be the empty string")
		return false
	}
	if !backend.ValidVersionID(v) {
		backend.WriteInvalidArgument(w, "versionId", &v, "Invalid version id specified")
		return false
	}
	return true
}

func setReadMetadata(w http.ResponseWriter, obj *backend.Object, part bool) {
	setMetadataHeaders(w, obj.Metadata)
	if len(obj.Tags) > 0 {
		w.Header().Set("x-amz-tagging-count", strconv.Itoa(len(obj.Tags)))
	}
	if len(obj.Parts) > 0 && part {
		w.Header().Set("x-amz-mp-parts-count", strconv.Itoa(len(obj.Parts)))
	}
	if obj.CacheControl != "" {
		w.Header().Set("Cache-Control", obj.CacheControl)
	}
	if obj.Expires != "" {
		w.Header().Set("Expires", obj.Expires)
	}
}

// handleObject handles object-level operations.
func (h *Handler) handleObject(w http.ResponseWriter, r *http.Request, bucketName, key string) {
	query := r.URL.Query()
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		w.Header().Set("Server", "AmazonS3")
	}

	if query.Has("acl") && query.Has("tagging") {
		backend.WriteDetailedError(w, http.StatusBadRequest, backend.ErrorResponse{
			Code: "InvalidArgument", Message: "Conflicting query string parameters: acl, tagging",
			ArgumentName: "ResourceType", ArgumentValue: new("acl"),
		})
		return
	}
	if strings.IndexByte(key, 0) >= 0 || escapesBucket(key) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if containsUnreadableURIKeyRune(key) {
		backend.WriteError(
			w,
			http.StatusBadRequest,
			"InvalidURI",
			"Couldn't parse the specified URI.",
		)
		return
	}

	q := r.URL.Query()
	if q.Has("partNumber") {
		for _, param := range []string{"torrent", "tagging"} {
			if q.Has(param) {
				backend.WriteInvalidArgument(
					w,
					"ResourceType",
					new("partNumber"),
					"Conflicting query string parameters: partNumber, "+param,
				)
				return
			}
		}
	}
	if r.Method == http.MethodDelete && !h.options.Ceph {
		for _, sub := range []struct{ name, resource string }{{"acl", "ACL"}, {"retention", "OBJECT_LOCK_RETENTION"}, {"legal-hold", "OBJECT_LOCK_LEGALHOLD"}, {"torrent", "TORRENT"}} {
			if q.Has(sub.name) {
				rejectObjectSubresource(w, r, sub.resource)
				return
			}
		}
	}
	if q.Has("torrent") && r.Method == http.MethodGet {
		if !q.Has("versionId") {
			if _, ok := h.backend.GetBucket(bucketName); !ok {
				backend.WriteError(w, 404, "NoSuchBucket", "The specified bucket does not exist")
				return
			}
		}
		if h.options.Ceph {
			backend.WriteError(w, 404, "NoSuchKey", "The specified key does not exist.")
			return
		}
		rejectObjectSubresource(w, r, "TORRENT")
		return
	}
	if r.Method == http.MethodPost &&
		(r.URL.Query().Has("select") || r.URL.Query().Has("select-type")) {
		backend.WriteDetailedError(
			w,
			405,
			backend.ErrorResponse{
				Code:         "MethodNotAllowed",
				Message:      "The specified method is not allowed against this resource.",
				Method:       r.Method,
				ResourceType: "OBJECT",
			},
		)
		return
	}
	if query.Has("renameObject") && r.Method == http.MethodPut {
		h.renameObject(w, r, bucketName, key)
		return
	}
	if query.Has("part") && r.Method == http.MethodGet {
		h.getUploadPart(w, r, bucketName, key)
		return
	}
	if query.Has("encryption") && r.Method == http.MethodPut {
		h.updateObjectEncryption(w, r, bucketName, key)
		return
	}
	if isUnsupportedObjectSubresource(r.URL.Query()) {
		writeNotImplemented(w)
		return
	}
	if query.Has("annotation") {
		h.handleAnnotation(w, r, bucketName, key)
		return
	}
	// Handle Object Tagging operations
	if q.Has("tagging") {
		if !h.options.Ceph && !validRequestedVersion(w, r, q.Get("versionId")) {
			return
		}
		switch r.Method {
		case http.MethodGet:
			h.handleGetObjectTagging(w, r, bucketName, key)
		case http.MethodPut:
			h.handlePutObjectTagging(w, r, bucketName, key)
		case http.MethodDelete:
			h.handleDeleteObjectTagging(w, r, bucketName, key)
		default:
			backend.WriteError(
				w,
				http.StatusMethodNotAllowed,
				"MethodNotAllowed",
				"The specified method is not allowed against this resource.",
			)
		}
		return
	}

	// Handle GetObjectAttributes operations
	if r.URL.Query().Has("attributes") && r.Method == http.MethodGet {
		h.handleGetObjectAttributes(w, r, bucketName, key)
		return
	}

	// Handle ACL operations
	if r.URL.Query().Has("acl") {
		if b, ok := h.backend.GetBucket(bucketName); ok && b.DirectoryZone != "" {
			backend.WriteError(w, 501, "NotSupported", "This bucket does not support ACLs")
			return
		}
		v := r.URL.Query().Get("versionId")
		if !h.options.Ceph && !validRequestedVersion(w, r, v) {
			return
		}
		if obj, err := h.backend.ObjectACLTarget(bucketName, key, v); err == nil {
			if obj.IsDeleteMarker {
				writeMarkerError(w, r, obj, v)
				return
			}
			if obj.VersionId != backend.NullVersionId {
				w.Header().Set("x-amz-version-id", obj.VersionId)
			}
		}
		switch r.Method {
		case http.MethodGet:
			h.handleGetObjectACL(w, r, bucketName, key)
		case http.MethodPut:
			h.handlePutObjectACL(w, r, bucketName, key)
		default:
			backend.WriteDetailedError(
				w,
				405,
				backend.ErrorResponse{
					Code:         "MethodNotAllowed",
					Message:      "The specified method is not allowed against this resource.",
					Method:       r.Method,
					ResourceType: "ACL",
				},
			)
		}
		return
	}

	// Handle Object Lock Retention operations
	if !h.options.Ceph && (query.Has("retention") || query.Has("legal-hold")) &&
		!validRequestedVersion(w, r, query.Get("versionId")) {
		return
	}
	if r.URL.Query().Has("retention") {
		switch r.Method {
		case http.MethodGet:
			h.handleGetObjectRetention(w, r, bucketName, key)
		case http.MethodPut:
			h.handlePutObjectRetention(w, r, bucketName, key)
		default:
			backend.WriteError(
				w,
				http.StatusMethodNotAllowed,
				"MethodNotAllowed",
				"The specified method is not allowed against this resource.",
			)
		}
		return
	}

	// Handle Object Lock Legal Hold operations
	if r.URL.Query().Has("legal-hold") {
		switch r.Method {
		case http.MethodGet:
			h.handleGetObjectLegalHold(w, r, bucketName, key)
		case http.MethodPut:
			h.handlePutObjectLegalHold(w, r, bucketName, key)
		default:
			backend.WriteError(
				w,
				http.StatusMethodNotAllowed,
				"MethodNotAllowed",
				"The specified method is not allowed against this resource.",
			)
		}
		return
	}

	// Handle multipart upload operations
	if query.Has("uploadId") {
		uploadId := query.Get("uploadId")
		switch r.Method {
		case http.MethodPut:
			if query.Has("partNumber") {
				// Check for copy source header (UploadPartCopy)
				if copySource := r.Header.Get("x-amz-copy-source"); copySource != "" {
					h.handleUploadPartCopy(w, r, bucketName, key, copySource)
					return
				}
				h.handleUploadPart(w, r, bucketName, key)
				return
			}
		case http.MethodPost:
			h.handleCompleteMultipartUpload(w, r, bucketName, key)
			return
		case http.MethodDelete:
			h.handleAbortMultipartUpload(w, r, bucketName, key)
			return
		case http.MethodGet:
			if uploadId != "" {
				h.handleListParts(w, r, bucketName, key)
				return
			}
		}
	}

	// Handle CreateMultipartUpload (POST with ?uploads)
	if r.Method == http.MethodPost && query.Has("uploads") {
		h.handleCreateMultipartUpload(w, r, bucketName, key)
		return
	}

	// Handle RestoreObject (POST with ?restore)
	if r.Method == http.MethodPost && query.Has("restore") {
		h.handleRestoreObject(w, r, bucketName, key)
		return
	}

	switch r.Method {
	case http.MethodPut:
		if err := h.flushServerAccessLogsIfDue(bucketName); err != nil {
			backend.WriteError(w, http.StatusForbidden, "AccessDenied", "Access Denied")
			return
		}
		if !h.options.Ceph && !validWriteCondition(w, r) {
			return
		}
		copySource := r.Header.Get("x-amz-copy-source")
		if copySource != "" {
			h.handleCopyObject(w, r, bucketName, key, copySource)
			return
		}

		inlineTags := parseTaggingHeader(r.Header.Get("x-amz-tagging"))

		// Evaluate access before reading body to avoid emitting 100-continue
		// for unauthorized requests.
		if !h.checkAccessWithContext(r, bucketName, "s3:PutObject", key, backend.PolicyEvalContext{
			RequestObjectTags: inlineTags,
		}) {
			h.writeDeniedOperation(w, r, bucketName, "s3:PutObject", key)
			return
		}

		if !validateRedirect(w, r.Header) {
			return
		}
		opts := storageOptions(r.Header)
		if !validObjectStorageClass(w, opts.StorageClass) ||
			!h.options.Ceph && !validateDigestHeaders(w, r) ||
			!h.checkInlineTags(w, r.Header.Get("x-amz-tagging"), inlineTags) {
			return
		}
		acl := h.newObjectACL(w, r, bucketName, key)
		if acl == nil {
			return
		}
		if !validBucketKey(w, r.Header) || !validWriteEncryption(w, r, opts) {
			return
		}
		opts, valid := parseObjectLockHeaders(w, r.Header, opts)
		if !valid || !h.allowCustomerEncryption(w, r, bucketName, key) {
			return
		}
		contentEncoding := r.Header.Get("Content-Encoding")
		data, trailer, ok := h.readUploadPayload(w, r)
		if !ok {
			return
		}

		if !checkContentMD5Format(w, r, data, true) {
			return
		}
		algorithm, code, msg := objectChecksumAlgorithm(r.Header, trailer)
		if code != "" {
			backend.WriteError(w, http.StatusBadRequest, code, msg)
			return
		}
		if code, msg := verifyChecksums(r.Header, trailer, data); code != "" {
			if h.options.Ceph && code == "InvalidRequest" {
				code = "BadDigest"
				msg = "The " + algorithm + " you specified did not match the calculated checksum."
			}
			backend.WriteError(w, http.StatusBadRequest, code, msg)
			return
		}

		// Strip aws-chunked from content encoding (it's a transfer encoding, not content encoding)
		storedContentEncoding := contentEncoding
		if isAWSChunkedEncoding(contentEncoding) {
			storedContentEncoding = stripAWSChunkedContentEncoding(contentEncoding)
		}

		if raw := r.Header.Get("x-amz-write-offset-bytes"); raw != "" {
			offset, err := strconv.ParseInt(raw, 10, 64)
			if err != nil || offset < 0 {
				invalidObjectArgument(w, "x-amz-write-offset-bytes", "Invalid write offset.", &raw)
				return
			}
			if !strings.HasSuffix(bucketName, "--x-s3") {
				backend.WriteError(
					w,
					400,
					"InvalidRequest",
					"Write offset is only supported for directory buckets.",
				)
				return
			}
			opts.WriteOffset = &offset
		}
		opts.IfMatch = r.Header.Get("If-Match")
		opts.IfNoneMatch = r.Header.Get("If-None-Match")
		if (opts.RetentionMode != "" || opts.LegalHoldStatus != "") &&
			r.Header.Get("Content-MD5") == "" &&
			!hasWriteChecksum(r.Header, trailer) {
			backend.WriteError(
				w,
				400,
				"InvalidRequest",
				"Content-MD5 OR x-amz-checksum- HTTP header is required for Put Object requests with Object Lock parameters",
			)
			return
		}
		opts.ContentType = r.Header.Get("Content-Type")
		opts.ContentTypeSet = r.Header.Values("Content-Type") != nil
		opts.Metadata = extractMetadata(r)
		if !validateMetadata(w, opts.Metadata) || !validSystemMetadata(w, r.Header) {
			return
		}
		opts.CacheControl = r.Header.Get("Cache-Control")
		opts.Expires = expiresHeader(r.Header.Get("Expires"))
		opts.ContentEncoding = storedContentEncoding
		opts.ContentLanguage = r.Header.Get("Content-Language")
		opts.ContentDisposition = r.Header.Get("Content-Disposition")
		opts.Tags = inlineTags
		opts.ChecksumAlgorithm = algorithm

		opts.Owner, opts.ACL = acl.Owner, acl
		if !h.resolveObjectKMS(
			w,
			r,
			bucketName,
			key,
			&opts.ServerSideEncryption,
			&opts.SSEKMSKeyId,
			opts.SSECustomerAlgorithm,
			&opts.KMSSettings,
		) {
			return
		}
		obj, err := h.hooks.putObject(h, bucketName, key, data, opts)
		if err != nil {
			switch {
			case errors.Is(err, backend.ErrInvalidWriteOffset):
				backend.WriteError(
					w,
					400,
					"InvalidWriteOffset",
					"The write offset value that you specified does not match the current object size.",
				)
				return
			case errors.Is(err, backend.ErrTooManyParts):
				backend.WriteError(
					w,
					400,
					"TooManyParts",
					"You have attempted to add more parts than the maximum of 10000.",
				)
				return
			case errors.Is(err, backend.ErrEncryptionMismatch):
				backend.WriteError(
					w,
					400,
					"EncryptionTypeMismatch",
					"The existing object was created with a different encryption type. Subsequent write requests must include the appropriate encryption parameters in the request or while creating the session.",
				)
				return
			}
			if errors.Is(err, backend.ErrObjectNotFound) {
				backend.WriteError(w, 404, "NoSuchKey", "The specified key does not exist.")
				return
			}
			if errors.Is(err, backend.ErrPreconditionFailed) {
				backend.WriteError(
					w,
					412,
					"PreconditionFailed",
					"At least one of the pre-conditions you specified did not hold",
				)
				return
			}
			if errors.Is(err, backend.ErrInvalidRequest) {
				backend.WriteError(
					w,
					http.StatusBadRequest,
					"InvalidRequest",
					"Bucket is missing ObjectLockConfiguration",
				)
				return
			}
			if errors.Is(err, backend.ErrBadDigest) {
				backend.WriteError(
					w,
					http.StatusBadRequest,
					"BadDigest",
					"The Content-MD5 you specified did not match what we received.",
				)
				return
			}
			backend.WriteError(
				w,
				http.StatusNotFound,
				"NoSuchBucket",
				"The specified bucket does not exist.",
			)
			return
		}

		if opts.WriteOffset != nil {
			w.Header().Set("x-amz-object-size", strconv.FormatInt(obj.Size, 10))
		}
		w.Header().Set("ETag", obj.ETag)
		// Add version ID header if versioning is enabled
		if obj.VersionId != backend.NullVersionId {
			w.Header().Set("x-amz-version-id", obj.VersionId)
		}
		setEncryptionHeaders(w, obj)
		h.setLifecycleExpirationHeader(w, bucketName, key, obj)
		// Return checksum headers for PutObject response
		setChecksumResponseHeaders(w, obj)
		w.WriteHeader(http.StatusOK)

	case http.MethodGet, http.MethodHead:
		if !validResponseOverrides(w, query) {
			return
		}
		var partNumber int
		if query.Has("partNumber") {
			value := query.Get("partNumber")
			var err error
			partNumber, err = strconv.Atoi(value)
			if err != nil || partNumber < 1 || partNumber > 10000 {
				backend.WriteInvalidArgument(
					w,
					"partNumber",
					&value,
					"Part number must be an integer between 1 and 10000, inclusive",
				)
				return
			}
		}
		// Reject SSE write-headers on read operations
		if r.Header.Get("x-amz-server-side-encryption") != "" {
			invalidObjectArgument(
				w,
				encryptionHeader,
				"x-amz-server-side-encryption header is not supported for this operation.",
				new(r.Header.Get(encryptionHeader)),
			)
			return
		}

		obj := h.objectForRead(w, r, bucketName, key)
		if obj == nil {
			return
		}
		// Archived objects require restore before GET.
		// AWS returns 403 InvalidObjectState for GetObject on archived
		// objects without a valid restore, regardless of read-through.
		if r.Method == http.MethodGet && isArchivedStorageClass(obj.StorageClass) &&
			!isObjectRestored(obj) {
			if backend.CloudAllowReadThrough() {
				restoreDays := backend.CloudReadThroughRestoreDays()
				if restoreDays < 2 {
					restoreDays = 2
				}
				_, _ = h.backend.RestoreObject(
					bucketName,
					key,
					r.URL.Query().Get("versionId"),
					restoreDays,
				)
			}
			backend.WriteDetailedError(w, http.StatusForbidden, backend.ErrorResponse{
				Code: "InvalidObjectState", StorageClass: obj.StorageClass,
				Message: "The operation is not valid for the object's storage class",
			})
			return
		}

		checksumMode := r.Header.Get("x-amz-checksum-mode")
		if checksumMode != "" && !strings.EqualFold(checksumMode, "ENABLED") {
			if r.Method == http.MethodHead {
				w.Header().Set("Content-Type", "application/xml")
				w.WriteHeader(http.StatusNotFound)
				return
			}
			backend.WriteError(
				w,
				http.StatusBadRequest,
				"InvalidRequest",
				"Value for x-amz-checksum-mode header is invalid.",
			)
			return
		}
		var part *backend.ObjectPart
		var start int64
		size := obj.Size
		data := obj.Body()
		partial := query.Has("partNumber")
		rangeHeader := r.Header.Get("Range")
		if partial && rangeHeader != "" {
			backend.WriteError(
				w,
				400,
				"InvalidRequest",
				"Cannot specify both Range header and partNumber query parameter",
			)
			return
		}

		if obj.SSEKMSKeyId != "" && r.URL.Query().Has("Signature") {
			backend.WriteInvalidArgument(
				w,
				"Authorization",
				nil,
				"Requests specifying Server Side Encryption with AWS KMS managed keys require AWS Signature Version 4.",
			)
			return
		}
		if r.Method == http.MethodGet && obj.SSEKMSKeyId != "" {
			if _, ok := h.usableKey(w, r, obj.SSEKMSKeyId); !ok {
				return
			}
		}
		var partFound bool
		if partial {
			data, size, part, partFound = getPartData(obj, partNumber)
			// RGW rejects a missing part before checking the customer key.
			// Its InvalidPart response carries no part count or object size.
			if !partFound && h.options.Ceph {
				backend.WriteError(w, 400, "InvalidPart", "The specified part could not be found.")
				return
			}
		}
		// HEAD with partNumber does not disclose an encrypted object's
		// part inventory to a caller without the customer key.
		if partial && r.Method == http.MethodHead && obj.SSECustomerAlgorithm != "" &&
			!hasCustomerKeyHeaders(r.Header) {
			backend.WriteError(w, 404, "NoSuchKey", "The specified key does not exist.")
			return
		}
		// Authenticate before conditional and range responses can disclose
		// metadata, object size, or part counts.
		if obj.SSECustomerAlgorithm != "" && h.validateSSECAccess(w, r, obj) {
			return
		}

		exposeVersion := h.exposeObjectVersion(bucketName, obj.VersionId)

		// Evaluate conditional headers before returning content
		condResult := evaluateConditionalHeaders(r, obj)
		if condResult.ShouldReturn {
			w.Header().Set("ETag", obj.ETag)
			w.Header().Set("Last-Modified", obj.LastModified.Format(http.TimeFormat))
			if exposeVersion {
				w.Header().Set("x-amz-version-id", obj.VersionId)
			}
			if condResult.StatusCode == http.StatusPreconditionFailed {
				condition := "If-Match"
				if r.Header.Get("If-Match") == "" {
					condition = "If-Unmodified-Since"
				}
				backend.WriteDetailedError(
					w,
					412,
					backend.ErrorResponse{
						Code:      "PreconditionFailed",
						Condition: condition,
						Message:   "At least one of the pre-conditions you specified did not hold",
					},
				)
				return
			}
			setReadMetadata(w, obj, query.Has("partNumber"))
			applyResponseOverrides(w, r)
			w.WriteHeader(condResult.StatusCode)
			return
		}

		if partial {
			if !partFound {
				backend.WriteDetailedError(
					w,
					http.StatusRequestedRangeNotSatisfiable,
					backend.ErrorResponse{
						Code:                "InvalidPartNumber",
						Message:             "The requested partnumber is not satisfiable",
						PartNumberRequested: partNumber,
						ActualPartCount:     max(1, len(obj.Parts)),
					},
				)
				return
			}
			// An empty object has no byte range to advertise for part 1.
			partial = size > 0
			for _, p := range obj.Parts {
				if p.PartNumber == partNumber {
					break
				}
				start += p.Size
			}
		} else if rangeHeader != "" && ifRangeMatches(r, obj) {
			first, last, rangeErr := parseRangeHeader(rangeHeader, obj.Size)
			if errors.Is(rangeErr, backend.ErrInvalidRange) {
				backend.WriteDetailedError(
					w,
					http.StatusRequestedRangeNotSatisfiable,
					backend.ErrorResponse{
						Code: "InvalidRange", Message: "The requested range is not satisfiable",
						RangeRequested: rangeHeader, ActualObjectSize: &obj.Size,
					},
				)
				return
			}
			if rangeErr == nil {
				start, size, partial = first, last-first+1, true
				data = data.Slice(first, last+1)
			}
		}

		// For plain objects, S3 evaluates conditions and ranges before
		// reporting that customer key headers do not apply.
		if obj.SSECustomerAlgorithm == "" && h.validateSSECAccess(w, r, obj) {
			return
		}

		// Set common headers
		w.Header().Set("ETag", obj.ETag)
		w.Header().Set("Content-Type", obj.ContentType)
		w.Header().Set("Last-Modified", obj.LastModified.Format(http.TimeFormat))
		w.Header().Set("Accept-Ranges", "bytes")
		if exposeVersion {
			w.Header().Set("x-amz-version-id", obj.VersionId)
		}
		if checksumMode != "" {
			switch {
			case part != nil && (obj.ChecksumType == "COMPOSITE" || h.options.Ceph && part.Size != obj.Size):
				setPartChecksumResponseHeaders(w, obj.ChecksumType, part)
			case part != nil && part.Size == obj.Size,
				part == nil && (!partial || query.Has("partNumber")):
				setChecksumResponseHeaders(w, obj)
			}
		}
		if obj.ContentEncoding != "" {
			w.Header().Set("Content-Encoding", obj.ContentEncoding)
		}
		if obj.ContentLanguage != "" {
			w.Header().Set("Content-Language", obj.ContentLanguage)
		}
		if obj.ContentDisposition != "" {
			w.Header().Set("Content-Disposition", obj.ContentDisposition)
		}
		setReadMetadata(w, obj, query.Has("partNumber"))
		// Set Object Lock headers
		setObjectLockHeaders(w, obj)
		// Set StorageClass and SSE headers
		setStorageAndEncryptionHeaders(w, obj)
		// Set x-amz-restore header for archived objects
		setRestoreHeader(w, obj)
		if obj.ReplicationStatus != "" {
			w.Header().Set("x-amz-replication-status", obj.ReplicationStatus)
		}
		h.setLifecycleExpirationHeader(w, bucketName, key, obj)
		// Set Website Redirect Location header
		if obj.WebsiteRedirectLocation != "" {
			w.Header().Set("x-amz-website-redirect-location", obj.WebsiteRedirectLocation)
		}

		// Apply response header overrides from query parameters
		applyResponseOverrides(w, r)

		w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
		if partial {
			w.Header().
				Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, start+size-1, obj.Size))
			w.WriteHeader(http.StatusPartialContent)
		} else {
			w.WriteHeader(http.StatusOK)
		}
		if r.Method == http.MethodGet {
			_, _ = data.WriteTo(w)
		}

	case http.MethodDelete:
		versionId := r.URL.Query().Get("versionId")
		if !h.options.Ceph && !validRequestedVersion(w, r, versionId) {
			return
		}
		if versionId != "" && !h.mfaDeleteSatisfied(r, bucketName) {
			backend.WriteError(
				w,
				http.StatusForbidden,
				"AccessDenied",
				"Mfa Authentication must be used for this request",
			)
			return
		}
		if !h.validDeleteBypass(w, r, bucketName) || !h.validDeleteConditions(w, r, bucketName) {
			return
		}
		var check func(*backend.Object) error
		if len(r.Header.Values("If-Match")) > 0 || r.Header.Get("x-amz-if-match-size") != "" ||
			r.Header.Get("x-amz-if-match-last-modified-time") != "" {
			check = func(obj *backend.Object) error {
				if obj == nil && h.options.Ceph {
					return nil
				}
				if obj == nil && strings.HasSuffix(bucketName, "--x-s3") {
					return &deleteConditionError{
						404,
						"NoSuchKey",
						"The specified key does not exist.",
					}
				}
				if status, code, msg := evaluateDeletePreconditions(r, obj); status != 0 {
					return &deleteConditionError{status, code, msg}
				}
				return nil
			}
		}
		bypass, allowed := h.authorizeBypass(w, r, bucketName, key)
		if !allowed {
			return
		}
		result, err := h.backend.DeleteObjectChecked(
			bucketName,
			key,
			versionId,
			bypass,
			check,
		)
		if failure, ok := err.(*deleteConditionError); ok {
			backend.WriteError(w, failure.status, failure.code, failure.message)
			return
		}
		if err != nil {
			if errors.Is(err, backend.ErrObjectLocked) {
				backend.WriteError(w, http.StatusForbidden, "AccessDenied", objectLockedMessage)
				return
			}
			if errors.Is(err, backend.ErrBucketNotFound) {
				backend.WriteError(
					w,
					http.StatusNotFound,
					"NoSuchBucket",
					"The specified bucket does not exist.",
				)
				return
			}
			if errors.Is(err, backend.ErrVersionNotFound) {
				backend.WriteError(
					w,
					http.StatusNotFound,
					"NoSuchVersion",
					"The specified version does not exist.",
				)
				return
			}
			// S3 DeleteObject is idempotent: deleting a specific version of a
			// non-existent key succeeds with 204 (mirrors DeleteObjects
			// behavior which returns success when the key does not exist).
			if errors.Is(err, backend.ErrObjectNotFound) {
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}

		// Set response headers based on result
		if result != nil {
			if result.VersionId != "" &&
				(result.IsDeleteMarker || result.VersionId != backend.NullVersionId || versionId != "") {
				w.Header().Set("x-amz-version-id", result.VersionId)
			}
			if result.IsDeleteMarker {
				w.Header().Set("x-amz-delete-marker", "true")
			}
		}
		w.WriteHeader(http.StatusNoContent)

	default:
		backend.WriteError(
			w,
			http.StatusMethodNotAllowed,
			"MethodNotAllowed",
			"The specified method is not allowed against this resource.",
		)
	}
}

// Relative components are literal parts of an S3 key, but the cumulative
// number of parent segments must never exceed the number of child segments.
func escapesBucket(key string) bool {
	depth := 0
	for part := range strings.SplitSeq(key, "/") {
		switch part {
		case "", ".":
		case "..":
			if depth == 0 {
				return true
			}
			depth--
		default:
			depth++
		}
	}
	return false
}

func containsUnreadableURIKeyRune(key string) bool {
	// Percent-encoded object keys can contain controls such as tab and LF.
	// XML 1.0 applies its own character restrictions to DeleteObjects.
	return strings.IndexByte(key, 0) >= 0 || !utf8.ValidString(key)
}

func (h *Handler) existingObjectTagsForPolicy(
	bucketName, key, versionID string,
) map[string]string {
	var (
		obj *backend.Object
		err error
	)
	if versionID != "" {
		obj, err = h.backend.GetObjectVersion(bucketName, key, versionID)
	} else {
		obj, err = h.backend.GetObject(bucketName, key)
	}
	if err != nil || obj == nil || obj.IsDeleteMarker || len(obj.Tags) == 0 {
		return nil
	}
	tags := make(map[string]string, len(obj.Tags))
	for k, v := range obj.Tags {
		tags[k] = v
	}
	return tags
}

// mfaDeleteSatisfied reports whether a version-deleting request may proceed
// under the bucket's MFA Delete setting: when MFA Delete is enabled, AWS
// requires a well-formed x-amz-mfa header (minis3 checks the format only).
func (h *Handler) mfaDeleteSatisfied(r *http.Request, bucketName string) bool {
	_, mfaDelete, err := h.backend.GetBucketVersioning(bucketName)
	if err != nil || mfaDelete != backend.MFADeleteEnabled {
		return true
	}
	return validateMFAHeader(r.Header.Get("x-amz-mfa")) == nil
}

// handleDeleteObjects handles batch delete operations.
func (h *Handler) handleDeleteObjects(w http.ResponseWriter, r *http.Request, bucketName string) {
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

	if !validateObjectPayload(w, r, body) {
		return
	}

	deleteReq, ok := h.decodeDeleteRequest(w, r, bucketName, body)
	if !ok {
		return
	}
	loggedKeys := make([]string, 0, len(deleteReq.Objects))
	for _, obj := range deleteReq.Objects {
		loggedKeys = append(loggedKeys, obj.Key)
	}
	if len(loggedKeys) > 0 {
		ctx := context.WithValue(r.Context(), deleteLogKeysContextKey, loggedKeys)
		*r = *r.WithContext(ctx)
	}

	// With MFA Delete enabled, deleting specific versions requires a valid
	// x-amz-mfa header; such entries fail individually with AccessDenied.
	var mfaDenied []backend.ObjectIdentifier
	if !h.mfaDeleteSatisfied(r, bucketName) {
		allowed := deleteReq.Objects[:0:0]
		for _, obj := range deleteReq.Objects {
			if obj.VersionId != "" {
				mfaDenied = append(mfaDenied, obj)
			} else {
				allowed = append(allowed, obj)
			}
		}
		deleteReq.Objects = allowed
	}

	// Each key is authorized on its own, like a single DeleteObject; denied
	// keys fail individually with AccessDenied.
	var failures []backend.DeleteError
	authorized := deleteReq.Objects[:0:0]
	bypassGovernance := strings.EqualFold(r.Header.Get("x-amz-bypass-governance-retention"), "true")
	for _, obj := range deleteReq.Objects {
		action := "s3:DeleteObject"
		if obj.VersionId != "" {
			action = "s3:DeleteObjectVersion"
		}
		if !h.checkAccessWithContext(r, bucketName, action, obj.Key, backend.PolicyEvalContext{
			ExistingObjectTags: h.existingObjectTagsForPolicy(bucketName, obj.Key, obj.VersionId),
		}) {
			failures = append(
				failures,
				backend.DeleteError{
					Key:       obj.Key,
					VersionId: obj.VersionId,
					Code:      "AccessDenied",
					Message:   h.operationDenial(r, bucketName, action, obj.Key),
				},
			)
			continue
		}
		if !h.options.Ceph && obj.ETag != "" && obj.VersionId != "" {
			failures = append(failures, backend.DeleteError{
				Key:       obj.Key,
				VersionId: obj.VersionId,
				Code:      "NotImplemented",
				Message:   "A form field you provided implies functionality that is not implemented",
			})
			continue
		}
		if !h.options.Ceph && !backend.ValidVersionID(obj.VersionId) {
			failures = append(
				failures,
				backend.DeleteError{
					Key:       obj.Key,
					VersionId: obj.VersionId,
					Code:      "NoSuchVersion",
					Message:   "The specified version does not exist.",
				},
			)
			continue
		}
		if bypassGovernance &&
			!h.checkAccess(r, bucketName, "s3:BypassGovernanceRetention", obj.Key) {
			failures = append(
				failures,
				backend.DeleteError{
					Key:       obj.Key,
					VersionId: obj.VersionId,
					Code:      "AccessDenied",
					Message: h.operationDenial(
						r,
						bucketName,
						"s3:BypassGovernanceRetention",
						obj.Key,
					),
				},
			)
			continue
		}
		authorized = append(authorized, obj)
	}
	deleteReq.Objects = authorized

	results, err := h.backend.DeleteObjects(bucketName, deleteReq.Objects, bypassGovernance)
	if err != nil {
		backend.WriteError(
			w,
			http.StatusNotFound,
			"NoSuchBucket",
			"The specified bucket does not exist.",
		)
		return
	}

	resp := backend.DeleteResult{
		Xmlns: backend.S3Xmlns,
	}
	resp.Errors = failures
	for _, obj := range mfaDenied {
		resp.Errors = append(resp.Errors, backend.DeleteError{
			Key:       obj.Key,
			VersionId: obj.VersionId,
			Code:      "AccessDenied",
			Message:   "Mfa Authentication must be used for this request",
		})
	}

	for _, result := range results {
		if result.Error != nil {
			errCode := "InternalError"
			errMsg := result.Error.Error()
			if errors.Is(result.Error, backend.ErrObjectLocked) {
				errCode = "AccessDenied"
				errMsg = objectLockedMessage
			} else if errors.Is(result.Error, backend.ErrObjectNotFound) {
				errCode = "NoSuchKey"
				errMsg = "The specified key does not exist."
			} else if errors.Is(result.Error, backend.ErrPreconditionFailed) {
				errCode = "PreconditionFailed"
				if strings.HasSuffix(bucketName, "--x-s3") {
					errCode = "412 Precondition Failed"
				}
				errMsg = "At least one of the pre-conditions you specified did not hold"
			}
			resp.Errors = append(resp.Errors, backend.DeleteError{
				Key:       result.Key,
				VersionId: result.VersionId,
				Code:      errCode,
				Message:   errMsg,
			})
		} else if !deleteReq.Quiet {
			deleted := backend.DeletedObject{
				Key: result.Key,
			}
			if result.VersionId != "" {
				deleted.VersionId = result.VersionId
			}
			if result.DeleteMarker {
				deleted.DeleteMarker = true
				if result.DeleteMarkerVersionId != "" {
					deleted.DeleteMarkerVersionId = result.DeleteMarkerVersionId
				}
			}
			resp.Deleted = append(resp.Deleted, deleted)
		}
	}

	w.Header().Set("Content-Type", "application/xml")
	_, _ = w.Write([]byte(xml.Header))
	output, err := h.hooks.xmlMarshal(resp)
	if err != nil {
		backend.WriteError(
			w,
			http.StatusInternalServerError,
			"InternalError",
			"Failed to marshal XML response",
		)
		return
	}
	_, _ = w.Write(output)
}

// isNoncurrentVersion reports whether versionId names an existing version of
// key that is not the current version.
func (h *Handler) isNoncurrentVersion(bucketName, key, versionId string) bool {
	if versionId == "" {
		return false
	}
	current, err := h.backend.GetObject(bucketName, key)
	if err != nil {
		return false
	}
	return current.VersionId != versionId
}

// GET and COPY expose the literal null version on suspended buckets so it
// can be explicitly addressed, including by a subsequent DeleteObject.
func (h *Handler) exposeObjectVersion(bucket, id string) bool {
	if id != backend.NullVersionId {
		return true
	}
	status, _, _ := h.backend.GetBucketVersioning(bucket)
	return status != backend.VersioningUnset
}

// handleCopyObject handles copy object operations.
func (h *Handler) handleCopyObject(
	w http.ResponseWriter,
	r *http.Request,
	dstBucket, dstKey, copySource string,
) {
	// Parse versionId from copy source BEFORE URL-decoding
	// (format: /bucket/key?versionId=xxx or /bucket/key%3Fencoded?versionId=xxx)
	var srcVersionId string
	pathPart := copySource
	if idx := strings.Index(copySource, "?"); idx != -1 {
		queryStr := copySource[idx+1:]
		pathPart = copySource[:idx]
		if values, err := url.ParseQuery(queryStr); err == nil {
			srcVersionId = values.Get("versionId")
		}
	}

	const copyHeader = "x-amz-copy-source"
	if scheme, _, ok := strings.Cut(pathPart, "://"); ok && !strings.Contains(scheme, "/") {
		backend.WriteInvalidArgument(w, copyHeader, new(copyHeader), "Invalid copy source URI.")
		return
	}
	decodedCopySource, err := url.QueryUnescape(pathPart)
	if err != nil {
		backend.WriteError(
			w,
			http.StatusBadRequest,
			"InvalidArgument",
			"Invalid x-amz-copy-source header: malformed URL encoding",
		)
		return
	}

	if arn, k, found := strings.Cut(
		strings.TrimPrefix(decodedCopySource, "/"),
		"/object/",
	); found &&
		strings.HasPrefix(arn, "arn:aws:s3:") {
		p, ok := h.backend.AccessPoint(arn)
		if !ok {
			backend.WriteError(
				w,
				404,
				"NoSuchAccessPoint",
				"The specified access point does not exist",
			)
			return
		}
		decodedCopySource = "/" + p.Bucket + "/" + k
	}
	srcBucket, srcKey := extractBucketAndKey(decodedCopySource)
	if srcBucket == "" || srcKey == "" {
		backend.WriteInvalidArgument(
			w,
			copyHeader,
			new(copyHeader),
			"Invalid copy source object key",
		)
		return
	}

	if !backend.ValidVersionID(srcVersionId) {
		backend.WriteError(w, 400, "InvalidRequest", "Invalid Request")
		return
	}
	if !h.authorizeCopySource(r, srcBucket, srcKey, srcVersionId) {
		action := "s3:GetObject"
		if srcVersionId != "" {
			action = "s3:GetObjectVersion"
		}
		h.writeDeniedOperation(w, r, srcBucket, action, srcKey)
		return
	}
	// Check bucket policy on destination bucket (PutObject)
	if !h.checkAccess(r, dstBucket, "s3:PutObject", dstKey) {
		h.writeDeniedOperation(w, r, dstBucket, "s3:PutObject", dstKey)
		return
	}

	if value := r.Header.Get("Range"); value != "" {
		backend.WriteInvalidArgument(w, "Range", &value, "RANGE is not supported in Copy!")
		return
	}
	if value := r.Header.Get("x-amz-copy-source-range"); value != "" {
		backend.WriteInvalidArgument(w, "x-amz-copy-source-range", &value, "Illegal copy header")
		return
	}
	for _, field := range []string{"algorithm", "key", "key-md5"} {
		name := "x-amz-copy-source-x-amz-server-side-encryption-customer-" + field
		if v := r.Header.Get(name); v != "" {
			backend.WriteInvalidArgument(w, name, &v, "Illegal copy header")
			return
		}
	}
	if !validateRedirect(w, r.Header) {
		return
	}
	// Get metadata directive
	metadataDirective := r.Header.Get("x-amz-metadata-directive")
	if metadataDirective == "" {
		metadataDirective = "COPY"
	}
	if metadataDirective != "COPY" && metadataDirective != "REPLACE" {
		invalidObjectArgument(
			w,
			"x-amz-metadata-directive",
			"Unknown metadata directive.",
			&metadataDirective,
		)
		return
	}

	// Extract Website Redirect Location header for copy
	websiteRedirect := r.Header.Get("x-amz-website-redirect-location")

	// Get tagging directive
	taggingDirective := r.Header.Get("x-amz-tagging-directive")
	if taggingDirective == "" {
		taggingDirective = "COPY"
	}
	if taggingDirective != "COPY" && taggingDirective != "REPLACE" {
		invalidObjectArgument(
			w,
			"x-amz-tagging-directive",
			"Unknown tagging directive.",
			&taggingDirective,
		)
		return
	}

	if value := r.Header.Get(
		"x-amz-object-annotation-directive",
	); value != "" && value != "COPY" &&
		value != "EXCLUDE" {
		invalidObjectArgument(
			w,
			"x-amz-object-annotation-directive",
			"The annotation directive is not valid. Valid values are COPY and EXCLUDE.",
			&value,
		)
		return
	}
	// Build copy options
	opts := backend.CopyObjectOptions{
		ExcludeAnnotations: r.Header.Get("x-amz-object-annotation-directive") == "EXCLUDE",
		MetadataDirective:  metadataDirective,
		TaggingDirective:   taggingDirective,
	}

	// If tagging directive is REPLACE, extract new tags from request header
	if taggingDirective == "REPLACE" {
		opts.Tags = parseTaggingHeader(r.Header.Get("x-amz-tagging"))
		if !h.checkInlineTags(w, r.Header.Get("x-amz-tagging"), opts.Tags) {
			return
		}
	}

	// Extract Checksum Algorithm
	if checksumAlgo := r.Header.Get("x-amz-checksum-algorithm"); checksumAlgo != "" {
		if !knownChecksum(checksumAlgo) {
			backend.WriteError(w, http.StatusBadRequest, "InvalidRequest", unsupportedChecksum)
			return
		}
		opts.ChecksumAlgorithm = checksumAlgo
	}

	common, valid := parseObjectWriteHeaders(w, r)
	if !valid || !h.allowCustomerEncryption(w, r, dstBucket, dstKey) {
		return
	}
	if !h.resolveObjectKMS(
		w,
		r,
		dstBucket,
		dstKey,
		&common.ServerSideEncryption,
		&common.SSEKMSKeyId,
		common.SSECustomerAlgorithm,
		&common.KMSSettings,
	) {
		return
	}
	dst, _ := h.backend.GetBucket(dstBucket)
	if dst != nil && !dst.ObjectLockEnabled &&
		(common.LegalHoldStatus != "" || common.RetentionMode != "" || common.EventHold.Status != "") {
		backend.WriteError(w, 400, "InvalidRequest", "Bucket is missing ObjectLockConfiguration")
		return
	}
	// Validate source encryption before copying data to a new destination.
	{
		srcObj, err := h.backend.GetObjectVersion(srcBucket, srcKey, srcVersionId)
		if err != nil {
			if errors.Is(err, backend.ErrBucketNotFound) {
				backend.WriteDetailedError(
					w,
					404,
					backend.ErrorResponse{
						Code:       "NoSuchBucket",
						BucketName: srcBucket,
						Message:    "The specified bucket does not exist.",
					},
				)
			} else if errors.Is(err, backend.ErrVersionNotFound) {
				backend.WriteDetailedError(
					w,
					404,
					backend.ErrorResponse{
						Code:      "NoSuchVersion",
						Key:       srcKey,
						VersionId: srcVersionId,
						Message:   "The specified version does not exist.",
					},
				)
			} else {
				backend.WriteDetailedError(
					w,
					404,
					backend.ErrorResponse{
						Code:    "NoSuchKey",
						Key:     srcKey,
						Message: "The specified key does not exist.",
					},
				)
			}
			return
		}
		if srcObj.IsDeleteMarker {
			if srcVersionId != "" {
				backend.WriteError(
					w,
					http.StatusBadRequest,
					"InvalidRequest",
					"The source of a copy request may not specifically refer to a delete marker by version id.",
				)
				return
			}
			w.Header().Set("x-amz-delete-marker", "true")
			w.Header().Set("x-amz-version-id", srcObj.VersionId)
			backend.WriteDetailedError(
				w,
				404,
				backend.ErrorResponse{
					Code:    "NoSuchKey",
					Key:     srcKey,
					Message: "The specified key does not exist.",
				},
			)
			return
		}

		if isArchivedStorageClass(srcObj.StorageClass) && !isObjectRestored(srcObj) {
			backend.WriteDetailedError(
				w,
				403,
				backend.ErrorResponse{
					Code:         "InvalidObjectState",
					StorageClass: srcObj.StorageClass,
					Message:      "Operation is not valid for the source object's storage class",
				},
			)
			return
		}
		// Check for self-copy without REPLACE. Copying an older version onto
		// its own key is AWS's documented way to restore a previous version,
		// so a copy source that names a non-current version is allowed.
		if (dst == nil || dst.DefaultStorageClass == "") && srcBucket == dstBucket &&
			srcKey == dstKey &&
			metadataDirective != "REPLACE" &&
			!h.isNoncurrentVersion(srcBucket, srcKey, srcVersionId) &&
			websiteRedirect == "" &&
			r.Header.Get("x-amz-storage-class") == "" &&
			r.Header.Get(
				"x-amz-server-side-encryption",
			) == "" &&
			r.Header.Get(encryptionHeader+"-customer-algorithm") == "" {
			backend.WriteError(
				w,
				http.StatusBadRequest,
				"InvalidRequest",
				"This copy request is illegal because it is trying to copy an object to itself without changing the object's metadata, storage class, website redirect location or encryption attributes.",
			)
			return
		}

		if dst != nil && dst.DirectoryZone != "" {
			if len(srcObj.Tags) > 0 && taggingDirective == "COPY" {
				backend.WriteError(
					w,
					501,
					"NotImplemented",
					"This bucket does not support copying source objects with Object Tags.",
				)
				return
			}
			if directive := r.Header.Get(
				"x-amz-object-annotation-directive",
			); directive == "COPY" ||
				directive != "EXCLUDE" && len(srcObj.Annotations) > 0 {
				backend.WriteError(
					w,
					501,
					"NotImplemented",
					"Annotations are not supported for S3 directory buckets.",
				)
				return
			}
		}
		if denyCustomerKey(
			w,
			r.Header,
			srcObj,
			"x-amz-copy-source-server-side-encryption-customer",
		) {
			return
		}
		if srcObj.SSEKMSKeyId != "" {
			if _, ok := h.usableKey(w, r, srcObj.SSEKMSKeyId); !ok {
				return
			}
		}
		if condition := copySourceCondition(r, srcObj); condition != "" {
			backend.WriteDetailedError(
				w,
				412,
				backend.ErrorResponse{
					Code:      "PreconditionFailed",
					Condition: condition,
					Message:   "At least one of the pre-conditions you specified did not hold",
				},
			)
			return
		}
	}

	// If REPLACE, extract new metadata from request headers
	if metadataDirective == "REPLACE" {
		opts.ContentType = r.Header.Get("Content-Type")
		opts.ContentTypeSet = r.Header.Values("Content-Type") != nil
		opts.Metadata = extractMetadata(r)
		if !validateMetadata(w, opts.Metadata) {
			return
		}
		opts.CacheControl = r.Header.Get("Cache-Control")
		opts.Expires = expiresHeader(r.Header.Get("Expires"))
		opts.ContentEncoding = r.Header.Get("Content-Encoding")
		opts.ContentLanguage = r.Header.Get("Content-Language")
		opts.ContentDisposition = r.Header.Get("Content-Disposition")
	}

	opts.EventHold = common.EventHold
	opts.RetentionMode = common.RetentionMode
	opts.RetainUntilDate = common.RetainUntilDate
	opts.LegalHoldStatus = common.LegalHoldStatus
	opts.ServerSideEncryption = common.ServerSideEncryption
	opts.SSEKMSKeyId = common.SSEKMSKeyId
	opts.SSECustomerAlgorithm = common.SSECustomerAlgorithm
	opts.SSECustomerKeyMD5 = common.SSECustomerKeyMD5
	opts.StorageClass = common.StorageClass
	opts.WebsiteRedirectLocation = common.WebsiteRedirectLocation

	acl := h.newObjectACL(w, r, dstBucket, dstKey)
	if acl == nil {
		return
	}
	opts.Owner, opts.ACL = acl.Owner, acl
	opts.KMSSettings = common.KMSSettings
	opts.IfMatch = r.Header.Get("If-Match")
	opts.IfNoneMatch = r.Header.Get("If-None-Match")

	obj, srcVersionIdUsed, err := h.hooks.copyObject(
		h,
		srcBucket,
		srcKey,
		srcVersionId,
		dstBucket,
		dstKey,
		opts,
	)
	if err != nil {
		if errors.Is(err, backend.ErrPreconditionFailed) {
			backend.WriteError(
				w,
				412,
				"PreconditionFailed",
				"At least one of the pre-conditions you specified did not hold",
			)
		} else if errors.Is(err, backend.ErrObjectNotFound) {
			backend.WriteError(w, 404, "NoSuchKey", "The specified key does not exist.")
		} else if errors.Is(err, backend.ErrSourceBucketNotFound) ||
			errors.Is(err, backend.ErrDestinationBucketNotFound) {
			backend.WriteError(
				w,
				http.StatusNotFound,
				"NoSuchBucket",
				"The specified bucket does not exist.",
			)
		} else if errors.Is(err, backend.ErrSourceObjectNotFound) {
			backend.WriteDetailedError(
				w,
				404,
				backend.ErrorResponse{
					Code:    "NoSuchKey",
					Key:     srcKey,
					Message: "The specified key does not exist.",
				},
			)
		} else if errors.Is(err, backend.ErrVersionNotFound) {
			backend.WriteError(
				w,
				http.StatusNotFound,
				"NoSuchVersion",
				"The specified version does not exist.",
			)
		} else if errors.Is(err, backend.ErrCopyTooLarge) {
			writeOversizedCopy(w)
		} else if errors.Is(err, backend.ErrCopySourceDeleteMarker) {
			backend.WriteError(
				w,
				http.StatusBadRequest,
				"InvalidRequest",
				"The source of a copy request may not specifically refer to a delete marker by version id.",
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

	// Add source version ID header if specified
	if srcVersionIdUsed != "" && (srcVersionIdUsed != backend.NullVersionId || srcVersionId != "") {
		w.Header().Set("x-amz-copy-source-version-id", srcVersionIdUsed)
	}

	if h.exposeObjectVersion(dstBucket, obj.VersionId) {
		w.Header().Set("x-amz-version-id", obj.VersionId)
	}
	// Return SSE headers
	setStorageAndEncryptionHeaders(w, obj)

	h.setLifecycleExpirationHeader(w, dstBucket, dstKey, obj)
	resp := backend.CopyObjectResult{
		GetObjectAttributesChecksum: objectChecksum(obj),
		ETag:                        obj.ETag,
		LastModified: obj.LastModified.UTC().
			Truncate(time.Second).
			Format(s3Timestamp),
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

// handleGetObjectACL handles GetObjectAcl requests.
func (h *Handler) handleGetObjectACL(
	w http.ResponseWriter,
	r *http.Request,
	bucketName, key string,
) {
	versionId := r.URL.Query().Get("versionId")
	acl, err := h.hooks.getObjectACL(h, bucketName, key, versionId)
	if err != nil {
		if errors.Is(err, backend.ErrBucketNotFound) {
			backend.WriteError(
				w,
				http.StatusNotFound,
				"NoSuchBucket",
				"The specified bucket does not exist.",
			)
		} else if errors.Is(err, backend.ErrObjectNotFound) {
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
		} else {
			backend.WriteError(w, http.StatusInternalServerError, "InternalError", err.Error())
		}
		return
	}

	config := h.getBucketPublicAccessBlock(bucketName)
	ignorePublicACLs := config != nil && config.IgnorePublicAcls
	acl = h.aclResponse(acl, ignorePublicACLs)

	w.Header().Set("Content-Type", "application/xml")
	_, _ = w.Write([]byte(xml.Header))
	output, err := h.hooks.xmlMarshal(acl)
	if err != nil {
		backend.WriteError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	_, _ = w.Write(output)
}

// handlePutObjectACL handles PutObjectAcl requests.
func (h *Handler) handlePutObjectACL(
	w http.ResponseWriter,
	r *http.Request,
	bucketName, key string,
) {
	h.putACL(w, r, bucketName, key)
}

// writePutObjectACLError writes the appropriate error response for PutObjectACL.
func (h *Handler) writePutObjectACLError(w http.ResponseWriter, err error) {
	if errors.Is(err, backend.ErrBucketNotFound) {
		backend.WriteError(
			w,
			http.StatusNotFound,
			"NoSuchBucket",
			"The specified bucket does not exist.",
		)
	} else if errors.Is(err, backend.ErrObjectNotFound) {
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
	} else if errors.Is(err, backend.ErrAccessControlListNotSupported) {
		backend.WriteError(
			w,
			http.StatusBadRequest,
			"AccessControlListNotSupported",
			"The bucket does not allow ACLs",
		)
	} else {
		backend.WriteError(w, http.StatusInternalServerError, "InternalError", err.Error())
	}
}

// handleGetObjectTagging handles GetObjectTagging requests.
func (h *Handler) handleGetObjectTagging(
	w http.ResponseWriter,
	r *http.Request,
	bucketName, key string,
) {
	versionId := r.URL.Query().Get("versionId")
	tags, actualVersionId, err := h.backend.GetObjectTagging(bucketName, key, versionId)
	if errors.Is(err, backend.ErrObjectNotFound) || errors.Is(err, backend.ErrVersionNotFound) {
		e := backend.ErrorResponse{
			Code:    "NoSuchKey",
			Key:     bucketName + "/" + key,
			Message: "The specified key does not exist.",
		}
		if versionId != "" || errors.Is(err, backend.ErrVersionNotFound) {
			e.Code = "NoSuchVersion"
			e.Message = "The specified version does not exist."
		}
		backend.WriteDetailedError(w, 404, e)
		return
	}
	if err != nil {
		h.taggingFailure(w, r, actualVersionId, err)
		return
	}

	// Set version ID header if applicable
	if actualVersionId != "" && h.exposeObjectVersion(bucketName, actualVersionId) {
		w.Header().Set("x-amz-version-id", actualVersionId)
	}

	// Build response (sort keys for deterministic output)
	keys := make([]string, 0, len(tags))
	for k := range tags {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	tagSet := make([]backend.Tag, 0, len(tags))
	for _, k := range keys {
		tagSet = append(tagSet, backend.Tag{Key: k, Value: tags[k]})
	}

	resp := backend.Tagging{
		Xmlns:  backend.S3Xmlns,
		TagSet: tagSet,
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

// handlePutObjectTagging handles PutObjectTagging requests.
func (h *Handler) handlePutObjectTagging(
	w http.ResponseWriter,
	r *http.Request,
	bucketName, key string,
) {
	versionId := r.URL.Query().Get("versionId")

	defer func() { _ = r.Body.Close() }()
	body, err := h.hooks.readAll(r.Body)
	if err != nil {
		backend.WriteError(
			w,
			http.StatusBadRequest,
			"InvalidRequest",
			"Failed to read request body.",
		)
		return
	}

	if !checkContentMD5(w, r, body) {
		return
	}
	if algorithm := r.Header.Get(
		"x-amz-sdk-checksum-algorithm",
	); algorithm != "" &&
		!knownChecksum(algorithm) {
		backend.WriteError(
			w,
			400,
			"InvalidRequest",
			"Value for x-amz-sdk-checksum-algorithm header is invalid.",
		)
		return
	}
	var tagging struct {
		XMLName xml.Name `xml:"Tagging"`
		TagSet  []struct {
			Tags    []bucketTag `xml:"Tag"`
			Unknown []struct{}  `xml:",any"`
		}
		Unknown []struct{} `xml:",any"`
	}
	if err := xml.Unmarshal(
		body,
		&tagging,
	); err != nil || len(tagging.Unknown) > 0 || len(tagging.TagSet) > 1 ||
		len(tagging.TagSet) == 1 && len(tagging.TagSet[0].Unknown) > 0 {
		backend.WriteDetailedError(w, 400, *malformedConfig)
		return
	}
	var entries []bucketTag
	if len(tagging.TagSet) > 0 {
		entries = tagging.TagSet[0].Tags
	}
	if h.options.Ceph && len(entries) > maxTagsPerObject {
		backend.WriteError(w, 400, "InvalidTag", "Object tags cannot be greater than 10")
		return
	}
	tags, valid := validateXMLTags(w, entries, false, true)
	if !valid {
		return
	}
	action := "s3:PutObjectTagging"
	if versionId != "" {
		action = "s3:PutObjectVersionTagging"
	}
	if !h.checkAccessWithContext(
		r,
		bucketName,
		action,
		key,
		backend.PolicyEvalContext{
			ExistingObjectTags: h.existingObjectTagsForPolicy(bucketName, key, versionId),
			RequestObjectTags:  tags,
		},
	) {
		backend.WriteError(w, http.StatusForbidden, "AccessDenied", "Access Denied")
		return
	}

	actualVersionId, err := h.backend.PutObjectTagging(bucketName, key, versionId, tags)
	if err != nil {
		h.taggingFailure(w, r, actualVersionId, err)
		return
	}

	// Set version ID header if applicable
	if actualVersionId != "" && h.exposeObjectVersion(bucketName, actualVersionId) {
		w.Header().Set("x-amz-version-id", actualVersionId)
	}

	w.WriteHeader(http.StatusOK)
}

// handleDeleteObjectTagging handles DeleteObjectTagging requests.
func (h *Handler) handleDeleteObjectTagging(
	w http.ResponseWriter,
	r *http.Request,
	bucketName, key string,
) {
	versionId := r.URL.Query().Get("versionId")
	actualVersionId, err := h.backend.DeleteObjectTagging(bucketName, key, versionId)
	if err != nil {
		h.taggingFailure(w, r, actualVersionId, err)
		return
	}

	// Set version ID header if applicable
	if actualVersionId != "" && h.exposeObjectVersion(bucketName, actualVersionId) {
		w.Header().Set("x-amz-version-id", actualVersionId)
	}

	w.WriteHeader(http.StatusNoContent)
}

// writeObjectTaggingError writes the appropriate error response for Object Tagging operations.
func (h *Handler) writeObjectTaggingError(w http.ResponseWriter, err error) {
	if errors.Is(err, backend.ErrMethodNotAllowed) {
		backend.WriteDetailedError(
			w,
			405,
			backend.ErrorResponse{
				Code:         "MethodNotAllowed",
				Message:      "The specified method is not allowed against this resource.",
				ResourceType: "DeleteMarker",
			},
		)
		return
	}
	if errors.Is(err, backend.ErrBucketNotFound) {
		backend.WriteError(
			w,
			http.StatusNotFound,
			"NoSuchBucket",
			"The specified bucket does not exist.",
		)
	} else if errors.Is(err, backend.ErrObjectNotFound) {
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
	} else {
		backend.WriteError(w, http.StatusInternalServerError, "InternalError", err.Error())
	}
}

// handleGetObjectAttributes handles GetObjectAttributes requests.
func (h *Handler) handleGetObjectAttributes(
	w http.ResponseWriter,
	r *http.Request,
	bucketName, key string,
) {
	versionId := r.URL.Query().Get("versionId")
	if r.Header.Get("Range") != "" || r.URL.Query().Has("partNumber") {
		invalidObjectArgument(
			w,
			"partNumber",
			"This operation does not accept partNumber",
			new("partNumber"),
		)
		return
	}
	// Get the requested attributes from header
	attributesHeader := r.Header.Get("x-amz-object-attributes")
	if r.Header.Values("x-amz-object-attributes") == nil {
		backend.WriteError(
			w,
			400,
			"InvalidRequest",
			"The x-amz-object-attributes header specifying the attributes to be retrieved is either missing or empty",
		)
		return
	}

	// Parse requested attributes
	requestedAttrs := make(map[string]bool)
	validAttr := map[string]bool{
		"ETag":         true,
		"Checksum":     true,
		"ObjectSize":   true,
		"StorageClass": true,
		"ObjectParts":  true,
	}
	// A terminal separator is allowed, unlike an empty name between fields.
	for _, attr := range strings.Split(strings.TrimSuffix(attributesHeader, ","), ",") {
		trimmed := strings.TrimSpace(attr)
		if trimmed == "" || !validAttr[trimmed] {
			backend.WriteInvalidArgument(
				w,
				"x-amz-object-attributes",
				&trimmed,
				"Invalid attribute name specified.",
			)
			return
		}
		requestedAttrs[trimmed] = true
	}

	obj := h.objectForRead(w, r, bucketName, key)
	if obj == nil {
		return
	}
	if h.validateSSECAccess(w, r, obj) {
		return
	}
	maxParts, partNumberMarker := 1000, 0
	if requestedAttrs["ObjectParts"] {
		for _, param := range []struct {
			name   string
			target *int
		}{{"max-parts", &maxParts}, {"part-number-marker", &partNumberMarker}} {
			value := r.URL.Query().Get(param.name)
			fromQuery := value != ""
			name := "x-amz-" + param.name
			if !fromQuery {
				value = strings.TrimSpace(r.Header.Get(name))
			}
			if value == "" {
				continue
			}
			n, err := strconv.ParseInt(value, 10, 32)
			if err != nil || n < 0 && (fromQuery || param.name == "part-number-marker") {
				backend.WriteInvalidArgument(
					w,
					name,
					&value,
					"Provided "+name+" not an integer or within integer range",
				)
				return
			}
			*param.target = int(n)
		}
	}

	// Build response based on requested attributes
	resp := backend.GetObjectAttributesResponse{
		Xmlns: backend.S3Xmlns,
	}

	if requestedAttrs["ETag"] {
		resp.ETag = strings.Trim(obj.ETag, "\"")
		if strings.HasSuffix(bucketName, "--x-s3") {
			resp.ETag = obj.ETag
		}
	}

	if requestedAttrs["Checksum"] {
		checksum := objectChecksumWithSuffix(
			obj,
			h.options.Ceph || strings.HasSuffix(bucketName, "--x-s3"),
		)
		resp.Checksum = &checksum
	}

	if requestedAttrs["ObjectSize"] {
		resp.ObjectSize = &obj.Size
	}

	if requestedAttrs["StorageClass"] {
		storageClass := obj.StorageClass
		if storageClass == "" {
			storageClass = "STANDARD"
		}
		resp.StorageClass = storageClass
	}
	if requestedAttrs["ObjectParts"] && len(obj.Parts) > 0 {
		total := len(obj.Parts)
		objectParts := &backend.GetObjectAttributesObjectParts{
			PartNumberMarker: partNumberMarker,
			MaxParts:         maxParts,
			PartsCount:       total,
			TotalPartsCount:  total,
		}
		start := 0
		for start < total && obj.Parts[start].PartNumber <= partNumberMarker {
			start++
		}
		end := min(start+max(0, maxParts), total)
		objectParts.IsTruncated = end < total
		if end > start {
			objectParts.NextPartNumberMarker = obj.Parts[end-1].PartNumber
		} else if maxParts < 0 {
			objectParts.NextPartNumberMarker = maxParts
		}
		// Whole-object fallback checksums do not imply that any part digests
		// were recorded. Report only those stored when the upload completed.
		for _, part := range obj.Parts[start:end] {
			attrs := backend.GetObjectAttributesPartItem{
				ChecksumCRC32:     part.ChecksumCRC32,
				ChecksumCRC32C:    part.ChecksumCRC32C,
				ChecksumCRC64NVME: part.ChecksumCRC64NVME,
				ChecksumSHA1:      part.ChecksumSHA1,
				ChecksumSHA256:    part.ChecksumSHA256,
				ChecksumSHA512:    part.ChecksumSHA512,
				ChecksumMD5:       part.ChecksumMD5,
				ChecksumXXHASH3:   part.ChecksumXXHASH3,
				ChecksumXXHASH64:  part.ChecksumXXHASH64,
				ChecksumXXHASH128: part.ChecksumXXHASH128,
			}
			if !h.options.Ceph && attrs == (backend.GetObjectAttributesPartItem{}) {
				continue
			}
			attrs.PartNumber = part.PartNumber
			attrs.Size = part.Size
			objectParts.Parts = append(objectParts.Parts, attrs)
		}
		resp.ObjectParts = objectParts
	}

	// Suspended buckets expose their null version just like other versions.
	status, _, _ := h.backend.GetBucketVersioning(bucketName)
	if obj.VersionId != backend.NullVersionId || status != backend.VersioningUnset ||
		versionId != "" {
		w.Header().Set("x-amz-version-id", obj.VersionId)
	}

	w.Header().Set("Content-Type", "application/xml")
	w.Header().Set("Last-Modified", obj.LastModified.Format(http.TimeFormat))
	_, _ = w.Write([]byte(xml.Header))
	output, err := h.hooks.xmlMarshal(resp)
	if err != nil {
		backend.WriteError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	_, _ = w.Write(output)
}

// handleRestoreObject handles POST /{key}?restore requests.
func (h *Handler) handleRestoreObject(
	w http.ResponseWriter,
	r *http.Request,
	bucketName, key string,
) {
	versionId := r.URL.Query().Get("versionId")
	if !validRequestedVersion(w, r, versionId) {
		return
	}

	body, err := h.hooks.readAll(r.Body)
	if err != nil {
		backend.WriteError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}

	if !validateObjectPayload(w, r, body) {
		return
	}
	var restoreReq backend.RestoreRequest
	// S3 checks whether the target is archived before reporting XML errors.
	if xml.Unmarshal(body, &restoreReq) != nil {
		restoreReq = backend.RestoreRequest{}
	}
	result, err := h.hooks.restoreObject(h, bucketName, key, versionId, restoreReq)
	if err != nil {
		switch {
		case errors.Is(err, backend.ErrBucketNotFound):
			backend.WriteError(w, http.StatusNotFound, "NoSuchBucket",
				"The specified bucket does not exist.")
		case errors.Is(err, backend.ErrObjectNotFound):
			backend.WriteError(w, http.StatusNotFound, "NoSuchKey",
				"The specified key does not exist.")
		case errors.Is(err, backend.ErrVersionNotFound):
			backend.WriteError(w, http.StatusNotFound, "NoSuchVersion",
				"The specified version does not exist.")
		case errors.Is(err, backend.ErrRestoreDays):
			backend.WriteError(w, 400, "InvalidArgument", err.Error())
		case errors.Is(err, backend.ErrRestoreRequest):
			backend.WriteDetailedError(w, 400, *malformedConfig)
		case errors.Is(err, backend.ErrRestoreTier):
			backend.WriteError(
				w,
				403,
				"InvalidTier",
				"Retrieval option is not supported by this storage class.",
			)
		case errors.Is(err, backend.ErrRestoreAlreadyInProgress):
			backend.WriteError(
				w,
				409,
				"RestoreAlreadyInProgress",
				"Object restore is already in progress",
			)
		case errors.Is(err, backend.ErrRestoreDeleteMarker):
			w.Header().Set("Allow", "DELETE")
			w.Header().Set("x-amz-delete-marker", "true")
			w.Header().Set("x-amz-version-id", versionId)
			backend.WriteDetailedError(
				w,
				405,
				backend.ErrorResponse{
					Code:         "MethodNotAllowed",
					Method:       r.Method,
					ResourceType: "DeleteMarker",
					Message:      "The specified method is not allowed against this resource.",
				},
			)
		case errors.Is(err, backend.ErrInvalidObjectState):
			backend.WriteError(w, http.StatusForbidden, "InvalidObjectState",
				"Restore is not allowed for the object's current storage class")
		default:
			backend.WriteError(w, http.StatusInternalServerError, "InternalError", err.Error())
		}
		return
	}

	w.WriteHeader(result.StatusCode)
}

// XML checksum fields hold only the base64 digest. The part-count suffix
// belongs to the composite value on GetObject and HeadObject response headers.
func objectChecksum(obj *backend.Object) backend.GetObjectAttributesChecksum {
	return objectChecksumWithSuffix(obj, false)
}

// Directory buckets keep the part count in GetObjectAttributes.
func objectChecksumWithSuffix(
	obj *backend.Object,
	keepSuffix bool,
) backend.GetObjectAttributesChecksum {
	digest := func(s string) string {
		if keepSuffix {
			return s
		}
		value, _, _ := strings.Cut(s, "-")
		return value
	}
	return backend.GetObjectAttributesChecksum{
		ChecksumType:      obj.ChecksumType,
		ChecksumCRC32:     digest(obj.ChecksumCRC32),
		ChecksumCRC32C:    digest(obj.ChecksumCRC32C),
		ChecksumCRC64NVME: digest(obj.ChecksumCRC64NVME),
		ChecksumSHA1:      digest(obj.ChecksumSHA1),
		ChecksumMD5:       digest(obj.ChecksumMD5),
		ChecksumXXHASH3:   digest(obj.ChecksumXXHASH3),
		ChecksumXXHASH64:  digest(obj.ChecksumXXHASH64),
		ChecksumXXHASH128: digest(obj.ChecksumXXHASH128),
		ChecksumSHA512:    digest(obj.ChecksumSHA512),
		ChecksumSHA256:    digest(obj.ChecksumSHA256),
	}
}

const unsupportedChecksum = "Checksum algorithm provided is unsupported. Please try again with any of the valid types: [CRC32, CRC32C, CRC64NVME, MD5, SHA1, SHA256, SHA512, XXHASH128, XXHASH3, XXHASH64]"

func knownChecksum(algorithm string) bool {
	for _, check := range checksumHeaders {
		if strings.EqualFold(check.algorithm, algorithm) {
			return true
		}
	}
	return false
}

func objectChecksumAlgorithm(header, trailer http.Header) (string, string, string) {
	algorithm := header.Get("x-amz-sdk-checksum-algorithm")
	if algorithm == "" {
		algorithm = header.Get("x-amz-checksum-algorithm")
	}
	if algorithm == "" {
		algorithm = inferChecksumAlgorithmFromTrailer(header.Get("x-amz-trailer"))
	}
	algorithm = strings.ToUpper(algorithm)
	if algorithm != "" && !knownChecksum(algorithm) {
		return "", "InvalidRequest", "Value for x-amz-sdk-checksum-algorithm header is invalid."
	}
	found := false
	for _, check := range checksumHeaders {
		if header.Get(check.header) == "" && trailer.Get(check.header) == "" {
			continue
		}
		if found {
			return "", "InvalidRequest", "Expecting a single x-amz-checksum- header. Multiple checksum Types are not allowed."
		}
		found = true
		if algorithm != "" && algorithm != check.algorithm {
			return "", "InvalidRequest", "Value for x-amz-sdk-checksum-algorithm header is invalid."
		}
		algorithm = check.algorithm
	}
	if !found && header.Get("x-amz-sdk-checksum-algorithm") != "" &&
		header.Get("x-amz-trailer") == "" {
		return "", "InvalidRequest", "x-amz-sdk-checksum-algorithm specified, but no corresponding x-amz-checksum-* or x-amz-trailer headers were found."
	}
	return algorithm, "", ""
}

func validateObjectPayload(w http.ResponseWriter, r *http.Request, body []byte) bool {
	if !checkContentMD5(w, r, body) {
		return false
	}
	if _, code, msg := objectChecksumAlgorithm(r.Header, nil); code != "" {
		backend.WriteError(w, http.StatusBadRequest, code, msg)
		return false
	}
	if code, msg := verifyChecksums(r.Header, nil, body); code != "" {
		backend.WriteError(w, http.StatusBadRequest, code, msg)
		return false
	}

	return true
}

func hasWriteChecksum(header, trailer http.Header) bool {
	for _, check := range checksumHeaders {
		if header.Get(check.header) != "" || trailer.Get(check.header) != "" {
			return true
		}
	}
	return false
}

func rejectObjectSubresource(w http.ResponseWriter, r *http.Request, resource string) {
	q := r.URL.Query()
	if q.Has("versionId") {
		backend.WriteInvalidArgument(
			w,
			"versionId",
			new(q.Get("versionId")),
			"This operation does not accept a version-id.",
		)
		return
	}
	backend.WriteDetailedError(
		w,
		405,
		backend.ErrorResponse{
			Code:         "MethodNotAllowed",
			Method:       r.Method,
			ResourceType: resource,
			Message:      "The specified method is not allowed against this resource.",
		},
	)
}

// The tagging API returns a 405 for a delete marker whether the client
// addressed the marker explicitly or resolved it as the current version.
func (h *Handler) taggingFailure(w http.ResponseWriter, r *http.Request, id string, err error) {
	if errors.Is(err, backend.ErrMethodNotAllowed) {
		if h.options.Ceph && !r.URL.Query().Has("versionId") {
			err = backend.ErrObjectNotFound
		} else {
			w.Header().Set("x-amz-delete-marker", "true")
			w.Header().Set("x-amz-version-id", id)
		}
	}
	h.writeObjectTaggingError(w, err)
}

// Validate the entire document before authorizing or deleting any entries.
// An absent Key violates the schema, while an empty Key is a distinct error.
func (h *Handler) decodeDeleteRequest(
	w http.ResponseWriter,
	r *http.Request,
	bucket string,
	body []byte,
) (backend.DeleteRequest, bool) {
	var doc struct {
		XMLName xml.Name `xml:"Delete"`
		Quiet   string
		Objects []struct {
			backend.ObjectIdentifier
			Keys []string `xml:"Key"`
		} `xml:"Object"`
	}
	var req backend.DeleteRequest
	if xml.Unmarshal(body, &doc) != nil || len(doc.Objects) == 0 || len(doc.Objects) > 1000 {
		backend.WriteDetailedError(w, 400, *malformedConfig)
		return req, false
	}
	req.Quiet = strings.EqualFold(doc.Quiet, "true")
	directory := strings.HasSuffix(bucket, "--x-s3")
	for _, item := range doc.Objects {
		obj := item.ObjectIdentifier
		if len(item.Keys) != 1 ||
			!directory && !h.options.Ceph && (obj.LastModifiedTime != "" || obj.Size != nil) {
			backend.WriteDetailedError(w, 400, *malformedConfig)
			return req, false
		}
		obj.Key = item.Keys[0]
		if obj.Key == "" {
			backend.WriteError(w, 400, "UserKeyMustBeSpecified", "User key must be specified.")
			return req, false
		}
		if len(obj.Key) > 1024 {
			backend.WriteDetailedError(
				w,
				400,
				backend.ErrorResponse{
					Code:           "KeyTooLongError",
					Message:        "Your key is too long",
					Size:           len(obj.Key),
					MaxSizeAllowed: 1024,
				},
			)
			return req, false
		}
		req.Objects = append(req.Objects, obj)
	}
	return req, h.validDeleteBypass(w, r, bucket)
}

func (h *Handler) validDeleteConditions(
	w http.ResponseWriter,
	r *http.Request,
	bucket string,
) bool {
	if h.options.Ceph {
		return true
	}
	if !strings.HasSuffix(bucket, "--x-s3") {
		for _, header := range []string{"x-amz-if-match-size", "x-amz-if-match-last-modified-time"} {
			if len(r.Header.Values(header)) > 0 {
				backend.WriteDetailedError(w, http.StatusNotImplemented, backend.ErrorResponse{
					Code: "NotImplemented", Header: header,
					Message: "A header you provided implies functionality that is not implemented",
				})
				return false
			}
		}
	}
	if len(r.Header.Values("If-Match")) > 0 {
		switch strings.TrimSpace(r.Header.Get("If-Match")) {
		case "", `""`:
			backend.WriteInvalidArgument(
				w,
				"If-Match",
				nil,
				"The value provided for the If-Match query parameter cannot be empty for this API.",
			)
			return false
		}
	}
	return true
}

func (h *Handler) validDeleteBypass(w http.ResponseWriter, r *http.Request, bucket string) bool {
	const header = "x-amz-bypass-governance-retention"
	if !h.options.Ceph && len(r.Header.Values(header)) > 0 {
		if b, exists := h.backend.GetBucket(bucket); exists && !b.ObjectLockEnabled {
			backend.WriteInvalidArgument(
				w,
				header,
				nil,
				header+" is only applicable to Object Lock enabled buckets.",
			)
			return false
		}
	}
	return true
}

func validateMetadata(w http.ResponseWriter, metadata map[string]string) bool {
	var metadataBytes int
	for k, v := range metadata {
		metadataBytes += len(k) + len(v)
	}
	return validMetadataSize(w, metadataBytes)
}

// S3 applies separate 2 KiB budgets to user and system metadata. Count
// system header names and values on the wire, before removing aws-chunked.
func validSystemMetadata(w http.ResponseWriter, h http.Header) bool {
	size := 0
	for _, name := range []string{"Cache-Control", "Content-Disposition", "Content-Encoding", "Content-Language", "Content-Type", "Expires", "x-amz-storage-class", "x-amz-website-redirect-location"} {
		for _, v := range h.Values(name) {
			size += len(name) + len(v)
		}
	}
	return validMetadataSize(w, size)
}

func validMetadataSize(w http.ResponseWriter, metadataBytes int) bool {
	if metadataBytes > 2048 {
		backend.WriteDetailedError(
			w,
			400,
			backend.ErrorResponse{
				Code:           "MetadataTooLarge",
				Message:        "Your metadata headers exceed the maximum allowed metadata size",
				Size:           metadataBytes,
				MaxSizeAllowed: 2048,
			},
		)
		return false
	}
	return true
}

func validWriteCondition(w http.ResponseWriter, r *http.Request) bool {
	if value := r.Header.Get("If-None-Match"); value != "" && value != "*" {
		backend.WriteDetailedError(
			w,
			501,
			backend.ErrorResponse{
				Code:              "NotImplemented",
				Header:            "If-None-Match",
				AdditionalMessage: "We don't accept the provided value of If-None-Match header for this API",
				Message:           "A header you provided implies functionality that is not implemented",
			},
		)
		return false
	}
	return true
}

func writeOversizedCopy(w http.ResponseWriter) {
	backend.WriteError(
		w,
		http.StatusBadRequest,
		"InvalidRequest",
		fmt.Sprintf(
			"The specified copy source is larger than the maximum allowable size for a copy source: %d",
			backend.MaxCopySize,
		),
	)
}
