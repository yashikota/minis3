package handler

import (
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"
	"unicode"

	"github.com/yashikota/minis3/internal/backend"
)

// unsupportedObjectSubresources lists object-level subresources that minis3
// does not implement. They must fail with 501 NotImplemented: falling through
// would run PutObject, GetObject or DeleteObject on the object itself, so that
// e.g. RenameObject would overwrite the object's data.
var unsupportedObjectSubresources = []string{"encryption", "renameObject", "part"}

func isUnsupportedObjectSubresource(q url.Values) bool {
	for _, key := range unsupportedObjectSubresources {
		if q.Has(key) {
			return true
		}
	}
	return false
}

// checksumHeaders maps each checksum header to its algorithm.
var checksumHeaders = []struct{ header, algorithm string }{
	{"x-amz-checksum-crc32", "CRC32"},
	{"x-amz-checksum-crc32c", "CRC32C"},
	{"x-amz-checksum-crc64nvme", "CRC64NVME"},
	{"x-amz-checksum-sha1", "SHA1"},
	{"x-amz-checksum-sha256", "SHA256"},
	{"x-amz-checksum-md5", "MD5"},
	{"x-amz-checksum-xxhash3", "XXHASH3"},
	{"x-amz-checksum-xxhash64", "XXHASH64"},
	{"x-amz-checksum-xxhash128", "XXHASH128"},
	{"x-amz-checksum-sha512", "SHA512"},
}

func validDigestEncoding(algorithm, value string) bool {
	digest, err := base64.StdEncoding.DecodeString(value)
	sample, ok := backend.ComputeChecksumBase64(algorithm, nil)
	expected, _ := base64.StdEncoding.DecodeString(sample)
	return ok && err == nil && len(digest) == len(expected)
}

// Validate digest syntax before other write headers. A well-formed digest
// that disagrees with the payload is checked only after reading the body.
func validateDigestHeaders(w http.ResponseWriter, r *http.Request) bool {
	if _, present := r.Header["Content-Md5"]; present {
		v := r.Header.Get("Content-MD5")
		if !validDigestEncoding("MD5", strings.TrimSpace(v)) {
			backend.WriteDetailedError(
				w,
				400,
				backend.ErrorResponse{
					Code:       "InvalidDigest",
					Message:    "The Content-MD5 you specified was invalid.",
					ContentMD5: &v,
				},
			)
			return false
		}
	}
	for _, c := range checksumHeaders {
		if v := r.Header.Get(c.header); v != "" && !validDigestEncoding(c.algorithm, v) {
			backend.WriteError(
				w,
				400,
				"InvalidRequest",
				"Value for "+c.header+" header is invalid.",
			)
			return false
		}
	}
	return true
}

// verifyChecksums checks every x-amz-checksum-* value sent as a request header
// or aws-chunked trailer against data. Malformed digests are invalid requests.
func verifyChecksums(header, trailer http.Header, data []byte) (string, string) {
	for _, c := range checksumHeaders {
		for _, h := range []http.Header{header, trailer} {
			value := h.Get(c.header)
			if value == "" {
				continue
			}
			computed, _ := backend.ComputeChecksumBase64(c.algorithm, data)
			if computed != value {
				decoded, err := base64.StdEncoding.DecodeString(value)
				expected, _ := base64.StdEncoding.DecodeString(computed)
				if err != nil || len(decoded) != len(expected) {
					return "InvalidRequest", "Value for " + c.header + " header is invalid."
				}
				return "BadDigest", "The " + c.algorithm +
					" you specified did not match the calculated checksum."
			}
		}
	}
	return "", ""
}

// validStorageClasses are the values S3 accepts in x-amz-storage-class.
var validStorageClasses = map[string]bool{
	"STANDARD":            true,
	"REDUCED_REDUNDANCY":  true,
	"STANDARD_IA":         true,
	"ONEZONE_IA":          true,
	"INTELLIGENT_TIERING": true,
	"GLACIER":             true,
	"DEEP_ARCHIVE":        true,
	"GLACIER_IR":          true,
}

// validateStorageClass checks an x-amz-storage-class value; empty means the
// header was not sent.
func validateStorageClass(value string) (string, string) {
	if value == "" || validStorageClasses[value] {
		return "", ""
	}
	return "InvalidStorageClass", "The storage class you specified is not valid"
}

const taggingHeaderEncodingMessage = "The header 'x-amz-tagging' shall be encoded as UTF-8 " +
	"then URLEncoded URL query parameters without tag name duplicates."

// Inline tags use URL query encoding but duplicates are a protocol error.
// Once decoded, apply the same character and size rules as PutObjectTagging.
func (h *Handler) checkInlineTags(
	w http.ResponseWriter,
	header string,
	tags map[string]string,
) bool {
	if header == "" {
		return true
	}
	pairs := 0
	for pair := range strings.SplitSeq(header, "&") {
		if pair == "" {
			continue
		}
		pairs++
		if pair == "=" || strings.Count(pair, "=") > 1 {
			backend.WriteInvalidArgument(w, "x-amz-tagging", &header, taggingHeaderEncodingMessage)
			return false
		}
	}
	if pairs != len(tags) {
		backend.WriteInvalidArgument(w, "x-amz-tagging", &header, taggingHeaderEncodingMessage)
		return false
	}
	if h.options.Ceph && len(tags) > maxTagsPerObject {
		backend.WriteError(w, 400, "InvalidTag", "Object tags cannot be greater than 10")
		return false
	}
	entries := make([]bucketTag, 0, len(tags))
	for key, value := range tags {
		entries = append(entries, bucketTag{Key: &key, Value: &value})
	}
	_, ok := validateXMLTags(w, entries, false, true)
	return ok
}

// isTagText reports whether s holds only letters, digits, spaces and
// + - = . _ : / @.
func isTagText(s string) bool {
	for _, r := range s {
		if !unicode.IsLetter(r) && !unicode.IsNumber(r) && !unicode.IsSpace(r) &&
			!strings.ContainsRune("+-=._:/@", r) {
			return false
		}
	}
	return true
}

// ifRangeMatches reports whether a Range header applies under the request's
// If-Range: there is none, or it names the current ETag or Last-Modified date
// exactly (RFC 9110 section 13.1.5). Otherwise the whole object is returned.
func ifRangeMatches(r *http.Request, obj *backend.Object) bool {
	ifRange := r.Header.Get("If-Range")
	if ifRange == "" || ifRange == obj.ETag {
		return true
	}
	date, err := http.ParseTime(ifRange)
	return err == nil && date.Unix() == obj.LastModified.Unix()
}

// bucketMethodSubresources lists implemented bucket subresources. A method
// that does not support one of them must not fall through to CreateBucket or
// DeleteBucket.
var bucketMethodSubresources = []string{
	"ownershipControls", "requestPayment", "logging", "versioning", "versions",
	"location", "tagging", "policy", "policyStatus", "uploads", "object-lock",
	"lifecycle", "encryption", "cors", "website", "publicAccessBlock", "delete",
}

func hasBucketSubresource(q url.Values) bool {
	for _, key := range bucketMethodSubresources {
		if q.Has(key) {
			return true
		}
	}
	return false
}
