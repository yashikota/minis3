package handler

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/yashikota/minis3/internal/backend"
)

const noSuchUploadMessage = "The specified upload does not exist. The upload ID may be invalid, or the upload may have been aborted or completed."

func multipartListInt(q url.Values, name string, fallback int) (int, string) {
	if !q.Has(name) {
		return fallback, ""
	}
	n, err := strconv.ParseInt(q.Get(name), 10, 32)
	if err != nil {
		return 0, "Provided " + name + " not an integer or within integer range"
	}
	if n < 0 {
		return 0, "Argument " + name + " must be an integer between 0 and 2147483647"
	}
	return int(n), ""
}

func validateMultipartChecksumMode(algorithm, mode string) string {
	if mode != "" && mode != "FULL_OBJECT" && mode != "COMPOSITE" {
		return "Value for x-amz-checksum-type header is invalid."
	}
	if mode != "" && algorithm == "" {
		return "The x-amz-checksum-type header can only be used with the x-amz-checksum-algorithm header."
	}
	switch algorithm {
	case "", "CRC32", "CRC32C":
		return ""
	case "CRC64NVME", "SHA1", "SHA256", "MD5", "SHA512", "XXHASH3", "XXHASH64", "XXHASH128":
		if mode != "" && mode != normalizeChecksumType(algorithm, "") {
			return "The " + mode + " checksum type cannot be used with the " + strings.ToLower(algorithm) + " checksum algorithm."
		}
	default:
		return "Checksum algorithm provided is unsupported. Please try again with any of the valid types: [CRC32, CRC32C, CRC64NVME, MD5, SHA1, SHA256, SHA512, XXHASH128, XXHASH3, XXHASH64]"
	}
	return ""
}

func validatePartChecksumHeaders(u *backend.MultipartUpload, h, t http.Header) string {
	if a := h.Get("x-amz-sdk-checksum-algorithm"); validateMultipartChecksumMode(a, "") != "" {
		return "Value for x-amz-sdk-checksum-algorithm header is invalid."
	}
	supplied := ""
	for _, c := range checksumHeaders {
		v := h.Get(c.header)
		if v == "" {
			v = t.Get(c.header)
		}
		if v == "" {
			continue
		}
		if supplied != "" {
			return "Expecting a single x-amz-checksum- header. Multiple checksum Types are not allowed."
		}
		if _, err := base64.StdEncoding.DecodeString(v); err != nil {
			return "Value for " + c.header + " header is invalid."
		}
		supplied = c.algorithm
	}
	if u != nil && u.ChecksumAlgorithm != "" && supplied != "" && supplied != u.ChecksumAlgorithm {
		return "Checksum Type mismatch occurred, expected checksum Type: " + strings.ToLower(u.ChecksumAlgorithm) + ", actual checksum Type: " + strings.ToLower(supplied)
	}
	return ""
}

type completionError struct {
	status        int
	code, message string
}

func (e *completionError) Error() string { return e.message }
func invalidCompletion(msg string) error {
	return &completionError{http.StatusBadRequest, "InvalidRequest", msg}
}

func validateCompletion(r *http.Request, current string, u *backend.MultipartUpload, parts []backend.CompletePart) error {
	match := r.Header.Get("If-Match")
	if match != "" && current == "" {
		return &completionError{404, "NoSuchKey", "The specified key does not exist."}
	}
	if match != "" && !matchesETag(match, current) || r.Header.Get("If-None-Match") == "*" && current != "" {
		return &completionError{412, "PreconditionFailed", "At least one of the pre-conditions you specified did not hold"}
	}
	if mode := r.Header.Get("x-amz-checksum-type"); mode != "" {
		if mode != "COMPOSITE" && mode != "FULL_OBJECT" {
			return invalidCompletion("Value for x-amz-checksum-type header is invalid.")
		}
		expected := u.ChecksumType
		if expected == "" {
			expected = "null"
		}
		if mode != expected {
			return invalidCompletion("The upload was created using the " + expected + " checksum mode. The complete request must use the same checksum mode.")
		}
	}
	if u.SSECustomerAlgorithm != "" {
		if code, msg := validateMultipartSSECustomerHeaders(u, r); code != "" {
			if r.Header.Get("x-amz-server-side-encryption-customer-algorithm") != "" {
				return &completionError{400, code, msg}
			}
			if u.ChecksumAlgorithm != "" {
				return invalidCompletion("The object was stored using a form of Server Side Encryption. Correct SSE-C request parameters are required for this request when specifying checksums for each part.")
			}
		}
	}
	if raw := r.Header.Get("x-amz-mp-object-size"); raw != "" {
		size, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			return invalidCompletion("Value for x-amz-mp-object-size header is invalid: '" + raw + "'")
		}
		if size < 0 {
			return invalidCompletion("Value for x-amz-mp-object-size header is less than zero: '" + raw + "'")
		}
		var total int64
		for _, part := range parts {
			p := u.Parts[part.PartNumber]
			if p == nil {
				return backend.ErrInvalidPart
			}
			total += p.Size
		}
		if size != total {
			return invalidCompletion(fmt.Sprintf("The provided 'x-amz-mp-object-size' header value %d does not match what was computed: %d", size, total))
		}
	}
	return applyCompleteChecksums(r, u, parts)
}

// Each completed part may carry one Base64 digest of the algorithm's native size.
func invalidPartChecksums(p backend.CompletePart) string {
	var values strings.Builder
	valid := true
	for _, c := range checksumHeaders {
		value := checksumFromCompletePart(c.algorithm, p)
		if value == "" {
			continue
		}
		digest, err := base64.StdEncoding.DecodeString(value)
		sample, _ := backend.ComputeChecksumBase64(c.algorithm, nil)
		expected, _ := base64.StdEncoding.DecodeString(sample)
		if values.Len() > 0 || err != nil || len(digest) != len(expected) {
			valid = false
		}
		values.WriteString(c.algorithm + ":" + value + ";")
	}
	if valid {
		return ""
	}
	return values.String()
}
