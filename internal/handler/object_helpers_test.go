package handler

import (
	"bytes"
	"crypto/md5"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/yashikota/minis3/internal/backend"
)

func TestExtractMetadata(t *testing.T) {
	t.Parallel()
	r := httptest.NewRequest(http.MethodPut, "http://example.test/bucket/key", nil)
	r.Header.Set("X-Amz-Meta-User", "Alice")
	r.Header.Set("x-amz-meta-note", "caf%C3%A9")
	const encoded = "=?UTF-8?B?Y2Fmw6k=?="
	r.Header.Set("x-amz-meta-encoded", encoded)
	r.Header.Set("x-amz-meta-quoted", "=?UTF-8?Q?caf=C3=A9?=")
	r.Header.Set("x-amz-meta-plus", "a+b")
	r.Header.Set("Content-Type", "text/plain")

	metadata := extractMetadata(r)
	if metadata["user"] != "Alice" {
		t.Fatalf("unexpected user metadata: %+v", metadata)
	}
	if metadata["note"] != "caf%C3%A9" || metadata["encoded"] != encoded ||
		metadata["quoted"] != encoded {
		t.Fatalf(
			"expected normalized RFC 2047 words and unchanged percent escapes, got %+v",
			metadata,
		)
	}
	if metadata["plus"] != "a+b" {
		t.Fatalf("plus should not be converted to space, got %+v", metadata)
	}

	r2 := httptest.NewRequest(http.MethodPut, "http://example.test/bucket/key", nil)
	if got := extractMetadata(r2); got != nil {
		t.Fatalf("expected nil metadata for request without x-amz-meta headers, got %+v", got)
	}
}

func TestSetMetadataHeadersAndEncoding(t *testing.T) {
	t.Parallel()
	w := httptest.NewRecorder()
	setMetadataHeaders(w, map[string]string{
		"plain": "value",
		"latin": "café",
	})

	plainValues := getHeaderValuesCaseInsensitive(w.Header(), "x-amz-meta-plain")
	if len(plainValues) != 1 || plainValues[0] != "value" {
		t.Fatalf("unexpected plain metadata header: %+v", plainValues)
	}

	latinValues := getHeaderValuesCaseInsensitive(w.Header(), "x-amz-meta-latin")
	if len(latinValues) != 1 {
		t.Fatalf("unexpected latin metadata header values: %+v", latinValues)
	}
	if !bytes.Equal([]byte(latinValues[0]), []byte{'c', 'a', 'f', 0xE9}) {
		t.Fatalf("latin metadata was not encoded as latin-1 bytes: %v", []byte(latinValues[0]))
	}

	if got := encodeHeaderMetadataValue("ascii"); got != "ascii" {
		t.Fatalf("encodeHeaderMetadataValue(ascii) = %q", got)
	}
	// Character outside Latin-1 should keep original UTF-8
	if got := encodeHeaderMetadataValue("price €"); got != "price €" {
		t.Fatalf("encodeHeaderMetadataValue(non-latin1) = %q", got)
	}
}

func getHeaderValuesCaseInsensitive(h http.Header, key string) []string {
	for k, values := range h {
		if strings.EqualFold(k, key) {
			return values
		}
	}
	return nil
}

func TestParseTaggingAndValidation(t *testing.T) {
	t.Parallel()
	if got := parseTaggingHeader(""); got != nil {
		t.Fatalf("expected nil for empty tagging header, got %+v", got)
	}
	if got := parseTaggingHeader("%%%broken"); got != nil {
		t.Fatalf("expected nil for invalid tagging header, got %+v", got)
	}

	tags := parseTaggingHeader("team=platform&env=dev")
	if tags["team"] != "platform" || tags["env"] != "dev" {
		t.Fatalf("unexpected parsed tags: %+v", tags)
	}

	validTagSet := []backend.Tag{{Key: "k1", Value: "v1"}}
	if code, msg := validateTagSet(validTagSet); code != "" || msg != "" {
		t.Fatalf("unexpected validateTagSet error: %s %s", code, msg)
	}
	if code, _ := validateTagSet(make([]backend.Tag, maxTagsPerObject+1)); code != "InvalidTag" {
		t.Fatalf("expected InvalidTag for too many tags in set, got %q", code)
	}
}

func TestObjectResponseHeaderSetters(t *testing.T) {
	t.Parallel()
	obj := &backend.Object{
		RetentionMode:        backend.RetentionModeGovernance,
		RetainUntilDate:      ptrTime(time.Date(2026, 2, 7, 12, 0, 0, 0, time.UTC)),
		LegalHoldStatus:      backend.LegalHoldStatusOn,
		StorageClass:         "STANDARD_IA",
		ServerSideEncryption: "AES256",
		SSEKMSKeyId:          "kms-key",
		SSECustomerAlgorithm: "AES256",
		SSECustomerKeyMD5:    "abc",
		ChecksumAlgorithm:    "SHA256",
		ChecksumCRC32:        "crc32",
		ChecksumCRC32C:       "crc32c",
		ChecksumSHA1:         "sha1",
		ChecksumSHA256:       "sha256",
	}

	w := httptest.NewRecorder()
	setObjectLockHeaders(w, obj)
	setStorageAndEncryptionHeaders(w, obj)
	setChecksumResponseHeaders(w, obj)

	if got := w.Header().Get("x-amz-object-lock-mode"); got != backend.RetentionModeGovernance {
		t.Fatalf("unexpected lock mode header: %q", got)
	}
	if got := w.Header().Get("x-amz-object-lock-retain-until-date"); got == "" {
		t.Fatal("retain-until header should be set")
	}
	if got := w.Header().Get("x-amz-object-lock-legal-hold"); got != backend.LegalHoldStatusOn {
		t.Fatalf("unexpected legal hold header: %q", got)
	}
	if got := w.Header().Get("x-amz-storage-class"); got != "STANDARD_IA" {
		t.Fatalf("unexpected storage class header: %q", got)
	}
	if got := w.Header().Get("x-amz-server-side-encryption"); got != "AES256" {
		t.Fatalf("unexpected SSE header: %q", got)
	}
	if got := w.Header().Get("x-amz-server-side-encryption-aws-kms-key-id"); got != "kms-key" {
		t.Fatalf("unexpected SSE KMS header: %q", got)
	}
	if got := w.Header().Get("x-amz-server-side-encryption-customer-algorithm"); got != "AES256" {
		t.Fatalf("unexpected SSE-C algorithm header: %q", got)
	}
	if got := w.Header().Get("x-amz-server-side-encryption-customer-key-md5"); got != "abc" {
		t.Fatalf("unexpected SSE-C key md5 header: %q", got)
	}
	if got := w.Header().Get("x-amz-checksum-algorithm"); got != "" {
		t.Fatalf("unexpected checksum algorithm header: %q", got)
	}
	if got := w.Header().Get("x-amz-checksum-crc32"); got != "crc32" {
		t.Fatalf("unexpected checksum crc32 header: %q", got)
	}
	if got := w.Header().Get("x-amz-checksum-crc32c"); got != "crc32c" {
		t.Fatalf("unexpected checksum crc32c header: %q", got)
	}
	if got := w.Header().Get("x-amz-checksum-sha1"); got != "sha1" {
		t.Fatalf("unexpected checksum sha1 header: %q", got)
	}
	if got := w.Header().Get("x-amz-checksum-sha256"); got != "sha256" {
		t.Fatalf("unexpected checksum sha256 header: %q", got)
	}

	w2 := httptest.NewRecorder()
	setStorageAndEncryptionHeaders(w2, &backend.Object{StorageClass: "STANDARD"})
	if got := w2.Header().Get("x-amz-storage-class"); got != "" {
		t.Fatalf("STANDARD should not be emitted as storage class header, got %q", got)
	}
}

func TestValidateSSEHeaders(t *testing.T) {
	t.Parallel()
	req := func() *http.Request {
		return httptest.NewRequest(http.MethodPut, "http://example.test/bucket/key", nil)
	}

	t.Run("invalid algorithm", func(t *testing.T) {
		r := req()
		r.Header.Set("x-amz-server-side-encryption", "invalid")
		if code, _ := validateSSEHeaders(r); code != "InvalidArgument" {
			t.Fatalf("expected InvalidArgument, got %q", code)
		}
	})

	t.Run("sse-c and sse-s3 are mutually exclusive", func(t *testing.T) {
		r := req()
		r.Header.Set("x-amz-server-side-encryption", "AES256")
		r.Header.Set("x-amz-server-side-encryption-customer-algorithm", "AES256")
		r.Header.Set(
			"x-amz-server-side-encryption-customer-key",
			base64.StdEncoding.EncodeToString([]byte("secret")),
		)
		r.Header.Set("x-amz-server-side-encryption-customer-key-md5", "dummy")
		if code, _ := validateSSEHeaders(r); code != "InvalidArgument" {
			t.Fatalf("expected InvalidArgument, got %q", code)
		}
	})

	t.Run("kms key without kms algorithm", func(t *testing.T) {
		r := req()
		r.Header.Set("x-amz-server-side-encryption", "AES256")
		r.Header.Set("x-amz-server-side-encryption-aws-kms-key-id", "kms")
		if code, _ := validateSSEHeaders(r); code != "InvalidArgument" {
			t.Fatalf("expected InvalidArgument, got %q", code)
		}
	})

	t.Run("incomplete sse-c headers", func(t *testing.T) {
		r := req()
		r.Header.Set("x-amz-server-side-encryption-customer-algorithm", "AES256")
		if code, _ := validateSSEHeaders(r); code != "InvalidArgument" {
			t.Fatalf("expected InvalidArgument, got %q", code)
		}
	})

	t.Run("invalid sse-c key base64", func(t *testing.T) {
		r := req()
		r.Header.Set("x-amz-server-side-encryption-customer-algorithm", "AES256")
		r.Header.Set("x-amz-server-side-encryption-customer-key", "@@not-base64@@")
		r.Header.Set("x-amz-server-side-encryption-customer-key-md5", "dummy")
		if code, _ := validateSSEHeaders(r); code != "InvalidArgument" {
			t.Fatalf("expected InvalidArgument, got %q", code)
		}
	})

	t.Run("sse-c key md5 mismatch", func(t *testing.T) {
		r := req()
		r.Header.Set("x-amz-server-side-encryption-customer-algorithm", "AES256")
		r.Header.Set(
			"x-amz-server-side-encryption-customer-key",
			base64.StdEncoding.EncodeToString([]byte("secret")),
		)
		r.Header.Set(
			"x-amz-server-side-encryption-customer-key-md5",
			base64.StdEncoding.EncodeToString([]byte("mismatch")),
		)
		if code, _ := validateSSEHeaders(r); code != "InvalidArgument" {
			t.Fatalf("expected InvalidArgument, got %q", code)
		}
	})

	t.Run("valid sse-c", func(t *testing.T) {
		r := req()
		key := []byte("0123456789abcdef0123456789abcdef")
		keyB64 := base64.StdEncoding.EncodeToString(key)
		sum := md5.Sum(key)
		md5B64 := base64.StdEncoding.EncodeToString(sum[:])
		r.Header.Set("x-amz-server-side-encryption-customer-algorithm", "AES256")
		r.Header.Set("x-amz-server-side-encryption-customer-key", keyB64)
		r.Header.Set("x-amz-server-side-encryption-customer-key-md5", md5B64)
		if code, msg := validateSSEHeaders(r); code != "" || msg != "" {
			t.Fatalf("expected valid headers, got code=%q msg=%q", code, msg)
		}
	})

	t.Run("valid kms", func(t *testing.T) {
		r := req()
		r.Header.Set("x-amz-server-side-encryption", "aws:kms")
		r.Header.Set("x-amz-server-side-encryption-aws-kms-key-id", "kms")
		if code, msg := validateSSEHeaders(r); code != "" || msg != "" {
			t.Fatalf("expected valid headers, got code=%q msg=%q", code, msg)
		}
	})

	t.Run("kms algorithm without key id", func(t *testing.T) {
		// AWS permits omitting the KMS key ID (default key is used).
		r := req()
		r.Header.Set("x-amz-server-side-encryption", "aws:kms")
		if code, msg := validateSSEHeaders(r); code != "" || msg != "" {
			t.Fatalf("expected valid headers, got code=%q msg=%q", code, msg)
		}
	})
}

func TestValidateSSEHeaders_SSEKMSKeyIdOptional(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		sse       string
		kmsKeyID  string
		wantCode  string
		wantValid bool
	}{
		{
			name:      "aws:kms without KeyId succeeds with default key",
			sse:       "aws:kms",
			kmsKeyID:  "",
			wantValid: true,
		},
		{
			name:      "aws:kms with KeyId succeeds",
			sse:       "aws:kms",
			kmsKeyID:  "arn:aws:kms:us-east-1:123456789012:key/test-key-id",
			wantValid: true,
		},
		{
			name:      "aws:kms:dsse without KeyId succeeds with default key",
			sse:       "aws:kms:dsse",
			kmsKeyID:  "",
			wantValid: true,
		},
		{
			name:      "aws:kms:dsse with KeyId succeeds",
			sse:       "aws:kms:dsse",
			kmsKeyID:  "test-key-id",
			wantValid: true,
		},
		{
			name:     "invalid SSEAlgorithm stays 400",
			sse:      "invalid-algorithm",
			kmsKeyID: "",
			wantCode: "InvalidArgument",
		},
		{
			name:     "KMS KeyId without aws:kms stays 400",
			sse:      "AES256",
			kmsKeyID: "test-key-id",
			wantCode: "InvalidArgument",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPut, "http://example.test/bucket/key", nil)
			if tt.sse != "" {
				r.Header.Set("x-amz-server-side-encryption", tt.sse)
			}
			if tt.kmsKeyID != "" {
				r.Header.Set("x-amz-server-side-encryption-aws-kms-key-id", tt.kmsKeyID)
			}
			code, _ := validateSSEHeaders(r)
			if tt.wantValid {
				if code != "" {
					t.Fatalf("expected valid headers, got code=%q", code)
				}
				return
			}
			if code != tt.wantCode {
				t.Fatalf("expected code %q, got %q", tt.wantCode, code)
			}
		})
	}
}

func TestValidateSSECAccess(t *testing.T) {
	t.Parallel()
	key := []byte("0123456789abcdef0123456789abcdef")
	sum := md5.Sum(key)
	obj := &backend.Object{
		SSECustomerAlgorithm: "AES256",
		SSECustomerKeyMD5:    base64.StdEncoding.EncodeToString(sum[:]),
	}

	t.Run("not sse-c object", func(t *testing.T) {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "http://example.test", nil)
		if denied := (&Handler{}).validateSSECAccess(w, r, &backend.Object{}); denied {
			t.Fatal("unexpected deny for non-SSE-C object")
		}
	})

	t.Run("missing algorithm header", func(t *testing.T) {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "http://example.test", nil)
		if denied := (&Handler{}).validateSSECAccess(w, r, obj); !denied {
			t.Fatal("expected access denial")
		}
		if w.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 status, got %d", w.Code)
		}
	})

	t.Run("md5 mismatch", func(t *testing.T) {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "http://example.test", nil)
		r.Header.Set("x-amz-server-side-encryption-customer-algorithm", "AES256")
		r.Header.Set("x-amz-server-side-encryption-customer-key-md5", "wrong")
		if denied := (&Handler{}).validateSSECAccess(w, r, obj); !denied {
			t.Fatal("expected access denial")
		}
		if w.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 status, got %d", w.Code)
		}
	})

	t.Run("matching sse-c headers", func(t *testing.T) {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "http://example.test", nil)
		r.Header.Set("x-amz-server-side-encryption-customer-algorithm", "AES256")
		r.Header.Set("x-amz-server-side-encryption-customer-key-md5", obj.SSECustomerKeyMD5)
		r.Header.Set(
			"x-amz-server-side-encryption-customer-key",
			base64.StdEncoding.EncodeToString(key),
		)
		if denied := (&Handler{}).validateSSECAccess(w, r, obj); denied {
			t.Fatal("did not expect access denial")
		}
	})
}

func TestInferChecksumAlgorithmFromTrailer(t *testing.T) {
	t.Parallel()
	tests := []struct {
		trailer string
		want    string
	}{
		{trailer: "x-amz-checksum-crc32c", want: "CRC32C"},
		{trailer: "x-amz-checksum-crc32", want: "CRC32"},
		{trailer: "x-amz-checksum-sha1", want: "SHA1"},
		{trailer: "x-amz-checksum-sha256", want: "SHA256"},
		{trailer: "x-custom-trailer", want: ""},
	}
	for _, tt := range tests {
		if got := inferChecksumAlgorithmFromTrailer(tt.trailer); got != tt.want {
			t.Fatalf(
				"inferChecksumAlgorithmFromTrailer(%q) = %q, want %q",
				tt.trailer,
				got,
				tt.want,
			)
		}
	}
}

func TestGetPartData(t *testing.T) {
	t.Parallel()
	bodyString := func(body backend.Body) string { var b bytes.Buffer; _, _ = body.WriteTo(&b); return b.String() }
	obj := &backend.Object{Data: []byte("hello"), Size: 5}
	if data, size, _, ok := getPartData(obj, 1); !ok || bodyString(data) != "hello" || size != 5 {
		t.Fatalf(
			"unexpected non-multipart part 1 result: data=%q size=%d ok=%v",
			bodyString(data),
			size,
			ok,
		)
	}
	if _, _, _, ok := getPartData(obj, 2); ok {
		t.Fatal("expected part 2 to be missing for non-multipart object")
	}

	multipartObj := &backend.Object{
		Data: []byte("abcdef"),
		Parts: []backend.ObjectPart{
			{PartNumber: 1, Size: 2},
			{PartNumber: 2, Size: 4},
		},
	}
	if data, size, _, ok := getPartData(multipartObj, 2); !ok || bodyString(data) != "cdef" ||
		size != 4 {
		t.Fatalf(
			"unexpected multipart part result: data=%q size=%d ok=%v",
			bodyString(data),
			size,
			ok,
		)
	}

	clampedObj := &backend.Object{
		Data: []byte("abc"),
		Parts: []backend.ObjectPart{
			{PartNumber: 1, Size: 2},
			{PartNumber: 2, Size: 5},
		},
	}
	if data, size, _, ok := getPartData(
		clampedObj,
		2,
	); !ok || bodyString(data) != "c" ||
		size != 5 {
		t.Fatalf(
			"unexpected clamped multipart part result: data=%q size=%d ok=%v",
			bodyString(data),
			size,
			ok,
		)
	}
}

func TestParseRangeHeader(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		header    string
		size      int64
		wantStart int64
		wantEnd   int64
		wantErr   error
	}{
		{name: "other unit", header: "items=0-1", size: 10, wantErr: errRangeIgnored},
		{name: "suffix range", header: "bytes=-3", size: 10, wantStart: 7, wantEnd: 9},
		{
			name:      "suffix larger than object",
			header:    "bytes=-20",
			size:      10,
			wantStart: 0,
			wantEnd:   9,
		},
		{name: "open ended", header: "bytes=3-", size: 10, wantStart: 3, wantEnd: 9},
		{name: "closed range", header: "bytes=2-5", size: 10, wantStart: 2, wantEnd: 5},
		{name: "end clamped", header: "bytes=7-100", size: 10, wantStart: 7, wantEnd: 9},
		{name: "start greater than end", header: "bytes=6-2", size: 10, wantErr: errRangeIgnored},
		{
			name:    "start out of range",
			header:  "bytes=10-12",
			size:    10,
			wantErr: backend.ErrInvalidRange,
		},
		{name: "invalid number", header: "bytes=a-1", size: 10, wantErr: errRangeIgnored},
		{name: "signed number", header: "bytes=+1-2", size: 10, wantErr: errRangeIgnored},
		{name: "spaces", header: "bytes= 1-2", size: 10, wantErr: errRangeIgnored},
		{name: "no dash", header: "bytes=1", size: 10, wantErr: errRangeIgnored},
		{name: "multiple ranges", header: "bytes=0-1,3-4", size: 10, wantErr: errRangeIgnored},
		{name: "empty object", header: "bytes=0-0", size: 0, wantErr: backend.ErrInvalidRange},
		{
			name:    "empty object suffix",
			header:  "bytes=-1",
			size:    0,
			wantErr: backend.ErrInvalidRange,
		},
		{
			name:    "overflowing start",
			header:  "bytes=99999999999999999999-",
			size:    10,
			wantErr: errRangeIgnored,
		},
		{
			name:    "overflowing suffix",
			header:  "bytes=-99999999999999999999",
			size:    10,
			wantErr: errRangeIgnored,
		},
		{
			name:    "overflowing end",
			header:  "bytes=1-99999999999999999999",
			size:    10,
			wantErr: errRangeIgnored,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			start, end, err := parseRangeHeader(tt.header, tt.size)
			if !errors.Is(err, tt.wantErr) || (tt.wantErr == nil && err != nil) {
				t.Fatalf("parseRangeHeader(%q) error = %v, want %v", tt.header, err, tt.wantErr)
			}
			if tt.wantErr == nil && (start != tt.wantStart || end != tt.wantEnd) {
				t.Fatalf(
					"parseRangeHeader(%q) = (%d, %d), want (%d, %d)",
					tt.header,
					start,
					end,
					tt.wantStart,
					tt.wantEnd,
				)
			}
		})
	}
}

// awsRangeResponses are Amazon S3's answers to GetObject with these Range
// headers on the 10-byte object "0123456789", as recorded by LocalStack's
// AWS-validated snapshot of test_get_object_range
// (tests/aws/services/s3/test_s3_api.snapshot.json, recorded 2026-02-21).
var awsRangeResponses = []struct {
	header       string
	status       int
	contentRange string
	body         string
}{
	{"bytes=0-8", 206, "bytes 0-8/10", "012345678"},
	{"bytes=1-1", 206, "bytes 1-1/10", "1"},
	{"bytes=1-0", 200, "", "0123456789"},
	{"bytes=1-", 206, "bytes 1-9/10", "123456789"},
	{"bytes=-1-", 200, "", "0123456789"},
	{"bytes=-2", 206, "bytes 8-9/10", "89"},
	{"bytes=-9", 206, "bytes 1-9/10", "123456789"},
	{"bytes=-15", 206, "bytes 0-9/10", "0123456789"},
	{"bytes=0-100", 206, "bytes 0-9/10", "0123456789"},
	{"bytes=0-0", 206, "bytes 0-0/10", "0"},
	{"bytes=0--1", 200, "", "0123456789"},
	{"bytes=0-1,3-4,7-9", 200, "", "0123456789"},
	{"0-1", 200, "", "0123456789"},
	{"bytes=-", 200, "", "0123456789"},
	{"bytes=-0", 416, "", ""},
	{"bytes=100-200", 416, "", ""},
}

func TestParseRangeHeaderMatchesAWS(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	mustCreateBucket(t, b, "aws-range")
	mustPutObject(t, b, "aws-range", "obj", "0123456789")
	for _, want := range awsRangeResponses {
		t.Run(want.header, func(t *testing.T) {
			t.Parallel()
			w := doRequest(h, newRequest(
				http.MethodGet,
				"http://example.test/aws-range/obj",
				"",
				map[string]string{"Range": want.header},
			))
			if w.Code != want.status {
				t.Fatalf("status = %d, want %d (body %s)", w.Code, want.status, w.Body.String())
			}
			if want.status == http.StatusRequestedRangeNotSatisfiable {
				requireS3ErrorCode(t, w, "InvalidRange")
				return
			}
			if got := w.Header().Get("Content-Range"); got != want.contentRange {
				t.Fatalf("Content-Range = %q, want %q", got, want.contentRange)
			}
			if got := w.Body.String(); got != want.body {
				t.Fatalf("body = %q, want %q", got, want.body)
			}
			if got := w.Header().Get("Content-Length"); got != strconv.Itoa(len(want.body)) {
				t.Fatalf("Content-Length = %q, want %d", got, len(want.body))
			}
		})
	}
}

func ptrTime(t time.Time) *time.Time {
	return &t
}

func TestSSECReadKeyValidation(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	mustCreateBucket(t, b, "private-records")
	allowSSECForTest(t, b, "private-records")
	const url = "http://example.test/private-records/key"
	const prefix = encryptionHeader + "-customer"
	secret := []byte("0123456789abcdef0123456789abcdef")
	sum := md5.Sum(secret)
	headers := map[string]string{
		prefix + "-algorithm": "AES256",
		prefix + "-key":       base64.StdEncoding.EncodeToString(secret),
		prefix + "-key-md5":   base64.StdEncoding.EncodeToString(sum[:]),
	}
	requireStatus(t, doRequest(h, newRequest(http.MethodPut, url, "private", headers)), 200)
	delete(headers, prefix+"-key-md5")
	requireStatus(t, doRequest(h, newRequest(http.MethodGet, url, "", headers)), 200)
	headers[prefix+"-key"] = base64.StdEncoding.EncodeToString(make([]byte, 32))
	ceph := NewWithOptions(b, Options{Ceph: true})
	requireStatus(t, doRequest(ceph, newRequest(http.MethodGet, url, "", headers)), 400)
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		requireStatus(t, doRequest(h, newRequest(method, url, "", headers)), 403)
	}
	headers[prefix+"-key-md5"] = base64.StdEncoding.EncodeToString(sum[:])
	for _, path := range []string{url, url + "-missing"} {
		w := doRequest(h, newRequest(http.MethodGet, path, "", headers))
		requireStatus(t, w, 400)
		requireS3ErrorCode(t, w, "InvalidArgument")
	}
}

func TestWriteHeaderValidation(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	mustCreateObjectLockBucket(t, b, "headers-test")
	b.SetBucketOwner("headers-test", "minis3-access-key")
	for _, tc := range []struct {
		name, value, code string
		status            int
	}{
		{"x-amz-meta-k", strings.Repeat("a", 2047), "", 200},
		{"x-amz-meta-k", strings.Repeat("a", 2048), "MetadataTooLarge", 400},
		{"x-amz-object-lock-legal-hold", "ON", "InvalidRequest", 400},
		{"x-amz-sdk-checksum-algorithm", "SHA512", "InvalidRequest", 400},
		{"If-None-Match", `"tag"`, "NotImplemented", 501},
	} {
		key := tc.name + strconv.Itoa(tc.status)
		w := doRequest(
			h,
			newRequest(
				"PUT",
				"http://example.test/headers-test/"+key,
				"data",
				map[string]string{
					tc.name:         tc.value,
					"Authorization": authHeader("minis3-access-key"),
				},
			),
		)
		requireStatus(t, w, tc.status)
		if tc.code != "" {
			requireS3ErrorCode(t, w, tc.code)
			if _, err := b.GetObject(
				"headers-test",
				key,
			); !errors.Is(
				err,
				backend.ErrObjectNotFound,
			) {
				t.Fatalf("refused upload %s: %v", key, err)
			}
		}
	}
}

func TestCephConditionalWriteETag(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	h.options.Ceph = true
	if err := b.CreateBucket("condition-bucket"); err != nil {
		t.Fatal(err)
	}
	put := func(condition string) *httptest.ResponseRecorder {
		return doRequest(
			h,
			newRequest(
				"PUT",
				"http://example.test/condition-bucket/key",
				"data",
				map[string]string{"If-None-Match": condition},
			),
		)
	}
	w := put("*")
	requireStatus(t, w, 200)
	requireStatus(t, put(w.Header().Get("ETag")), 412)
	requireStatus(t, put(`"different"`), 200)
}
