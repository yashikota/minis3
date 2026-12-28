package handler

import (
	"net/http"
	"strings"
	"testing"

	"github.com/yashikota/minis3/internal/backend"
)

func TestObjectIntegrityRoundTrip(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	mustCreateBucket(t, b, "integrity")
	const url = "http://example.test/integrity/key"
	w := doRequest(h, newRequest(http.MethodPut, url, "hello", nil))
	requireStatus(t, w, http.StatusOK)
	if w.Header().Get("x-amz-checksum-crc64nvme") != mustChecksumBase64(t, "CRC64NVME", []byte("hello")) || w.Header().Get("x-amz-server-side-encryption") != "AES256" {
		t.Fatalf("default headers %v", w.Header())
	}
	w = doRequest(h, newRequest(http.MethodPut, url, "hello", map[string]string{"x-amz-checksum-crc32": "NhCmhg=="}))
	requireStatus(t, w, http.StatusOK)
	for _, headers := range []map[string]string{
		{"x-amz-checksum-crc32": "NhCmhg==", "x-amz-sdk-checksum-algorithm": "SHA256"},
		{"x-amz-checksum-crc32": "NhCmhg==", "x-amz-checksum-sha1": "invalid"},
		{"x-amz-sdk-checksum-algorithm": "bogus"},
	} {
		w = doRequest(h, newRequest(http.MethodPut, url, "other", headers))
		requireStatus(t, w, http.StatusBadRequest)
		requireS3ErrorCode(t, w, "InvalidRequest")
	}
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		for _, tc := range []struct {
			value            string
			status           int
			length, checksum string
		}{
			{"bytes=1-2", 206, "2", ""},
			{"bytes=1-2,3-4", 200, "5", "NhCmhg=="},
			{"bytes=-0", 416, "", ""},
		} {
			w = doRequest(h, newRequest(method, url, "", map[string]string{"Range": tc.value, "x-amz-checksum-mode": "enabled"}))
			requireStatus(t, w, tc.status)
			if w.Header().Get("Content-Length") != tc.length || w.Header().Get("x-amz-checksum-crc32") != tc.checksum {
				t.Fatalf("%s %s: %v", method, tc.value, w.Header())
			}
		}
	}
	w = doRequest(h, newRequest(http.MethodPut, url+"-copy", "", map[string]string{"x-amz-copy-source": "/integrity/key"}))
	requireStatus(t, w, http.StatusOK)
	if !strings.Contains(w.Body.String(), "<ChecksumCRC32>NhCmhg==</ChecksumCRC32>") || !strings.Contains(w.Body.String(), "<ChecksumType>FULL_OBJECT</ChecksumType>") {
		t.Fatal(w.Body.String())
	}
}

func TestDeleteObjectsIntegrityBeforeMutation(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	mustCreateBucket(t, b, "batch-integrity")
	mustPutObject(t, b, "batch-integrity", "key", "value")
	for header, code := range map[string]string{"Content-MD5": "InvalidDigest", "x-amz-checksum-crc32": "BadDigest", "x-amz-sdk-checksum-algorithm": "InvalidRequest"} {
		w := doRequest(h, newRequest(http.MethodPost, "http://example.test/batch-integrity?delete", "<Delete><Object><Key>key</Key></Object></Delete>", map[string]string{header: "AAAAAA=="}))
		requireStatus(t, w, http.StatusBadRequest)
		requireS3ErrorCode(t, w, code)
		if _, err := b.GetObject("batch-integrity", "key"); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAdditionalObjectChecksums(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	mustCreateBucket(t, b, "checksum-test")
	const url = "http://example.test/checksum-test/key"
	for algorithm, want := range map[string]string{
		"MD5":      "XUFAKrxLKna5cZ2REBfFkg==",
		"XXHASH64": "JseCfYifbaM=", "XXHASH3": "lVXoVVxi3P0=", "XXHASH128": "tenBrQcbPn/Hec+qXlI4GA==",
		"SHA512": "m3HSJL1i83hdltRq0+o9czGb+8KJDKra4t/3JRlnPKcjI8PZm6XBHXx6zG4UuMXaDEZjR1wuXDre9G9zvN7AQw==",
	} {
		header := "x-amz-checksum-" + strings.ToLower(algorithm)
		w := doRequest(h, newRequest(http.MethodPut, url, "hello", map[string]string{header: want}))
		requireStatus(t, w, http.StatusOK)
		if w.Header().Get(header) != want {
			t.Fatal(w.Header())
		}
		w = doRequest(h, newRequest(http.MethodGet, url+"?attributes", "", map[string]string{"x-amz-object-attributes": "Checksum"}))
		requireStatus(t, w, http.StatusOK)
		if !strings.Contains(w.Body.String(), "<Checksum"+algorithm+">"+want+"<") {
			t.Fatal(w.Body.String())
		}
		w = doRequest(h, newRequest(http.MethodPut, url, "different", map[string]string{header: want}))
		requireStatus(t, w, http.StatusBadRequest)
		requireS3ErrorCode(t, w, "BadDigest")
	}
}

func TestPutAndCopyRejectInvalidWriteHeaders(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	mustCreateBucket(t, b, "write-headers")
	mustPutObject(t, b, "write-headers", "source", "content")
	for _, tc := range []struct{ name, value, code string }{
		{"x-amz-object-lock-mode", "LOCK", "InvalidArgument"},
		{"x-amz-object-lock-retain-until-date", "2001-02-03T12:00:00Z", "InvalidArgument"},
		{"x-amz-object-lock-legal-hold", "UNSET", "InvalidArgument"},
		{"x-amz-website-redirect-location", "invalid", "InvalidRedirectLocation"},
		{"x-amz-storage-class", "EXPRESS_ONEZONE", "InvalidStorageClass"},
		{encryptionHeader, "invalid", "InvalidArgument"},
		{encryptionHeader + "-context", "W10=", "InvalidArgument"},
		{encryptionHeader + "-bucket-key-enabled", "MAYBE", "InvalidArgument"},
		{encryptionHeader + "-customer-algorithm", "AES128", "InvalidEncryptionAlgorithmError"},
	} {
		for _, copySource := range []string{"", "/write-headers/source"} {
			w := doRequest(h, newRequest(http.MethodPut, "http://example.test/write-headers/destination", "", map[string]string{tc.name: tc.value, "x-amz-copy-source": copySource}))
			requireStatus(t, w, http.StatusBadRequest)
			requireS3ErrorCode(t, w, tc.code)
			if _, err := b.GetObject("write-headers", "destination"); err == nil {
				t.Fatalf("%s stored an object", tc.name)
			}
		}
	}
}

func TestObjectReadErrorPrecedence(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	mustCreateBucket(t, b, "read-precedence")
	mustPutObject(t, b, "read-precedence", "item", "body")
	const url = "http://example.test/read-precedence/item"
	w := doRequest(h, newRequest(http.MethodGet, url+"?partNumber=9", "", map[string]string{"If-Match": "other"}))
	requireStatus(t, w, http.StatusPreconditionFailed)
	w = doRequest(h, newRequest(http.MethodGet, url+"?attributes", "", map[string]string{"Range": "bytes=0-1", "x-amz-object-attributes": "ETag"}))
	requireStatus(t, w, http.StatusBadRequest)
	requireS3ErrorCode(t, w, "InvalidArgument")
	if err := b.SetBucketVersioning("read-precedence", backend.VersioningSuspended, backend.MFADeleteDisabled); err != nil {
		t.Fatal(err)
	}
	for _, method := range []string{http.MethodDelete, http.MethodHead} {
		w = doRequest(h, newRequest(method, url, "", nil))
		if w.Header().Get("x-amz-delete-marker") != "true" || w.Header().Get("x-amz-version-id") != "null" {
			t.Fatal(w.Header())
		}
	}
}
