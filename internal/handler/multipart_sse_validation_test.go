package handler

import (
	"crypto/md5"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/yashikota/minis3/internal/backend"
)

func TestValidateMultipartSSECustomerHeaders(t *testing.T) {
	t.Parallel()
	req := httptest.NewRequest(http.MethodPut, "http://example.test", nil)

	if code, msg := validateMultipartSSECustomerHeaders(nil, req); code != "" || msg != "" {
		t.Fatalf("expected no error for nil upload, got code=%q msg=%q", code, msg)
	}

	upload := &backend.MultipartUpload{
		SSECustomerAlgorithm: "AES256",
		SSECustomerKeyMD5:    "abc",
	}

	t.Run("missing request headers", func(t *testing.T) {
		code, msg := validateMultipartSSECustomerHeaders(upload, req)
		if code != "InvalidArgument" || msg == "" {
			t.Fatalf("expected InvalidArgument for missing headers, got code=%q msg=%q", code, msg)
		}
	})

	t.Run("algorithm mismatch", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPut, "http://example.test", nil)
		req.Header.Set("x-amz-server-side-encryption-customer-algorithm", "aws:kms")
		req.Header.Set("x-amz-server-side-encryption-customer-key-md5", "abc")
		code, _ := validateMultipartSSECustomerHeaders(upload, req)
		if code != "InvalidArgument" {
			t.Fatalf("expected InvalidArgument, got %q", code)
		}
	})

	t.Run("key md5 mismatch", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPut, "http://example.test", nil)
		req.Header.Set("x-amz-server-side-encryption-customer-algorithm", "AES256")
		req.Header.Set("x-amz-server-side-encryption-customer-key-md5", "different")
		code, _ := validateMultipartSSECustomerHeaders(upload, req)
		if code != "InvalidArgument" {
			t.Fatalf("expected InvalidArgument, got %q", code)
		}
	})

	t.Run("success case-insensitive algorithm", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPut, "http://example.test", nil)
		req.Header.Set("x-amz-server-side-encryption-customer-algorithm", "aes256")
		req.Header.Set("x-amz-server-side-encryption-customer-key-md5", "abc")
		code, msg := validateMultipartSSECustomerHeaders(upload, req)
		if code != "" || msg != "" {
			t.Fatalf("expected success, got code=%q msg=%q", code, msg)
		}
	})
}

func TestPartEncryption(t *testing.T) {
	h := &Handler{}
	t.Parallel()
	keyAndDigest := func(b string) (string, string) {
		raw := []byte(strings.Repeat(b, 32))
		sum := md5.Sum(raw)
		return base64.StdEncoding.EncodeToString(raw), base64.StdEncoding.EncodeToString(sum[:])
	}
	key, digest := keyAndDigest("a")
	other, otherDigest := keyAndDigest("b")
	u := &backend.MultipartUpload{SSECustomerAlgorithm: "AES256", SSECustomerKeyMD5: digest}
	for _, tc := range []struct{ algorithm, key, digest, code string }{
		{"", "", "", "InvalidRequest"},
		{"AES256", "", "", "InvalidArgument"},
		{"AES256", other, otherDigest, "InvalidRequest"},
		{"AES256", key, digest, ""},
	} {
		r := httptest.NewRequest("PUT", "http://example.test", nil)
		r.Header.Set(encryptionHeader+"-customer-algorithm", tc.algorithm)
		r.Header.Set(encryptionHeader+"-customer-key", tc.key)
		r.Header.Set(encryptionHeader+"-customer-key-md5", tc.digest)
		w := httptest.NewRecorder()
		if h.validatePartEncryption(w, r, u) != (tc.code == "") {
			t.Fatalf("unexpected encryption result: %v", w.Body)
		}
		if tc.code != "" {
			requireS3ErrorCode(t, w, tc.code)
		}
	}
}

func TestLoadCopySourceObjectForUploadPart(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)

	obj, code, _, status := h.loadCopySourceObjectForUploadPart(nil)
	if obj != nil || code != "NoSuchKey" || status != http.StatusNotFound {
		t.Fatalf("unexpected nil source result: obj=%v code=%q status=%d", obj, code, status)
	}

	mustCreateBucket(t, b, "src-load")
	mustPutObject(t, b, "src-load", "k", "latest")

	obj, code, _, status = h.loadCopySourceObjectForUploadPart(&copySourceInfo{
		bucket: "missing-bucket",
		key:    "k",
	})
	if obj != nil || code != "NoSuchBucket" || status != http.StatusNotFound {
		t.Fatalf("unexpected missing bucket result: obj=%v code=%q status=%d", obj, code, status)
	}

	obj, code, _, status = h.loadCopySourceObjectForUploadPart(&copySourceInfo{
		bucket: "src-load",
		key:    "missing",
	})
	if obj != nil || code != "NoSuchKey" || status != http.StatusNotFound {
		t.Fatalf("unexpected missing key result: obj=%v code=%q status=%d", obj, code, status)
	}

	if err := b.SetBucketVersioning(
		"src-load",
		backend.VersioningEnabled,
		backend.MFADeleteDisabled,
	); err != nil {
		t.Fatalf("SetBucketVersioning failed: %v", err)
	}

	v1, err := b.PutObject("src-load", "ver", []byte("one"), backend.PutObjectOptions{})
	if err != nil {
		t.Fatalf("PutObject v1 failed: %v", err)
	}
	if _, err := b.PutObject(
		"src-load",
		"ver",
		[]byte("two"),
		backend.PutObjectOptions{},
	); err != nil {
		t.Fatalf("PutObject v2 failed: %v", err)
	}

	obj, code, _, status = h.loadCopySourceObjectForUploadPart(&copySourceInfo{
		bucket:    "src-load",
		key:       "ver",
		versionId: v1.VersionId,
	})
	if code != "" || status != 0 || obj == nil || obj.VersionId != v1.VersionId {
		t.Fatalf(
			"unexpected versioned lookup result: obj=%+v code=%q status=%d",
			obj,
			code,
			status,
		)
	}

	obj, code, _, status = h.loadCopySourceObjectForUploadPart(&copySourceInfo{
		bucket:    "src-load",
		key:       "ver",
		versionId: "missing-version",
	})
	if obj != nil || code != "NoSuchVersion" || status != http.StatusNotFound {
		t.Fatalf("unexpected missing version result: obj=%v code=%q status=%d", obj, code, status)
	}

	obj, code, _, status = h.loadCopySourceObjectForUploadPart(&copySourceInfo{
		bucket:    "src-load",
		key:       "missing-version-key",
		versionId: "v1",
	})
	if obj != nil || code != "NoSuchVersion" || status != http.StatusNotFound {
		t.Fatalf(
			"unexpected missing version key result: obj=%v code=%q status=%d",
			obj,
			code,
			status,
		)
	}
}

func TestHandleCompleteMultipartUploadRejectsMissingSSECHeaders(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	mustPublicWriteBucket(t, b, "complete-ssec", "minis3-access-key")
	allowSSECForTest(t, b, "complete-ssec")

	uploadID := createMultipartUpload(
		t,
		h,
		"complete-ssec",
		"obj",
		map[string]string{
			"x-amz-checksum-algorithm":                        "CRC32",
			"Authorization":                                   authHeader("minis3-access-key"),
			"x-amz-server-side-encryption-customer-algorithm": "AES256",
			"x-amz-server-side-encryption-customer-key":       "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
			"x-amz-server-side-encryption-customer-key-md5":   "hRasmdxgYDKV3nvbahU1MA==",
		},
	)

	w := doRequest(
		h,
		newRequest(
			http.MethodPost,
			"http://example.test/complete-ssec/obj?uploadId="+uploadID,
			`<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>"x"</ETag></Part></CompleteMultipartUpload>`,
			map[string]string{"Authorization": authHeader("minis3-access-key")},
		),
	)
	requireStatus(t, w, http.StatusBadRequest)
	requireS3ErrorCode(t, w, "InvalidRequest")
}

func TestHeadCustomerEncryptedPart(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	const bucket = "mp-head-customer"
	mustPublicWriteBucket(t, b, bucket, "test")
	allowSSECForTest(t, b, bucket)
	key := []byte(strings.Repeat("a", 32))
	hash := md5.Sum(key)
	digest := base64.StdEncoding.EncodeToString(hash[:])
	u, err := b.CreateMultipartUpload(
		bucket,
		"item",
		backend.CreateMultipartUploadOptions{
			SSECustomerAlgorithm: "AES256",
			SSECustomerKeyMD5:    digest,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	part, err := b.UploadPart(bucket, "item", u.UploadId, 1, []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.CompleteMultipartUpload(
		bucket,
		"item",
		u.UploadId,
		[]backend.CompletePart{{PartNumber: 1, ETag: part.ETag}},
	); err != nil {
		t.Fatal(err)
	}
	const target = "http://example.test/mp-head-customer/item"
	headers := map[string]string{"Authorization": authHeader("test")}
	requireStatus(t, doRequest(h, newRequest("HEAD", target, "", headers)), 400)
	requireStatus(t, doRequest(h, newRequest("HEAD", target+"?partNumber=1", "", headers)), 404)
	headers[encryptionHeader+"-customer-key"] = base64.StdEncoding.EncodeToString(key)
	headers[encryptionHeader+"-customer-algorithm"] = "AES256"
	requireStatus(t, doRequest(h, newRequest("HEAD", target+"?partNumber=1", "", headers)), 206)
}

func TestPartEncryptionUsesInitiatedKey(t *testing.T) {
	t.Parallel()
	r := httptest.NewRequest("PUT", "/", nil)
	r.Header.Set(encryptionHeader, "aws:kms")
	r.Header.Set(encryptionHeader+"-aws-kms-key-id", "other")
	u := &backend.MultipartUpload{ServerSideEncryption: "aws:kms", SSEKMSKeyId: "original"}
	for _, ceph := range []bool{false, true} {
		h := &Handler{options: Options{Ceph: ceph}}
		w := httptest.NewRecorder()
		if h.validatePartEncryption(w, r, u) != ceph || u.SSEKMSKeyId != "original" {
			t.Fatalf("Ceph=%t: %s", ceph, w.Body)
		}
	}
}
