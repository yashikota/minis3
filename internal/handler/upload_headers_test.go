package handler

import (
	"encoding/xml"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/yashikota/minis3/internal/backend"
)

func TestPostFormFileOffset(t *testing.T) {
	t.Parallel()
	form := func(n int) *http.Request {
		return makeMultipartReq(
			t,
			"http://example.test/post-limit",
			map[string]string{"x-ignore-pad": strings.Repeat("x", n)},
			true,
		)
	}
	raw, err := io.ReadAll(form(0).Body)
	if err != nil {
		t.Fatal(err)
	}
	padding := (20 << 10) - strings.Index(string(raw), "file-body")
	for _, extra := range []int{-1, 0, 1} {
		req := form(padding + extra)
		req.ContentLength = -1
		if got := postFormTooLarge(req); got != (extra > 0) {
			t.Fatalf("extra %d: too large = %t", extra, got)
		}
		file, _, err := req.FormFile("file")
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(file)
		_ = file.Close()
		if err != nil || string(data) != "file-body" {
			t.Fatalf("replayed file = %q, %v", data, err)
		}
	}
}

func TestUploadHeaderPrecedence(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	mustCreateBucket(t, b, "write-order")
	for _, tt := range []struct {
		headers     map[string]string
		code, field string
	}{
		{map[string]string{"Content-MD5": "", "x-amz-checksum-crc32": "AAAA"}, "InvalidDigest", "<Content-MD5></Content-MD5>"},
		{map[string]string{"Content-MD5": "1B2M2Y8AsgTpgAmY7PhCfg==", "x-amz-checksum-sha1": "AAAA", "x-amz-tagging": "k=v&k=w"}, "InvalidRequest", "x-amz-checksum-sha1"},
		{map[string]string{"x-amz-acl": "unknown", encryptionHeader: "AES512"}, "InvalidArgument", "<ArgumentName>x-amz-acl"},
		{map[string]string{"x-amz-copy-source": "/write-order/missing", "x-amz-storage-class": "invalid", encryptionHeader + "-bucket-key-enabled": "maybe"}, "InvalidArgument", "-bucket-key-enabled"},
		{map[string]string{"x-amz-storage-class": "FSX_OPENZFS"}, "InvalidArgument", "FSX_OPENZFS is not allowed."},
		{map[string]string{"x-amz-website-redirect-location": "/" + strings.Repeat("x", 2048)}, "MetadataTooLarge", "<Size>2080</Size>"},
	} {
		w := doRequest(
			h,
			newRequest(
				http.MethodPut,
				"http://example.test/write-order/key",
				"payload",
				tt.headers,
			),
		)
		requireStatus(t, w, http.StatusBadRequest)
		requireS3ErrorCode(t, w, tt.code)
		if !strings.Contains(w.Body.String(), tt.field) {
			t.Fatalf("expected %q: %s", tt.field, w.Body)
		}
	}
	if _, err := b.GetObject("write-order", "key"); err == nil {
		t.Fatal("failed writes stored an object")
	}
}

func TestMultipartVersionReservedAtInitiation(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	const bucket = "multipart-version"
	mustCreateBucket(t, b, bucket)
	if err := b.SetBucketVersioning(
		bucket,
		backend.VersioningEnabled,
		backend.MFADeleteDisabled,
	); err != nil {
		t.Fatal(err)
	}
	const target = "http://example.test/" + bucket + "/key"
	w := doRequest(h, newRequest(http.MethodPost, target+"?uploads", "", nil))
	requireStatus(t, w, http.StatusOK)
	var u backend.InitiateMultipartUploadResult
	if err := xml.Unmarshal(w.Body.Bytes(), &u); err != nil {
		t.Fatal(err)
	}
	id := w.Header().Get("x-amz-version-id")
	if id == "" || id == "null" {
		t.Fatalf("unexpected version %q", id)
	}
	url := target + "?uploadId=" + u.UploadId
	w = doRequest(
		h,
		newRequest(
			http.MethodPut,
			url+"&partNumber=1",
			"hello",
			map[string]string{
				"x-amz-sdk-checksum-algorithm": "crc32",
				"x-amz-checksum-crc32":         "NhCmhg==",
			},
		),
	)
	requireStatus(t, w, http.StatusOK)
	if w.Header().Get("x-amz-version-id") != id {
		t.Fatal("part version changed")
	}
	body := "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>" + w.Header().
		Get("ETag") +
		"</ETag></Part></CompleteMultipartUpload>"
	w = doRequest(h, newRequest(http.MethodPost, url, body, nil))
	requireStatus(t, w, http.StatusOK)
	if w.Header().Get("x-amz-version-id") != id {
		t.Fatal("completed version changed")
	}
}
