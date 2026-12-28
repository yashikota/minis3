package handler

import (
	"net/http"
	"strings"
	"testing"

	"github.com/yashikota/minis3/internal/backend"
)

func TestUnsupportedSubresourcesDoNotTouchData(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	mustCreateBucket(t, b, "sub-bkt")
	mustPutObject(t, b, "sub-bkt", "k", "original")

	cases := []struct {
		method, target string
		status         int
	}{
		{http.MethodPut, "/sub-bkt/k?annotation&annotationName=n", http.StatusNotImplemented},
		{http.MethodDelete, "/sub-bkt/k?annotation&annotationName=n", http.StatusNotImplemented},
		{http.MethodGet, "/sub-bkt/k?annotation", http.StatusNotImplemented},
		{http.MethodPut, "/sub-bkt/k?renameObject", http.StatusNotImplemented},
		{http.MethodPut, "/sub-bkt/k?encryption", http.StatusNotImplemented},
		{http.MethodGet, "/sub-bkt/k?part", http.StatusNotImplemented},
		{http.MethodDelete, "/sub-bkt?metadataTable", http.StatusNotImplemented},
		{http.MethodPut, "/sub-new?abac", http.StatusNotImplemented},
		{http.MethodDelete, "/sub-bkt?versioning", http.StatusMethodNotAllowed},
		{http.MethodPut, "/sub-new?versions", http.StatusMethodNotAllowed},
	}
	for _, c := range cases {
		w := doRequest(h, newRequest(c.method, "http://example.test"+c.target, "payload", nil))
		if w.Code != c.status {
			t.Errorf("%s %s = %d, want %d: %s", c.method, c.target, w.Code, c.status, w.Body)
		}
	}
	obj, err := b.GetObject("sub-bkt", "k")
	if err != nil || string(obj.Data) != "original" {
		t.Fatalf("object changed: %v %v", obj, err)
	}
	if _, ok := b.GetBucket("sub-new"); ok {
		t.Fatal("bucket was created by a subresource request")
	}
}

func TestDeleteObjectsEmptyKeyDeletesNothing(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	mustCreateBucket(t, b, "del-bkt")
	mustPutObject(t, b, "del-bkt", "k", "v")

	w := doRequest(h, newRequest(http.MethodPost, "http://example.test/del-bkt?delete",
		`<Delete><Object><Key>k</Key></Object><Object><Key></Key></Object></Delete>`, nil))
	requireStatus(t, w, http.StatusBadRequest)
	requireS3ErrorCode(t, w, "UserKeyMustBeSpecified")
	if _, err := b.GetObject("del-bkt", "k"); err != nil {
		t.Fatalf("k was deleted: %v", err)
	}
}

func TestPutChecksumVerification(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	mustCreateBucket(t, b, "sum-bkt")
	upload, err := b.CreateMultipartUpload("sum-bkt", "mp", backend.CreateMultipartUploadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	targets := []string{
		"http://example.test/sum-bkt/k",
		"http://example.test/sum-bkt/mp?partNumber=1&uploadId=" + upload.UploadId,
	}
	chunked := func(sum string) string {
		return "5\r\nhello\r\n0\r\nx-amz-checksum-crc32:" + sum + "\r\n\r\n"
	}
	const good, bad = "NhCmhg==", "AAAAAA=="
	for i, target := range targets {
		malformed := []string{"BadDigest", "InvalidRequest"}[i]
		for _, c := range []struct {
			name, body string
			headers    map[string]string
			code       string
		}{
			{"good header", "hello", map[string]string{"x-amz-checksum-crc32": good}, ""},
			{"bad header", "hello", map[string]string{"x-amz-checksum-crc32": bad}, "BadDigest"},
			{"malformed", "hello", map[string]string{"x-amz-checksum-sha256": "!"}, malformed},
			{"good trailer", chunked(good), map[string]string{"Content-Encoding": "aws-chunked"}, ""},
			{
				"bad trailer",
				chunked(bad),
				map[string]string{"Content-Encoding": "aws-chunked"},
				"BadDigest",
			},
		} {
			w := doRequest(h, newRequest(http.MethodPut, target, c.body, c.headers))
			if c.code == "" {
				requireStatus(t, w, http.StatusOK)
				continue
			}
			requireStatus(t, w, http.StatusBadRequest)
			requireS3ErrorCode(t, w, c.code)
		}
	}
}

func TestIfRange(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	mustCreateBucket(t, b, "ifr-bkt")
	mustPutObject(t, b, "ifr-bkt", "k", "hello world")
	obj, err := b.GetObject("ifr-bkt", "k")
	if err != nil {
		t.Fatal(err)
	}
	date := obj.LastModified.UTC().Format(http.TimeFormat)
	for value, status := range map[string]int{
		obj.ETag:                        http.StatusPartialContent,
		date:                            http.StatusPartialContent,
		`"0000"`:                        http.StatusOK,
		strings.Trim(obj.ETag, `"`):     http.StatusOK,
		"Mon, 02 Jan 2006 15:04:05 GMT": http.StatusOK,
	} {
		w := doRequest(h, newRequest(http.MethodGet, "http://example.test/ifr-bkt/k", "",
			map[string]string{"Range": "bytes=-3", "If-Range": value}))
		if w.Code != status {
			t.Errorf("If-Range %q = %d, want %d", value, w.Code, status)
		}
	}
}

func TestStorageClassAndTaggingHeaderValidation(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	mustCreateBucket(t, b, "val-bkt")
	mustPutObject(t, b, "val-bkt", "src", "v")

	for _, c := range []struct{ header, value, code string }{
		{"x-amz-storage-class", "NOTACLASS", "InvalidStorageClass"},
		{"x-amz-storage-class", "STANDARD_IA", ""},
		{"x-amz-tagging", "a=1&b=x%20y&c", ""},
		{"x-amz-tagging", "a:1,b:2", "InvalidTag"},
		{"x-amz-tagging", "a=1;b=2", "InvalidArgument"},
		{"x-amz-tagging", "a=1&a=2", "InvalidArgument"},
		{"x-amz-tagging", "a=%zz", "InvalidArgument"},
		{"x-amz-tagging", "=1", "InvalidTag"},
		{"x-amz-tagging", "a=%2C", "InvalidTag"},
	} {
		requests := []*http.Request{
			newRequest(http.MethodPut, "http://example.test/val-bkt/put", "v",
				map[string]string{c.header: c.value}),
			newRequest(http.MethodPost, "http://example.test/val-bkt/mp?uploads", "",
				map[string]string{c.header: c.value}),
			newRequest(http.MethodPut, "http://example.test/val-bkt/copy", "",
				map[string]string{
					c.header:                  c.value,
					"x-amz-copy-source":       "/val-bkt/src",
					"x-amz-tagging-directive": "REPLACE",
				}),
		}
		for _, req := range requests {
			w := doRequest(h, req)
			if c.code == "" {
				requireStatus(t, w, http.StatusOK)
				continue
			}
			requireStatus(t, w, http.StatusBadRequest)
			requireS3ErrorCode(t, w, c.code)
		}
	}
}
