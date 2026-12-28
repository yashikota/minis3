package handler

import (
	"net/http"
	"strings"
	"testing"

	"github.com/yashikota/minis3/internal/backend"
)

func TestCephObjectProfile(t *testing.T) {
	t.Parallel()
	aws, b := newTestHandler(t)
	ceph := NewWithOptions(b, Options{Ceph: true})
	mustCreateBucket(t, b, "profile-bucket")
	mustPutObject(t, b, "profile-bucket", "key", "ab")
	const url = "http://example.test/profile-bucket/key"
	for _, tc := range []struct {
		method, path string
		headers      map[string]string
		amazon, rgw  string
	}{
		{http.MethodGet, "?partNumber=2", nil, "InvalidPartNumber", "InvalidPart"},
		{http.MethodGet, "?torrent", nil, "MethodNotAllowed", "NoSuchKey"},
		{http.MethodPut, "", map[string]string{"x-amz-checksum-sha256": "bad"}, "InvalidRequest", "BadDigest"},
	} {
		for h, code := range map[*Handler]string{aws: tc.amazon, ceph: tc.rgw} {
			w := doRequest(h, newRequest(tc.method, url+tc.path, "", tc.headers))
			requireS3ErrorCode(t, w, code)
		}
	}
	if err := b.UpdateObject("profile-bucket", "key", "", func(obj *backend.Object) {
		obj.Parts = []backend.ObjectPart{
			{PartNumber: 1, Size: 1, ChecksumCRC32: "6Le+Qw=="},
			{PartNumber: 2, Size: 1},
		}
		obj.ChecksumAlgorithm = "CRC32"
		obj.ChecksumType = "FULL_OBJECT"
	}); err != nil {
		t.Fatal(err)
	}
	for h, want := range map[*Handler]string{aws: "", ceph: "6Le+Qw=="} {
		w := doRequest(
			h,
			newRequest(
				http.MethodGet,
				url+"?partNumber=1",
				"",
				map[string]string{"x-amz-checksum-mode": "ENABLED"},
			),
		)
		requireStatus(t, w, 206)
		if w.Header().Get("x-amz-checksum-crc32") != want {
			t.Fatal(w.Header())
		}
	}
	if err := b.UpdateObject("profile-bucket", "key", "", func(obj *backend.Object) {
		obj.ChecksumType = "COMPOSITE"
		obj.ChecksumCRC32 = "AAAAAA==-2"
	}); err != nil {
		t.Fatal(err)
	}
	for h, want := range map[*Handler]string{aws: "AAAAAA==", ceph: "AAAAAA==-2"} {
		w := doRequest(
			h,
			newRequest(
				http.MethodGet,
				url+"?attributes",
				"",
				map[string]string{"x-amz-object-attributes": "Checksum,ObjectParts"},
			),
		)
		requireStatus(t, w, 200)
		if !strings.Contains(w.Body.String(), "<ChecksumCRC32>"+want+"</ChecksumCRC32>") ||
			strings.Contains(w.Body.String(), "<PartNumber>2</PartNumber>") != (h == ceph) {
			t.Fatal(w.Body)
		}
	}
}
