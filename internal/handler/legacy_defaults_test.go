package handler

import (
	"testing"

	"github.com/yashikota/minis3/internal/backend"
)

func TestBucketDefaultsAreScopedToServer(t *testing.T) {
	t.Parallel()
	for _, legacy := range []bool{true, false} {
		b := backend.New()
		h := NewWithOptions(b, Options{LegacyBucketDefaults: legacy})
		requireStatus(
			t,
			doRequest(h, newRequest("PUT", "http://localhost/bucket-defaults", "", nil)),
			200,
		)
		bucket, ok := b.GetBucket("bucket-defaults")
		if !ok || (bucket.PublicAccessBlock == nil) != legacy ||
			(bucket.ObjectOwnership == backend.ObjectOwnershipObjectWriter) != legacy {
			t.Fatalf("legacy=%t: bucket %+v", legacy, bucket)
		}
	}
}

func TestListEncodingConventions(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		ceph bool
		want string
	}{{true, "a%20b%2B/"}, {false, "a+b%2B/"}} {
		h := NewWithOptions(backend.New(), Options{Ceph: tc.ceph})
		if got := h.listEncode("a b+/"); got != tc.want {
			t.Errorf("Ceph=%t got %q, expected %q", tc.ceph, got, tc.want)
		}
	}
}

func TestHeadMissingObjectMarkerHeader(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		ceph bool
		want string
	}{{false, ""}, {true, "false"}} {
		b := backend.New()
		h := NewWithOptions(b, Options{Ceph: tc.ceph})
		mustCreateBucket(t, b, "missing-key")
		w := doRequest(
			h,
			newRequest("HEAD", "http://localhost/missing-key/no-such-object", "", nil),
		)
		requireStatus(t, w, 404)
		if got := w.Header().Get("x-amz-delete-marker"); got != tc.want {
			t.Fatalf("Ceph=%t header=%q want %q", tc.ceph, got, tc.want)
		}
	}
}

func TestPreflightWithoutMethod(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		ceph   bool
		status int
	}{{true, 400}, {false, 403}} {
		h := NewWithOptions(backend.New(), Options{Ceph: tc.ceph})
		req := newRequest(
			"OPTIONS",
			"http://localhost/test-bucket",
			"",
			map[string]string{"Origin": "https://example.com"},
		)
		requireStatus(t, doRequest(h, req), tc.status)
	}
}
