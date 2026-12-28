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
