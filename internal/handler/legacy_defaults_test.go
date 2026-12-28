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
