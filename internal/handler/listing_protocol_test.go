package handler

import (
	"encoding/xml"
	"net/http"
	"strings"
	"testing"

	"github.com/yashikota/minis3/internal/backend"
)

func TestListObjectEncodingAndLimit(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	const bucket = "listing-options"
	mustCreateBucket(t, b, bucket)
	mustPutObject(t, b, bucket, "key A", "data")
	for _, mode := range []string{"", "list-type=2&", "versions&"} {
		target := "http://example.test/" + bucket + "?" + mode + "encoding-type="
		w := doRequest(h, newRequest(http.MethodGet, target, "", nil))
		requireStatus(t, w, http.StatusBadRequest)
		requireS3ErrorCode(t, w, "InvalidArgument")
		if !strings.Contains(w.Body.String(), "<ArgumentValue></ArgumentValue>") {
			t.Fatalf("missing empty argument: %s", w.Body)
		}
		w = doRequest(h, newRequest(http.MethodGet, target+"URL&max-keys=5000", "", nil))
		requireStatus(t, w, http.StatusOK)
		for _, field := range []string{"<EncodingType>URL</EncodingType>", "<MaxKeys>5000</MaxKeys>", "<Key>key+A</Key>"} {
			if !strings.Contains(w.Body.String(), field) {
				t.Fatalf("missing %s: %s", field, w.Body)
			}
		}
	}
}

func TestListObjectsV2ResumeAfterGroupedKeys(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	const bucket = "listing-cursor"
	mustCreateBucket(t, b, bucket)
	for _, key := range []string{"a/1", "a/2", "b/1"} {
		mustPutObject(t, b, bucket, key, "data")
	}
	const url = "http://example.test/listing-cursor?list-type=2&max-keys=1"
	page := func(query string) backend.ListBucketV2Result {
		t.Helper()
		w := doRequest(h, newRequest(http.MethodGet, url+query, "", nil))
		requireStatus(t, w, http.StatusOK)
		var out backend.ListBucketV2Result
		if err := xml.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	first := page("&delimiter=%2F")
	if !first.IsTruncated || len(first.CommonPrefixes) != 1 ||
		first.CommonPrefixes[0].Prefix != "a/" {
		t.Fatalf("first page: %+v", first)
	}
	last := page("&continuation-token=" + first.NextContinuationToken)
	if last.IsTruncated || len(last.Contents) != 1 || last.Contents[0].Key != "b/1" {
		t.Fatalf("flat continuation: %+v", last)
	}
}

func TestSignedQueryKeepsWireEncoding(t *testing.T) {
	t.Parallel()
	const raw = "max-keys=+1&prefix=a%20b&versions&prefix=a%2Bb"
	if got := signedRawQuery(raw); got != "max-keys=%2B1&prefix=a%20b&prefix=a%2Bb&versions=" {
		t.Fatalf("canonical query: %s", got)
	}
}

func TestGetEncryptionBucketReference(t *testing.T) {
	t.Parallel()
	h, _ := newTestHandler(t)
	for _, tt := range []struct {
		name, code string
		status     int
	}{
		{"ab", "InvalidBucketName", 400},
		{"legacy_Bucket", "NoSuchBucket", 404},
		{"point-s3alias", "MethodNotAllowed", 405},
	} {
		w := doRequest(
			h,
			newRequest(http.MethodGet, "http://example.test/"+tt.name+"?encryption", "", nil),
		)
		requireStatus(t, w, tt.status)
		requireS3ErrorCode(t, w, tt.code)
	}
}
