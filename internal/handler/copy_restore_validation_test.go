package handler

import (
	"net/http"
	"strings"
	"testing"

	"github.com/yashikota/minis3/internal/backend"
)

func TestRestoreDurationAndListing(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	const bucket = "archive"
	const endpoint = "http://example.test/" + bucket
	mustCreateBucket(t, b, bucket)
	if _, err := b.PutObject(
		bucket,
		"archived",
		[]byte("data"),
		backend.PutObjectOptions{StorageClass: "GLACIER"},
	); err != nil {
		t.Fatal(err)
	}
	restore := func(days, tier string, status int, code string) {
		t.Helper()
		body := "<RestoreRequest>" + days + "<GlacierJobParameters><Tier>" + tier + "</Tier></GlacierJobParameters></RestoreRequest>"
		w := doRequest(h, newRequest(http.MethodPost, endpoint+"/archived?restore", body, nil))
		requireStatus(t, w, status)
		if code != "" {
			requireS3ErrorCode(t, w, code)
		}
	}
	restore("", "Bulk", 400, "MalformedXML")
	restore("<Days>0</Days>", "Bulk", 400, "InvalidArgument")
	restore("<Days>1</Days>", "Bulk", 202, "")
	restore("<Days>2</Days>", "Standard", 409, "RestoreAlreadyInProgress")
	restore("<Days>1</Days>", "Standard", 202, "")
	for _, query := range []string{"", "?list-type=2", "?versions"} {
		w := doRequest(h, newRequest(http.MethodGet, endpoint+query, "", nil))
		requireStatus(t, w, 200)
		if strings.Contains(w.Body.String(), "<RestoreStatus>") {
			t.Fatal("unsolicited RestoreStatus", w.Body)
		}
		w = doRequest(
			h,
			newRequest(
				http.MethodGet,
				endpoint+query,
				"",
				map[string]string{"x-amz-optional-object-attributes": "RestoreStatus"},
			),
		)
		requireStatus(t, w, 200)
		if !strings.Contains(w.Body.String(), "<IsRestoreInProgress>true</IsRestoreInProgress>") ||
			strings.Contains(w.Body.String(), "<RestoreExpiryDate>") {
			t.Fatal(w.Body)
		}
	}
}

func TestCopySourceValidation(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	const bucket = "copy-source"
	const target = "http://example.test/" + bucket + "/key"
	const source = "/" + bucket + "/key"
	mustCreateBucket(t, b, bucket)
	for _, tc := range []struct {
		header, value string
		status        int
		code          string
	}{
		{"x-amz-checksum-algorithm", "invalid", 400, "InvalidRequest"},
		{"x-amz-object-lock-legal-hold", "ON", 400, "InvalidRequest"},
		{"x-amz-metadata-directive", "COPY", 404, "NoSuchKey"},
	} {
		w := doRequest(
			h,
			newRequest(
				http.MethodPut,
				target,
				"",
				map[string]string{"x-amz-copy-source": source, tc.header: tc.value},
			),
		)
		requireStatus(t, w, tc.status)
		requireS3ErrorCode(t, w, tc.code)
	}
	mustPutObject(t, b, bucket, "key", "body")
	copyHeaders := map[string]string{"x-amz-copy-source": source}
	requireStatus(t, doRequest(h, newRequest(http.MethodPut, target, "", copyHeaders)), 400)
	if err := b.SetDefaultStorageClass(bucket, "INTELLIGENT_TIERING"); err != nil {
		t.Fatal(err)
	}
	requireStatus(t, doRequest(h, newRequest(http.MethodPut, target, "", copyHeaders)), 200)
	if obj, err := b.GetObject(
		bucket,
		"key",
	); err != nil ||
		obj.StorageClass != "INTELLIGENT_TIERING" {
		t.Fatal(obj, err)
	}
	if err := b.SetBucketVersioning(
		bucket,
		backend.VersioningEnabled,
		backend.MFADeleteDisabled,
	); err != nil {
		t.Fatal(err)
	}
	marker, err := b.DeleteObject(bucket, "key", false)
	if err != nil {
		t.Fatal(err)
	}
	w := doRequest(h, newRequest(http.MethodPut, target, "", copyHeaders))
	requireStatus(t, w, 404)
	if w.Header().Get("x-amz-delete-marker") != "true" ||
		w.Header().Get("x-amz-version-id") != marker.VersionId {
		t.Fatal(w.Header())
	}
}

func TestRelativePathKeys(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	mustCreateBucket(t, b, "relative")
	for _, tc := range []struct {
		path   string
		status int
	}{{"a/b/../../file", 200}, {"a/../../file", 400}, {"../a/file", 400}} {
		target := "http://example.test/relative/" + tc.path
		w := doRequest(h, newRequest(http.MethodPut, target, "body", nil))
		requireStatus(t, w, tc.status)
		w = doRequest(h, newRequest(http.MethodGet, target, "", nil))
		requireStatus(t, w, tc.status)
		if tc.status == 400 && w.Body.Len() != 0 {
			t.Fatal(w.Body)
		}
	}
}

func TestCopyExpiresMetadata(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	mustCreateBucket(t, b, "expires")
	const base = "http://example.test/expires/"
	requireStatus(
		t,
		doRequest(
			h,
			newRequest(
				http.MethodPut,
				base+"source",
				"data",
				map[string]string{"Expires": "not-a-date"},
			),
		),
		200,
	)
	requireStatus(
		t,
		doRequest(
			h,
			newRequest(
				http.MethodPut,
				base+"copy",
				"",
				map[string]string{"x-amz-copy-source": "/expires/source"},
			),
		),
		200,
	)
	w := doRequest(h, newRequest(http.MethodHead, base+"copy", "", nil))
	requireStatus(t, w, 200)
	if got := w.Header().Get("Expires"); got != "not-a-date" {
		t.Fatalf("copied Expires header = %q", got)
	}
}
