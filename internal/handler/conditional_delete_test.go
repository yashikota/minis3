package handler

import (
	"encoding/xml"
	"net/http"
	"testing"

	"github.com/yashikota/minis3/internal/backend"
)

func TestConditionalDeleteRejectsInvalidHeadersBeforeMutation(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	const bucket = "conditional-delete"
	const target = "http://example.test/" + bucket + "/key"
	mustCreateBucket(t, b, bucket)
	mustPutObject(t, b, bucket, "key", "content")
	obj, err := b.GetObject(bucket, "key")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		header, value string
		status        int
		code          string
	}{
		{"If-Match", "", 400, "InvalidArgument"},
		{"If-Match", `""`, 400, "InvalidArgument"},
		{"If-Match", "W/" + obj.ETag, 412, "PreconditionFailed"},
		{"If-Match", obj.ETag + ", " + obj.ETag, 412, "PreconditionFailed"},
		{"x-amz-if-match-size", "7", 501, "NotImplemented"},
		{"x-amz-if-match-last-modified-time", obj.LastModified.Format(http.TimeFormat), 501, "NotImplemented"},
		{"x-amz-bypass-governance-retention", "false", 400, "InvalidArgument"},
	} {
		w := doRequest(
			h,
			newRequest(http.MethodDelete, target, "", map[string]string{tc.header: tc.value}),
		)
		requireStatus(t, w, tc.status)
		requireS3ErrorCode(t, w, tc.code)
	}
	for i, status := range []int{204, 404, 204} {
		headers := map[string]string{"If-Match": obj.ETag}
		if i == 2 {
			headers = nil
		}
		w := doRequest(h, newRequest(http.MethodDelete, target, "", headers))
		requireStatus(t, w, status)
	}
}

func TestQuietConditionalDeleteReportsOnlyFailedKeys(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	const bucket = "conditional-batch"
	mustCreateBucket(t, b, bucket)
	mustPutObject(t, b, bucket, "keep", "content")
	mustPutObject(t, b, bucket, "remove", "content")
	body := `<Delete>
        <Object><Key>keep</Key><VersionId>null</VersionId><ETag>*</ETag></Object>
        <Object><Key>missing</Key><ETag>*</ETag></Object>
        <Object><Key>remove</Key><ETag>*</ETag></Object>
        <Quiet>true</Quiet>
    </Delete>`
	w := doRequest(
		h,
		newRequest(http.MethodPost, "http://example.test/"+bucket+"?delete", body, nil),
	)
	requireStatus(t, w, 200)
	var result backend.DeleteResult
	if err := xml.Unmarshal(w.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Deleted) != 0 || len(result.Errors) != 2 {
		t.Fatalf("unexpected quiet result %+v", result)
	}
	want := map[string]string{"keep": "NotImplemented", "missing": "NoSuchKey"}
	for _, failure := range result.Errors {
		if failure.Code != want[failure.Key] {
			t.Fatalf("unexpected error %+v", failure)
		}
		delete(want, failure.Key)
	}
	if _, err := b.GetObject(bucket, "keep"); err != nil {
		t.Fatal(err)
	}
	if _, err := b.GetObject(bucket, "remove"); err == nil {
		t.Fatal("matching object was not removed")
	}
}

func TestDeleteCopiedNullVersion(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	const bucket = "suspended-copies"
	mustCreateBucket(t, b, bucket)
	mustPutObject(t, b, bucket, "source", "content")
	if err := b.SetBucketVersioning(
		bucket,
		backend.VersioningSuspended,
		backend.MFADeleteDisabled,
	); err != nil {
		t.Fatal(err)
	}
	const target = "http://example.test/" + bucket + "/copy"
	w := doRequest(
		h,
		newRequest(
			http.MethodPut,
			target,
			"",
			map[string]string{"x-amz-copy-source": "/" + bucket + "/source"},
		),
	)
	requireStatus(t, w, 200)
	id := w.Header().Get("x-amz-version-id")
	if id != "null" {
		t.Fatalf("expected copied null version, got %q", id)
	}
	w = doRequest(h, newRequest(http.MethodDelete, target+"?versionId="+id, "", nil))
	requireStatus(t, w, 204)
	if w.Header().Get("x-amz-version-id") != id || w.Header().Get("x-amz-delete-marker") != "" {
		t.Fatalf("expected deletion of the copied version, got %+v", w.Header())
	}
}
