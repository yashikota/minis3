package handler

import (
	"encoding/xml"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/yashikota/minis3/internal/backend"
)

func TestAnnotationVersionAndCopy(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	const bucket = "annotation-versions"
	const root = "http://example.test/" + bucket + "/"
	const path = root + "source?annotation&annotationName=summary"
	mustCreateBucket(t, b, bucket)
	if err := b.SetBucketVersioning(
		bucket,
		backend.VersioningEnabled,
		backend.MFADeleteDisabled,
	); err != nil {
		t.Fatal(err)
	}
	mustPutObject(t, b, bucket, "source", "first")
	first, _ := b.GetObject(bucket, "source")
	w := doRequest(
		h,
		newRequest(
			http.MethodPut,
			path,
			"hello",
			map[string]string{
				"x-amz-object-if-match": first.ETag,
				"x-amz-checksum-crc32":  "NhCmhg==",
			},
		),
	)
	requireStatus(t, w, 200)
	if w.Header().Get("x-amz-object-version-id") != first.VersionId ||
		w.Header().Get("x-amz-checksum-type") != "FULL_OBJECT" {
		t.Fatal(w.Header())
	}
	mustPutObject(t, b, bucket, "source", "next")
	w = doRequest(h, newRequest(http.MethodGet, path, "", nil))
	requireS3ErrorCode(t, w, "NoSuchAnnotation")
	old := path + "&versionId=" + url.QueryEscape(first.VersionId)
	w = doRequest(
		h,
		newRequest(http.MethodDelete, old, "", map[string]string{"x-amz-object-if-match": "stale"}),
	)
	requireStatus(t, w, 412)
	w = doRequest(
		h,
		newRequest(http.MethodGet, old, "", map[string]string{"x-amz-checksum-mode": "ENABLED"}),
	)
	requireStatus(t, w, 200)
	if w.Body.String() != "hello" || w.Header().Get("x-amz-checksum-crc32") != "NhCmhg==" {
		t.Fatal(w.Body.String(), w.Header())
	}
	for _, directive := range []string{"COPY", "EXCLUDE"} {
		w = doRequest(
			h,
			newRequest(
				http.MethodPut,
				root+directive,
				"",
				map[string]string{
					"x-amz-copy-source": "/" + bucket + "/source?versionId=" + url.QueryEscape(
						first.VersionId,
					),
					"x-amz-object-annotation-directive": directive,
				},
			),
		)
		requireStatus(t, w, 200)
	}
	w = doRequest(h, newRequest(http.MethodDelete, old, "", nil))
	requireStatus(t, w, 204)
	for key, status := range map[string]int{"COPY": 200, "EXCLUDE": 404} {
		w = doRequest(
			h,
			newRequest(http.MethodGet, root+key+"?annotation&annotationName=summary", "", nil),
		)
		requireStatus(t, w, status)
	}
}

func TestAnnotationPagesAndRefusals(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	const root = "http://example.test/annotation-pages/item?annotation"
	mustCreateBucket(t, b, "annotation-pages")
	mustPutObject(t, b, "annotation-pages", "item", "bytes")
	for _, name := range []string{"a-文", "a-1", "b"} {
		w := doRequest(
			h,
			newRequest(http.MethodPut, root+"&annotationName="+url.QueryEscape(name), "one", nil),
		)
		requireStatus(t, w, 200)
	}
	var token string
	for _, name := range []string{"a-1", "a-文"} {
		w := doRequest(
			h,
			newRequest(
				http.MethodGet,
				root+"&max-annotation-results=1&annotation-prefix=a-&continuation-token="+url.QueryEscape(
					token,
				),
				"",
				nil,
			),
		)
		requireStatus(t, w, 200)
		var out annotationList
		if err := xml.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		if out.AnnotationCount != 1 || len(out.Annotations) != 1 ||
			out.Annotations[0].AnnotationName != name ||
			out.Annotations[0].Size != 3 {
			t.Fatal(out)
		}
		token = out.NextContinuationToken
	}
	if token != "" {
		t.Fatalf("unexpected next token %s", token)
	}
	for _, tc := range []struct{ name, payload, code string }{
		{"", "x", "UserAnnotationNameMustBeSpecified"},
		{"AwS-test", "x", "InvalidAnnotation"},
		{"a½", "x", "InvalidAnnotation"},
		{strings.Repeat("é", 257), "x", "AnnotationNameTooLong"},
		{"b", "", "EntityTooSmall"},
		{"b", strings.Repeat("x", maxAnnotationBytes+1), "EntityTooLarge"},
		{"b", "\xff", "UnsupportedMediaType"},
	} {
		w := doRequest(
			h,
			newRequest(
				http.MethodPut,
				root+"&annotationName="+url.QueryEscape(tc.name),
				tc.payload,
				nil,
			),
		)
		requireS3ErrorCode(t, w, tc.code)
	}
	w := doRequest(h, newRequest(http.MethodGet, root+"&annotationName=b", "", nil))
	if w.Body.String() != "one" {
		t.Fatal("failed replacement modified the stored annotation")
	}
}

func TestCanonicalQuerySortsNamesBeforeValues(t *testing.T) {
	t.Parallel()
	q := url.Values{"annotation-prefix": {"z", "a b"}, "annotation": {""}}
	if got := canonicalQuery(q); got != "annotation=&annotation-prefix=a%20b&annotation-prefix=z" {
		t.Fatal(got)
	}
}
