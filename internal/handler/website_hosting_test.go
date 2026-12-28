package handler

import (
	"testing"

	"github.com/yashikota/minis3/internal/backend"
)

func TestWebsiteReadsUseAnonymousAccess(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	const bucket = "web-bucket"
	if err := b.CreateGeneralBucket(
		bucket,
		backend.CreateBucketOptions{Owner: "test"},
	); err != nil {
		t.Fatal(err)
	}
	const base = "http://localhost/.website/web-bucket/"
	check := func(method, path string, status int, body, location string) {
		t.Helper()
		w := doRequest(
			h,
			newRequest(
				method,
				base+path,
				"",
				map[string]string{"Authorization": "AWS test:signature"},
			),
		)
		requireStatus(t, w, status)
		if w.Body.String() != body || w.Header().Get("Location") != location {
			t.Fatalf("%s: body %q, redirect %q", path, w.Body.String(), w.Header().Get("Location"))
		}
	}
	cfg := &backend.WebsiteConfiguration{
		IndexDocument: &backend.IndexDocument{Suffix: "index.html"},
		ErrorDocument: &backend.ErrorDocument{Key: "error.html"},
	}
	if err := b.PutBucketWebsite(bucket, cfg); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"index.html", "sub/index.html", "error.html", "private"} {
		if _, err := b.PutObject(
			bucket,
			key,
			[]byte(key),
			backend.PutObjectOptions{ContentType: "text/html"},
		); err != nil {
			t.Fatal(err)
		}
	}
	const policy = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::web-bucket/*.html","Condition":{"StringEquals":{"aws:Referer":"https://example.org/"}}}]}`
	if err := b.DeletePublicAccessBlock(bucket); err != nil {
		t.Fatal(err)
	}
	if err := b.PutBucketPolicy(bucket, policy, false); err != nil {
		t.Fatal(err)
	}
	check("HEAD", "", 403, "", "")
	check("HEAD", "nonexistent", 404, "", "")
	if err := b.PutBucketPolicy(
		bucket,
		`{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::web-bucket/*.html"}]}`,
		false,
	); err != nil {
		t.Fatal(err)
	}
	check("GET", "", 200, "index.html", "")
	check("GET", "sub", 302, "", "/sub/")
	check("GET", "sub/", 200, "sub/index.html", "")
	check("GET", "missing", 404, "error.html", "")
	check("GET", "private", 403, "error.html", "")
	check("HEAD", "", 200, "", "")
	requireStatus(t, doRequest(h, newRequest("PUT", base+"other", "", nil)), 405)
}
