package handler

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/yashikota/minis3/internal/backend"
)

func TestAccessPointLifetime(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	if err := b.CreateGeneralBucket(
		"point-bucket",
		backend.CreateBucketOptions{Owner: "test"},
	); err != nil {
		t.Fatal(err)
	}
	control := func(method, caller string, status int) {
		t.Helper()
		r := newRequest(
			method,
			accessPointPath+"reports",
			"<CreateAccessPointRequest><Bucket>point-bucket</Bucket></CreateAccessPointRequest>",
			map[string]string{
				"x-amz-account-id": backend.DefaultAccountID,
				"Authorization":    "AWS4-HMAC-SHA256 Credential=" + caller + "/20260201/us-east-1/s3/aws4_request",
			},
		)
		w := httptest.NewRecorder()
		h.handleAccessPoint(w, r, "reports")
		requireStatus(t, w, status)
	}
	control("PUT", "other", 403)
	control("PUT", "test", 200)
	control("GET", "test", 200)
	p, ok := b.AccessPoint(
		"arn:aws:s3:us-east-1:" + backend.DefaultAccountID + ":accesspoint/reports",
	)
	if !ok || !strings.HasPrefix(p.Alias, "reports-") || !strings.HasSuffix(p.Alias, "-s3alias") {
		t.Fatal(p)
	}
	r := newRequest("GET", "http://example.test/"+p.Alias+"/file", "", nil)
	w := httptest.NewRecorder()
	if _, ok := h.accessPointPath(w, r); ok {
		t.Fatal("accepted an anonymous access point request")
	}
	requireStatus(t, w, 403)
	r.Header.Set(
		"Authorization",
		"AWS4-HMAC-SHA256 Credential=test/20260201/us-east-1/s3/aws4_request",
	)
	if path, ok := h.accessPointPath(
		httptest.NewRecorder(),
		r,
	); !ok ||
		path != "/point-bucket/file" {
		t.Fatal(path)
	}
	if err := b.DeleteBucket("point-bucket"); err != backend.ErrAccessPointsAttached {
		t.Fatal(err)
	}
	control("DELETE", "test", 204)
	control("GET", "test", 404)
	if err := b.DeleteBucket("point-bucket"); err != nil {
		t.Fatal(err)
	}
}

func TestLambdaLoggingLifecycle(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	const account = backend.DefaultAccountID
	const arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
	if _, err := b.CreateRole(
		account,
		"writer",
		"/",
		`{"Statement":[{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}]}`,
		3600,
	); err != nil {
		t.Fatal(err)
	}
	if err := b.SetRoleAttachment(account, "writer", arn, true); err != nil {
		t.Fatal(err)
	}
	if err := b.DeleteRole(account, "writer"); err != backend.ErrRoleConflict {
		t.Fatal(err)
	}
	if err := b.SetRoleAttachment(account, "writer", arn, false); err != nil {
		t.Fatal(err)
	}
	if err := b.DeleteRole(account, "writer"); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		op     string
		status int
	}{{"CreateLogGroup", 200}, {"CreateLogGroup", 400}, {"DeleteLogGroup", 200}, {"DeleteLogGroup", 400}} {
		r := newRequest("POST", "/", `{"logGroupName":"/aws/lambda/writer"}`, nil)
		w := httptest.NewRecorder()
		h.handleLogGroup(w, withCallerAccessKey(r, "test"), tc.op)
		requireStatus(t, w, tc.status)
	}
}

func TestResourceTagsMergeAndDelete(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	if err := b.CreateGeneralBucket(
		"tagged",
		backend.CreateBucketOptions{Owner: "test", Tags: map[string]string{"one": "1"}},
	); err != nil {
		t.Fatal(err)
	}
	call := func(method, body string, status int) string {
		t.Helper()
		r := newRequest(
			method,
			"/?tagKeys=one",
			body,
			map[string]string{"x-amz-account-id": backend.DefaultAccountID},
		)
		w := httptest.NewRecorder()
		h.handleResourceTags(w, withCallerAccessKey(r, "test"), "tagged")
		requireStatus(t, w, status)
		return w.Body.String()
	}
	call(
		"POST",
		"<TagResourceRequest><Tags><Tag><Key>two</Key><Value>2</Value></Tag></Tags></TagResourceRequest>",
		204,
	)
	if v := call(
		"GET",
		"",
		200,
	); !strings.Contains(v, "<Key>one</Key>") ||
		!strings.Contains(v, "<Key>two</Key>") {
		t.Fatal(v)
	}
	call("DELETE", "", 204)
	if v := call(
		"GET",
		"",
		200,
	); strings.Contains(v, "<Key>one</Key>") ||
		!strings.Contains(v, "<Key>two</Key>") {
		t.Fatal(v)
	}
}
