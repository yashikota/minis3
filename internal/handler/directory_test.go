package handler

import (
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/yashikota/minis3/internal/backend"
)

const (
	directoryBody = `<CreateBucketConfiguration><Location><Type>AvailabilityZone</Type><Name>usw2-az1</Name></Location><Bucket><DataRedundancy>SingleAvailabilityZone</DataRedundancy><Type>Directory</Type></Bucket></CreateBucketConfiguration>`
	directoryName = "warehouse--usw2-az1--x-s3"
)

func TestDirectoryBucketLifecycle(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	req := func(method, path, body string) *httptest.ResponseRecorder {
		return doRequest(
			h,
			newRequest(
				method,
				"http://example.test/"+path,
				body,
				map[string]string{"Authorization": authHeader("test")},
			),
		)
	}
	requireStatus(t, req("PUT", "regular", ""), 200)
	created := req("PUT", directoryName, directoryBody)
	requireStatus(t, created, 200)
	arn := "arn:aws:s3express:us-west-2:000000000000:bucket/" + directoryName
	if created.Header().Get("x-amz-bucket-arn") != arn {
		t.Fatalf("bad ARN: %v", created.Header())
	}
	requireStatus(t, req("PUT", directoryName, directoryBody), 409)
	head := req("HEAD", directoryName, "")
	requireStatus(t, head, 200)
	if head.Header().Get("x-amz-bucket-location-name") != "usw2-az1" ||
		head.Header().Get("x-amz-bucket-arn") != arn {
		t.Fatalf("head: %v", head.Header())
	}
	regular := req("GET", "", "").Body.String()
	if !strings.Contains(regular, "regular") || strings.Contains(regular, directoryName) {
		t.Fatalf("regular buckets: %s", regular)
	}
	const second = "zulu--usw2-az1--x-s3"
	requireStatus(t, req("PUT", second, directoryBody), 200)
	unbounded := req("GET", "?max-directory-buckets=0", "")
	requireStatus(t, unbounded, 200)
	if !strings.Contains(unbounded.Body.String(), directoryName) ||
		!strings.Contains(unbounded.Body.String(), second) {
		t.Fatal(unbounded.Body.String())
	}
	listing := req("GET", "?max-directory-buckets=1", "")
	requireStatus(t, listing, 200)
	var first struct {
		Buckets           []backend.BucketInfo `xml:"Buckets>Bucket"`
		ContinuationToken string
	}
	if err := xml.Unmarshal(
		listing.Body.Bytes(),
		&first,
	); err != nil || len(first.Buckets) != 1 || first.Buckets[0].Name != directoryName ||
		first.ContinuationToken == "" {
		t.Fatalf("directory listing: %s", listing.Body.String())
	}
	next := req("GET", "?x-id=ListDirectoryBuckets&continuation-token="+first.ContinuationToken, "")
	if !strings.Contains(next.Body.String(), second) ||
		strings.Contains(next.Body.String(), directoryName) {
		t.Fatalf("page two: %s", next.Body.String())
	}
	for _, suffix := range []string{"max-directory-buckets=1001", "continuation-token=bad", "continuation-token=" + strings.Repeat("x", 1025)} {
		requireStatus(t, req("GET", "?x-id=ListDirectoryBuckets&"+suffix, ""), 400)
	}
	requireStatus(t, req("GET", directoryName+"?versioning", ""), 405)
	requireStatus(t, req("PUT", directoryName+"?acl", ""), 501)
	requireStatus(t, req("GET", directoryName+"?list-type=2&prefix=foo", ""), 400)
	requireStatus(t, req("GET", directoryName+"?list-type=2&delimiter=-", ""), 400)
	upload, err := b.CreateMultipartUpload(
		directoryName,
		"key",
		backend.CreateMultipartUploadOptions{},
	)
	if err != nil {
		t.Fatal(err)
	}
	requireStatus(t, req("DELETE", directoryName, ""), 409)
	if err := b.AbortMultipartUpload(directoryName, "key", upload.UploadId); err != nil {
		t.Fatal(err)
	}
	requireStatus(t, req("DELETE", directoryName, ""), 204)
	requireStatus(t, req("HEAD", directoryName, ""), 404)
}

func TestDirectoryConfiguration(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, body, code string }{
		{directoryName, "", "MissingRequestBodyError"},
		{"bare", directoryBody, "MalformedXML"},
		{"bad.name--usw2-az1--x-s3", directoryBody, "InvalidBucketName"},
		{"bad--usw2-az2--x-s3", directoryBody, "InvalidBucketName"},
		{directoryName, strings.Replace(directoryBody, "usw2-az1", "usw2-az3", 1), "InvalidRequest"},
		{directoryName, strings.Replace(directoryBody, "Directory", "other", 1), "InvalidRequest"},
		{directoryName, strings.Replace(directoryBody, "SingleAvailabilityZone", "other", 1), "InvalidRequest"},
		{directoryName, strings.Replace(directoryBody, "<Location>", "<Location><Unsupported/>", 1), "MalformedXML"},
	} {
		h, b := newTestHandler(t)
		w := doRequest(
			h,
			newRequest(
				"PUT",
				"http://example.test/"+tc.name,
				tc.body,
				map[string]string{"Authorization": authHeader("test")},
			),
		)
		requireStatus(t, w, 400)
		requireS3ErrorCode(t, w, tc.code)
		if _, ok := b.GetBucket(tc.name); ok {
			t.Fatal("invalid bucket created")
		}
	}
}

func TestDirectorySessionScope(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	if err := b.CreateDirectoryBucket(
		directoryName,
		"usw2-az1",
		"us-west-2",
		"test",
		nil,
	); err != nil {
		t.Fatal(err)
	}
	session := func(mode string) *httptest.ResponseRecorder {
		return doRequest(
			h,
			newRequest(
				http.MethodGet,
				"http://example.test/"+directoryName+"?session",
				"",
				map[string]string{
					"Authorization":             authHeader("test"),
					"x-amz-create-session-mode": mode,
				},
			),
		)
	}
	requireStatus(t, session("write"), 400)
	requireStatus(t, session("readwrite"), 200)
	ro := session("readonly")
	requireStatus(t, ro, 200)
	var result struct {
		Credentials struct {
			AccessKeyId, SecretAccessKey, SessionToken string
			Expiration                                 time.Time
		}
	}
	if err := xml.Unmarshal(ro.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	c := result.Credentials
	if c.AccessKeyId == "" || c.SecretAccessKey == "" || c.SessionToken == "" ||
		time.Until(c.Expiration) < 4*time.Minute ||
		time.Until(c.Expiration) > 5*time.Minute {
		t.Fatal("invalid session credentials")
	}
	for _, tc := range []struct {
		method, path, token string
		ok                  bool
	}{
		{"GET", directoryName + "/key", c.SessionToken, true},
		{"PUT", directoryName + "/key", c.SessionToken, false},
		{"GET", "another/key", c.SessionToken, false},
		{"GET", directoryName + "/key", "invalid", false},
		{"GET", directoryName + "?session", c.SessionToken, false},
	} {
		r := newRequest(
			tc.method,
			"http://example.test/"+tc.path,
			"",
			map[string]string{
				"Authorization":         authHeader(c.AccessKeyId),
				"x-amz-s3session-token": tc.token,
			},
		)
		s, ok := h.prepareDirectorySession(httptest.NewRecorder(), r)
		if ok != tc.ok || ok && s == nil {
			t.Fatalf("session scope %s %s: %v", tc.method, tc.path, ok)
		}
	}
}

func TestDirectoryBucketRestrictions(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	if err := b.CreateDirectoryBucket(
		directoryName,
		"usw2-az1",
		"us-west-2",
		"test",
		nil,
	); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ method, target, header, value, body, code string }{
		{"GET", "/key?versionId=bogus", "", "", "", "InvalidArgument"},
		{"PUT", "/key", "Content-MD5", "kAFQmDzST7DWlj99KOF/cg==", "abc", "NotImplemented"},
		{"POST", "/key?uploads", "x-amz-server-side-encryption-customer-algorithm", "AES256", "", "NotImplemented"},
		{"GET", "?session", "x-amz-server-side-encryption", "aws:kms", "", "InvalidRequest"},
		{"PUT", "?lifecycle", "", "", `<LifecycleConfiguration><Rule><Transition/></Rule></LifecycleConfiguration>`, "NotImplemented"},
		{"PUT", "?lifecycle", "", "", `<LifecycleConfiguration><Rule><Filter><Tag><Key>k</Key></Tag></Filter></Rule></LifecycleConfiguration>`, "NotImplemented"},
		{"PUT", "?lifecycle", "", "", `<LifecycleConfiguration><Rule><Expiration><Date>2030-01-01</Date></Expiration></Rule></LifecycleConfiguration>`, "NotImplemented"},
		{"PUT", "?lifecycle", "", "", `<LifecycleConfiguration><Rule><Expiration><ExpiredObjectDeleteMarker>true</ExpiredObjectDeleteMarker></Expiration></Rule></LifecycleConfiguration>`, "NotImplemented"},
	} {
		headers := map[string]string{"Authorization": authHeader("test")}
		if tc.header != "" {
			headers[tc.header] = tc.value
		}
		w := doRequest(
			h,
			newRequest(tc.method, "http://example.test/"+directoryName+tc.target, tc.body, headers),
		)
		requireS3ErrorCode(t, w, tc.code)
	}
	missing := doRequest(
		h,
		newRequest(
			http.MethodGet,
			"http://example.test/"+directoryName+"?lifecycle",
			"",
			map[string]string{"Authorization": authHeader("test")},
		),
	)
	requireS3ErrorCode(t, missing, "NoSuchLifecycleConfiguration")
	if !strings.Contains(
		missing.Body.String(),
		"<Message>The bucket lifecycle configuration does not exist</Message>",
	) {
		t.Fatalf("lifecycle error: %s", missing.Body.String())
	}
	zones := doRequest(
		h,
		newRequest(
			http.MethodGet,
			"http://example.test/?Action=DescribeAvailabilityZones",
			"",
			map[string]string{"Authorization": authHeader("test")},
		),
	)
	requireStatus(t, zones, 200)
	if !strings.Contains(zones.Body.String(), "<zoneId>use1-az4</zoneId>") ||
		strings.Contains(zones.Body.String(), "usw2-az1") {
		t.Fatalf("zones: %s", zones.Body.String())
	}
	u, err := b.CreateMultipartUpload(directoryName, "key", backend.CreateMultipartUploadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	part, err := b.UploadPart(directoryName, "key", u.UploadId, 2, []byte("part"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = b.CompleteMultipartUpload(
		directoryName,
		"key",
		u.UploadId,
		[]backend.CompletePart{{PartNumber: 2, ETag: part.ETag}},
	); err != backend.ErrInvalidPartOrder {
		t.Fatalf("part numbering: %v", err)
	}
	path := "http://example.test/" + directoryName + "/key?uploadId=" + u.UploadId
	initiated, _ := time.Parse(time.RFC3339, u.Initiated)
	for _, delta := range []time.Duration{time.Hour, 0} {
		w := doRequest(
			h,
			newRequest(
				http.MethodDelete,
				path,
				"",
				map[string]string{
					"Authorization":                 authHeader("test"),
					"x-amz-if-match-initiated-time": initiated.Add(delta).Format(http.TimeFormat),
				},
			),
		)
		if delta != 0 {
			requireStatus(t, w, 412)
		} else {
			requireStatus(t, w, 204)
		}
	}
}

func TestDirectoryMoveAndConditionalDelete(t *testing.T) {
	t.Parallel()
	h, _ := newTestHandler(t)
	req := func(method, path, body string, headers map[string]string, status int) *httptest.ResponseRecorder {
		t.Helper()
		if headers == nil {
			headers = make(map[string]string)
		}
		headers["Authorization"] = authHeader("test")
		w := doRequest(
			h,
			newRequest(method, "http://example.test/"+directoryName+path, body, headers),
		)
		requireStatus(t, w, status)
		return w
	}
	req("PUT", "", directoryBody, nil, 200)
	put := req("PUT", "/old", "hello", nil, 200)
	req(
		"PUT",
		"/new?renameObject",
		"",
		map[string]string{"x-amz-rename-source": "old", "x-amz-rename-source-if-match": "wrong"},
		412,
	)
	rename := map[string]string{
		"x-amz-rename-source": "old",
		"x-amz-client-token":  "token",
		"If-None-Match":       "*",
	}
	req("PUT", "/new?renameObject", "", rename, 200)
	req("PUT", "/new?renameObject", "", rename, 200)
	req("PUT", "/other?renameObject", "", rename, 400)
	req("GET", "/old", "", nil, 404)
	req("DELETE", "/new", "", map[string]string{"x-amz-if-match-size": "6"}, 412)
	got := req("GET", "/new", "", nil, 200)
	if got.Body.String() != "hello" || got.Header().Get("ETag") != put.Header().Get("ETag") ||
		got.Header().Get("x-amz-expiration") != "NotImplemented" {
		t.Fatal(got)
	}
	req("DELETE", "/new", "", map[string]string{"x-amz-if-match-size": "5"}, 204)
	req("DELETE", "/new", "", map[string]string{"If-Match": "*"}, 404)
	req("DELETE", "/new", "", nil, 204)
}
