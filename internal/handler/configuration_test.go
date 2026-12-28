package handler

import (
	"encoding/xml"
	"fmt"
	"strings"
	"testing"
)

func TestConfigurationLifecycle(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	mustCreateBucket(t, b, "cfg-bucket")
	mustCreateBucket(t, b, "other-bucket")
	call := func(method, query, body string, want int, code string) string {
		t.Helper()
		w := doRequest(h, newRequest(method, "http://example.test/"+query, body, nil))
		requireStatus(t, w, want)
		if code != "" {
			requireS3ErrorCode(t, w, code)
		}
		return w.Body.String()
	}
	const path = "cfg-bucket?metrics&id=a"
	const metrics = "<MetricsConfiguration><Id>a</Id><Filter><Prefix>one/</Prefix></Filter></MetricsConfiguration>"
	call("PUT", path, metrics, 204, "")
	call("PUT", path, strings.Replace(metrics, "a</Id>", "x</Id>", 1), 400, "MalformedXML")
	call("GET", "other-bucket?metrics&id=a", "", 404, "NoSuchConfiguration")
	call("GET", "cfg-bucket?analytics&id=a", "", 404, "NoSuchConfiguration")
	if got := call("GET", path, "", 200, ""); !strings.Contains(got, "one/") {
		t.Fatal(got)
	}
	call("PUT", path, "<MetricsConfiguration><Id>a</Id></MetricsConfiguration>", 204, "")
	if got := call(
		"GET",
		"cfg-bucket?metrics",
		"",
		200,
		"",
	); !strings.Contains(got, "<Id>a</Id>") ||
		strings.Contains(got, "one/") {
		t.Fatal(got)
	}
	call("GET", "cfg-bucket?metrics&continuation-token=abc", "", 400, "MalformedContinuationToken")
	call("DELETE", "cfg-bucket?inventory&id=a&id=b", "", 400, "InvalidConfigurationId")
	call("DELETE", "cfg-bucket?metrics&id=absent&id=b", "", 404, "NoSuchConfiguration")
	call("DELETE", path, "", 204, "")
	call("DELETE", path, "", 404, "NoSuchConfiguration")
	call("DELETE", "cfg-bucket?metrics", "", 400, "InvalidConfigurationId")
	call("GET", "missing?metrics", "", 404, "NoSuchBucket")
	call("GET", "cfg-bucket?accelerate", "", 200, "")
	call(
		"PUT",
		"cfg-bucket?accelerate",
		"<AccelerateConfiguration><Status>Enabled</Status></AccelerateConfiguration>",
		200,
		"",
	)
	call("DELETE", "cfg-bucket?accelerate", "", 405, "MethodNotAllowed")
	if got := call("GET", "cfg-bucket?accelerate", "", 200, ""); !strings.Contains(got, "Enabled") {
		t.Fatal(got)
	}
}

func TestConfigurationPagination(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	mustCreateBucket(t, b, "cfg-bucket")
	for i := 100; i >= 0; i-- {
		id := fmt.Sprintf("p%03d", i)
		if err := b.SetConfiguration(
			"cfg-bucket",
			"metrics",
			id,
			"<MetricsConfiguration><Id>"+id+"</Id></MetricsConfiguration>",
		); err != nil {
			t.Fatal(err)
		}
	}
	type page struct {
		Truncated bool     `xml:"IsTruncated"`
		Next      string   `xml:"NextContinuationToken"`
		IDs       []string `xml:"MetricsConfiguration>Id"`
	}
	read := func(token string) page {
		t.Helper()
		w := doRequest(
			h,
			newRequest(
				"GET",
				"http://example.test/cfg-bucket?metrics&continuation-token="+token,
				"",
				nil,
			),
		)
		requireStatus(t, w, 200)
		var p page
		if err := xml.Unmarshal(w.Body.Bytes(), &p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	p := read("")
	if !p.Truncated || p.Next == "" || len(p.IDs) != 100 || p.IDs[0] != "p000" {
		t.Fatal(p)
	}
	mustCreateBucket(t, b, "other-bucket")
	w := doRequest(
		h,
		newRequest(
			"GET",
			"http://example.test/other-bucket?metrics&continuation-token="+p.Next,
			"",
			nil,
		),
	)
	requireStatus(t, w, 400)
	requireS3ErrorCode(t, w, "MalformedContinuationToken")
	if err := b.SetConfiguration("cfg-bucket", "metrics", "p099", ""); err != nil {
		t.Fatal(err)
	}
	if p = read(p.Next); p.Truncated || p.Next != "" || len(p.IDs) != 1 || p.IDs[0] != "p100" {
		t.Fatal(p)
	}
}

func TestConfigurationValidation(t *testing.T) {
	t.Parallel()
	const inventory = "<IsEnabled>true</IsEnabled><IncludedObjectVersions>All</IncludedObjectVersions><Schedule><Frequency>Weekly</Frequency></Schedule><Destination><S3BucketDestination><Format>CSV</Format><Bucket>arn:aws:s3:::dest-bucket</Bucket></S3BucketDestination></Destination>"
	const tier = "<Status>Enabled</Status><Tiering><Days>90</Days><AccessTier>ARCHIVE_ACCESS</AccessTier></Tiering>"
	for _, tc := range []struct{ kind, fields, code string }{
		{"metrics", "<Filter><And><Prefix>a</Prefix></And></Filter>", "MalformedXML"},
		{"metrics", "<Filter><And><Prefix>a</Prefix><Tag><Key>k</Key><Value>v</Value></Tag></And></Filter>", ""},
		{"analytics", "<StorageClassAnalysis/>", ""},
		{"analytics", "", "MissingStorageClassAnalysis"},
		{"analytics", "<Filter><Prefix/></Filter><StorageClassAnalysis/>", "InvalidPrefix"},
		{"intelligent-tiering", tier, ""},
		{"intelligent-tiering", strings.Replace(tier, "90", "89", 1), "InvalidAccessTier"},
		{"inventory", inventory, ""},
		{"inventory", strings.Replace(inventory, "CSV", "Other", 1), "MalformedXML"},
		{"inventory", strings.Replace(inventory, "arn:aws:s3:::", "", 1), "InvalidS3DestinationBucket"},
	} {
		h, b := newTestHandler(t)
		mustCreateBucket(t, b, "cfg-bucket")
		path := "http://example.test/cfg-bucket?" + tc.kind + "&id=example"
		c, _ := configurationFor(newRequest("GET", path, "", nil).URL.Query())
		body := "<" + c.root + "><Id>example</Id>" + tc.fields + "</" + c.root + ">"
		w := doRequest(h, newRequest("PUT", path, body, nil))
		if tc.code == "" {
			requireStatus(t, w, 204)
		} else {
			requireStatus(t, w, 400)
			requireS3ErrorCode(t, w, tc.code)
		}
	}
}

func TestBucketSettings(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	mustCreateBucket(t, b, "cfg-bucket")
	call := func(method, query, body string, want int) string {
		t.Helper()
		w := doRequest(h, newRequest(method, "http://example.test/cfg-bucket"+query, body, nil))
		requireStatus(t, w, want)
		return w.Body.String()
	}
	const storage = "?default-storage-class"
	const class = "<DefaultStorageClassConfiguration><DefaultStorageClass>INTELLIGENT_TIERING</DefaultStorageClass></DefaultStorageClassConfiguration>"
	if !strings.Contains(call("GET", storage, "", 200), ">STANDARD<") {
		t.Fatal("expected STANDARD by default")
	}
	call("PUT", "/before", "v", 200)
	call("PUT", storage, class, 200)
	call("PUT", storage, strings.Replace(class, "INTELLIGENT_TIERING", "STANDARD_IA", 1), 400)
	call("PUT", storage, "<DefaultStorageClassConfiguration/>", 400)
	call("PUT", "/after", "v", 200)
	for key, want := range map[string]string{"before": "", "after": "INTELLIGENT_TIERING"} {
		w := doRequest(h, newRequest("HEAD", "http://example.test/cfg-bucket/"+key, "", nil))
		requireStatus(t, w, 200)
		if got := w.Header().Get("x-amz-storage-class"); got != want {
			t.Errorf("%s class=%s, want %s", key, got, want)
		}
	}
	const abac = "<AbacStatus><Status>Enabled</Status></AbacStatus>"
	const tag = "<Tagging><TagSet><Tag><Key>k</Key><Value>v</Value></Tag></TagSet></Tagging>"
	call("PUT", "?tagging", tag, 204)
	call("PUT", "?abac", abac, 200)
	call("PUT", "?abac", "<AbacStatus/>", 400)
	call("PUT", "?tagging", tag, 400)
	call("DELETE", "?tagging", "", 400)
	if !strings.Contains(call("GET", "?tagging", "", 200), "<Key>k</Key>") {
		t.Fatal("tags lost")
	}
	call("PUT", "?abac", strings.Replace(abac, "Enabled", "Disabled", 1), 200)
	call("DELETE", "?tagging", "", 204)
}

func TestBucketNotificationConfiguration(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	mustCreateBucket(t, b, "cfg-bucket")
	const path = "http://example.test/cfg-bucket?notification"
	const rule = `<QueueConfiguration><Id>q1</Id><Queue>arn:aws:sqs:us-east-1:123456789012:incoming</Queue><Event>s3:ObjectCreated:*</Event><Filter><S3Key><FilterRule><Name>prefix</Name><Value>images/</Value></FilterRule></S3Key></Filter></QueueConfiguration>`
	put := func(body string, skip bool, code string) {
		t.Helper()
		req := newRequest(
			"PUT",
			path,
			"<NotificationConfiguration>"+body+"</NotificationConfiguration>",
			nil,
		)
		if skip {
			req.Header.Set("x-amz-skip-destination-validation", "true")
		}
		w := doRequest(h, req)
		if code != "" {
			requireStatus(t, w, 400)
			requireS3ErrorCode(t, w, code)
		} else {
			requireStatus(t, w, 200)
		}
	}
	read := func() string {
		t.Helper()
		w := doRequest(h, newRequest("GET", path, "", nil))
		requireStatus(t, w, 200)
		return w.Body.String()
	}
	put(rule, false, "InvalidArgument")
	put(rule, true, "")
	put(rule+rule, true, "InvalidArgument")
	put(strings.Replace(rule, "prefix", "bad", 1), true, "InvalidArgument")
	put(strings.Replace(rule, "s3:ObjectCreated:*", "s3:Missing", 1), true, "InvalidArgument")
	put(strings.Replace(rule, "<Event>s3:ObjectCreated:*</Event>", "", 1), true, "MalformedXML")
	nested := strings.NewReplacer("q1", "q2", "images/", "images/new/", ":*", ":Put").Replace(rule)
	put(rule+nested, true, "InvalidArgument")
	if got := read(); !strings.Contains(got, strings.Replace(rule, "prefix", "Prefix", 1)) {
		t.Fatal(got)
	}
	put(rule+strings.Replace(nested, "images/new/", "videos/", 1), true, "")
	put("<EventBridgeConfiguration/>", false, "")
	if got := read(); strings.Contains(got, "Queue") ||
		!strings.Contains(got, "EventBridgeConfiguration") {
		t.Fatal(got)
	}
	put("", false, "")
	if got := read(); strings.Contains(got, "EventBridge") {
		t.Fatal(got)
	}
}

func TestReplicationConfiguration(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	mustCreateBucket(t, b, "source")
	mustCreateBucket(t, b, "destination")
	const path = "http://example.test/source?replication"
	const body = `<ReplicationConfiguration><Role>arn:aws:iam::123456789012:role/replicate</Role><Rule><ID>logs</ID><Priority>1</Priority><Filter><Prefix>logs/</Prefix></Filter><Status>Enabled</Status><DeleteMarkerReplication><Status>Disabled</Status></DeleteMarkerReplication><Destination><Bucket>arn:aws:s3:::destination</Bucket></Destination></Rule></ReplicationConfiguration>`
	call := func(method, xmlBody string, status int, code string) string {
		t.Helper()
		w := doRequest(h, newRequest(method, path, xmlBody, nil))
		requireStatus(t, w, status)
		if code != "" {
			requireS3ErrorCode(t, w, code)
		}
		return w.Body.String()
	}
	call("GET", "", 404, "ReplicationConfigurationNotFoundError")
	call("PUT", body, 400, "InvalidRequest")
	for _, name := range []string{"source", "destination"} {
		w := doRequest(
			h,
			newRequest(
				"PUT",
				"http://example.test/"+name+"?versioning",
				"<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>",
				nil,
			),
		)
		requireStatus(t, w, 200)
	}
	call("PUT", body, 200, "")
	call("PUT", strings.Replace(body, "Enabled", "Paused", 1), 400, "MalformedXML")
	call("PUT", strings.Replace(body, "<Priority>1</Priority>", "", 1), 400, "InvalidRequest")
	call("PUT", strings.Replace(body, "destination", "missing", 1), 400, "InvalidRequest")
	call(
		"PUT",
		strings.Replace(body, "arn:aws:iam::123456789012:role/", "", 1),
		400,
		"InvalidArgument",
	)
	if got := call("GET", "", 200, ""); !strings.Contains(got, "<Prefix>logs/</Prefix>") {
		t.Fatal(got)
	}
	call("DELETE", "", 204, "")
	call("DELETE", "", 204, "")
	call("GET", "", 404, "ReplicationConfigurationNotFoundError")
}

func TestBucketSettingDocuments(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	mustCreateBucket(t, b, "doc-bucket")
	for _, body := range []string{"<Payer>Requester</Payer><Payer>BucketOwner</Payer>", "<Payer>Requester</Payer><Other/>"} {
		w := doRequest(
			h,
			newRequest(
				"PUT",
				"http://example.test/doc-bucket?requestPayment",
				"<RequestPaymentConfiguration>"+body+"</RequestPaymentConfiguration>",
				nil,
			),
		)
		requireStatus(t, w, 400)
		requireS3ErrorCode(t, w, "MalformedXML")
	}
	const path = "http://example.test/doc-bucket?default-storage-class"
	const doc = "<StorageClassConfiguration><DefaultStorageClass>STANDARD</DefaultStorageClass></StorageClassConfiguration>"
	requireStatus(t, doRequest(h, newRequest("PUT", path, doc, nil)), 200)
	w := doRequest(h, newRequest("PUT", path, strings.Replace(doc, "STANDARD", "GLACIER", 1), nil))
	requireS3ErrorCode(t, w, "InvalidArgument")
	if !strings.Contains(w.Body.String(), "<ArgumentValue>GLACIER</ArgumentValue>") {
		t.Fatal(w.Body.String())
	}
}
