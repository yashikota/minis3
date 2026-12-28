package handler

import (
	"net/http"
	"strings"
	"testing"

	"github.com/yashikota/minis3/internal/backend"
)

func TestRegionalBucketREST(t *testing.T) {
	t.Parallel()
	h, _ := newTestHandler(t)
	request := func(method, path, body string, status int, want ...string) http.Header {
		t.Helper()
		w := doRequest(
			h,
			newRequest(
				method,
				"http://example.test/"+path,
				body,
				map[string]string{"Authorization": authHeader("test")},
			),
		)
		requireStatus(t, w, status)
		for _, part := range want {
			if !strings.Contains(w.Body.String(), part) {
				t.Fatalf("%s: missing %q in %s", path, part, w.Body.String())
			}
		}
		return w.Header()
	}
	request(
		"GET",
		"?Action=GetCallerIdentity",
		"",
		200,
		"<Account>"+backend.DefaultAccountID+"</Account>",
		"arn:aws:iam::"+backend.DefaultAccountID+":root",
	)
	const name = "regional-test"
	const config = "<CreateBucketConfiguration><LocationConstraint>us-west-2</LocationConstraint><Tags><Tag><Key>team</Key><Value>red</Value></Tag></Tags></CreateBucketConfiguration>"
	request("PUT", name, strings.Replace(config, "team", "aws:team", 1), 400, "InvalidTag")
	request("HEAD", name, "", 404)
	request("PUT", name, config, 200)
	head := request("HEAD", name, "", 200)
	if head.Get("x-amz-bucket-region") != "us-west-2" ||
		head.Get("x-amz-bucket-arn") != "arn:aws:s3:::"+name {
		t.Fatal(head)
	}
	request(
		"PUT",
		name,
		config,
		409,
		"BucketAlreadyOwnedByYou",
		"<BucketName>"+name+"</BucketName>",
	)
	request("GET", name+"?tagging", "", 200, "<Key>team</Key><Value>red</Value>")
	request(
		"GET",
		"?prefix=regional",
		"",
		200,
		"<BucketRegion>us-west-2</BucketRegion>",
		"<BucketArn>arn:aws:s3:::"+name+"</BucketArn>",
	)
	request(
		"GET",
		"?max-buckets=0",
		"",
		400,
		"<ArgumentName>max-buckets</ArgumentName>",
		"<ArgumentValue>0</ArgumentValue>",
	)
	request("GET", name+"?list-type=2&continuation-token=garbage", "", 400, "InvalidArgument")
	request("GET", name+"?versions&version-id-marker=x", "", 400, "without a key marker")
	request(
		"GET",
		name+"?encoding-type=other",
		"",
		400,
		"<ArgumentName>encoding-type</ArgumentName>",
	)
	header := request("GET", name+"/nonexistent", "", 404, "<Key>nonexistent</Key>")
	if header.Get("Content-Type") != "application/xml" {
		t.Fatal(header)
	}
	request(
		"PUT",
		name+"/"+strings.Repeat("a", 1025),
		"",
		400,
		"KeyTooLongError",
		"<Size>1025</Size>",
	)
}

func TestBucketConfigurationValidation(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	mustCreateBucket(t, b, "settings")
	for _, tc := range []struct{ sub, body, code string }{
		{"cors", "<CORSConfiguration/>", "MalformedXML"},
		{"cors", "<CORSConfiguration><CORSRule><AllowedMethod>PATCH</AllowedMethod><AllowedOrigin>*</AllowedOrigin></CORSRule></CORSConfiguration>", "InvalidRequest"},
		{"lifecycle", "<LifecycleConfiguration><Rule><Filter/><Status>Enabled</Status></Rule></LifecycleConfiguration>", "InvalidRequest"},
		{"lifecycle", "<LifecycleConfiguration><Rule><Filter/><Status>Enabled</Status><Expiration><Days>0</Days></Expiration></Rule></LifecycleConfiguration>", "InvalidArgument"},
	} {
		w := doRequest(h, newRequest("PUT", "http://example.test/settings?"+tc.sub, tc.body, nil))
		requireStatus(t, w, 400)
		requireS3ErrorCode(t, w, tc.code)
	}
	const path = "http://example.test/settings?lifecycle"
	const body = "<LifecycleConfiguration><Rule><Filter/><Status>Enabled</Status><Expiration><Days>1</Days></Expiration></Rule></LifecycleConfiguration>"
	for _, mode := range []string{"all_storage_classes_128K", "varies_by_storage_class"} {
		w := doRequest(
			h,
			newRequest("PUT", path, body, map[string]string{transitionSizeHeader: mode}),
		)
		requireStatus(t, w, 200)
		bad := doRequest(
			h,
			newRequest("PUT", path, body, map[string]string{transitionSizeHeader: "bogus"}),
		)
		requireStatus(t, bad, 400)
		get := doRequest(h, newRequest("GET", path, "", nil))
		if get.Header().Get(transitionSizeHeader) != mode {
			t.Fatal(get.Header())
		}
	}
}

func allowSSECForTest(t *testing.T, b *backend.Backend, bucket string) {
	t.Helper()
	rule := defaultEncryptionRule()
	rule.BlockedEncryptionTypes.Types = []string{"NONE"}
	if err := b.PutBucketEncryption(
		bucket,
		&backend.ServerSideEncryptionConfiguration{Rules: []backend.ServerSideEncryptionRule{rule}},
	); err != nil {
		t.Fatal(err)
	}
}

func TestBucketEncryptionPolicy(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	mustCreateBucket(t, b, "customer-key")
	const url = "http://example.test/customer-key?encryption"
	for _, value := range []string{"SSE-C", "NONE", "bogus"} {
		body := "<ServerSideEncryptionConfiguration><Rule><BlockedEncryptionTypes><EncryptionType>" + value + "</EncryptionType></BlockedEncryptionTypes></Rule></ServerSideEncryptionConfiguration>"
		w := doRequest(h, newRequest("PUT", url, body, nil))
		if value == "bogus" {
			requireStatus(t, w, 400)
			requireS3ErrorCode(t, w, "MalformedXML")
			value = "NONE"
		} else {
			requireStatus(t, w, 200)
		}
		get := doRequest(h, newRequest("GET", url, "", nil))
		if !strings.Contains(get.Body.String(), "<EncryptionType>"+value+"</EncryptionType>") {
			t.Fatal(get.Body.String())
		}
	}
	requireStatus(t, doRequest(h, newRequest("DELETE", url, "", nil)), 204)
	w := doRequest(
		h,
		newRequest("PUT", "http://example.test/customer-key/key", "data", map[string]string{
			"x-amz-server-side-encryption-customer-algorithm": "AES256",
			"x-amz-server-side-encryption-customer-key":       "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
			"x-amz-server-side-encryption-customer-key-MD5":   "cLyPS3KoaSFGi/joRB3OUQ==",
		}),
	)
	requireStatus(t, w, 403)
	requireS3ErrorCode(t, w, "AccessDenied")
}

func TestWebsiteRulesAndObjectTags(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	mustCreateBucket(t, b, "site")
	mustPutObject(t, b, "site", "key", "data")
	for _, tc := range []struct {
		path, body string
		status     int
	}{
		{"site?website", "<WebsiteConfiguration><IndexDocument><Suffix>index.html</Suffix></IndexDocument></WebsiteConfiguration>", 200},
		{"site?website", "<WebsiteConfiguration><IndexDocument><Suffix>dir/index.html</Suffix></IndexDocument></WebsiteConfiguration>", 400},
		{"site?website", "<WebsiteConfiguration><IndexDocument><Suffix>index.html</Suffix><Unknown/></IndexDocument></WebsiteConfiguration>", 400},
		{"site?website", "<WebsiteConfiguration><IndexDocument><Suffix>index.html</Suffix></IndexDocument><RoutingRules><RoutingRule><Redirect><HttpRedirectCode>200</HttpRedirectCode></Redirect></RoutingRule></RoutingRules></WebsiteConfiguration>", 400},
		{"site/key?tagging", "<Tagging><TagSet><Tag><Key>x</Key><Value>1</Value></Tag><Tag><Key>x</Key><Value>2</Value></Tag></TagSet></Tagging>", 400},
		{"site/key?tagging", "<Tagging><TagSet><Tag><Key>x</Key><Value></Value></Tag></TagSet></Tagging>", 200},
	} {
		w := doRequest(h, newRequest("PUT", "http://example.test/"+tc.path, tc.body, nil))
		requireStatus(t, w, tc.status)
	}
	response := doRequest(h, newRequest("GET", "http://example.test/site?website", "", nil))
	requireStatus(t, response, 200)
	if strings.Contains(response.Body.String(), "RoutingRules") {
		t.Fatalf("empty list emitted: %s", response.Body.String())
	}
	saved, err := b.GetBucketWebsite("site")
	if err != nil || saved.IndexDocument.Suffix != "index.html" {
		t.Fatalf("invalid update changed website configuration: %v %v", saved, err)
	}
}

func TestEnforcedObjectACLAccess(t *testing.T) {
	t.Parallel()
	h, _ := newTestHandler(t)
	req := func(method, path, user, acl string, status int, code string) {
		t.Helper()
		w := doRequest(
			h,
			newRequest(
				method,
				"http://example.test/acl-default"+path,
				"",
				map[string]string{"Authorization": authHeader(user), "x-amz-acl": acl},
			),
		)
		requireStatus(t, w, status)
		if code != "" {
			requireS3ErrorCode(t, w, code)
		}
	}
	req("PUT", "", "test", "public-read", 400, "InvalidBucketAclWithObjectOwnership")
	req("HEAD", "", "test", "", 404, "")
	req("PUT", "", "test", "", 200, "")
	for _, acl := range []string{"", "private", "bucket-owner-read", "bucket-owner-full-control"} {
		req("PUT", "/key", "test", acl, 200, "")
	}
	req("PUT", "/key?acl", "test", "public-read", 403, "AccessDenied")
	req("GET", "/key?acl", "test", "", 200, "")
	req("GET", "/key?acl", "other", "", 403, "AccessDenied")
	req("PUT", "/key?acl", "test", "private", 400, "AccessControlListNotSupported")
}

func TestGetUploadPartLifecycle(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	const name = "get-part"
	if err := b.CreateBucket(name); err != nil {
		t.Fatal(err)
	}
	u, err := b.CreateMultipartUpload(
		name,
		"key",
		backend.CreateMultipartUploadOptions{ChecksumAlgorithm: "CRC32"},
	)
	if err != nil {
		t.Fatal(err)
	}
	read := func(key, span string, status int, state, body string) {
		t.Helper()
		w := doRequest(
			h,
			newRequest(
				"GET",
				"http://example.test/"+name+"/"+key+"?part&partNumber=1&uploadId="+u.UploadId,
				"",
				map[string]string{"Range": span, "x-amz-checksum-mode": "ENABLED"},
			),
		)
		requireStatus(t, w, status)
		if status >= 400 {
			requireS3ErrorCode(t, w, body)
			return
		}
		if w.Header().Get("x-amz-multipart-upload-status") != state || w.Body.String() != body ||
			(w.Header().Get("x-amz-checksum-crc32") != "") != (body == "hello") {
			t.Fatalf("headers=%v body=%s", w.Header(), w.Body.String())
		}
	}
	read("key", "", 404, "", "NoSuchPart")
	p, err := b.UploadPart(name, "key", u.UploadId, 1, []byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	read("other", "", 404, "", "NoSuchUpload")
	read("key", "bytes=5-", 416, "", "InvalidRange")
	read("key", "bytes=0-2,4-", 400, "", "InvalidArgument")
	read("key", "bytes=2-", 206, "IN_PROGRESS", "llo")
	read("key", "", 200, "IN_PROGRESS", "hello")
	if _, err := b.CompleteMultipartUpload(
		name,
		"key",
		u.UploadId,
		[]backend.CompletePart{{PartNumber: 1, ETag: p.ETag}},
	); err != nil {
		t.Fatal(err)
	}
	read("key", "bytes=-9", 206, "COMPLETED", "hello")
}

func TestPublicACLRejectedBeforeObjectWrite(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	const bucket = "block-acls"
	mustCreateBucket(t, b, "acl-source")
	b.SetBucketOwner("acl-source", "test")
	mustPutObject(t, b, "acl-source", "source", "data")
	if err := b.CreateGeneralBucket(
		bucket,
		backend.CreateBucketOptions{Owner: "test", Ownership: backend.ObjectOwnershipObjectWriter},
	); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ method, path, source string }{
		{"PUT", "put", ""}, {"PUT", "copy", "/acl-source/source"}, {"POST", "multi?uploads", ""},
	} {
		w := doRequest(
			h,
			newRequest(
				tc.method,
				"http://example.test/"+bucket+"/"+tc.path,
				"",
				map[string]string{
					"x-amz-acl":         "public-read",
					"Authorization":     authHeader("test"),
					"x-amz-copy-source": tc.source,
				},
			),
		)
		requireStatus(t, w, 403)
		requireS3ErrorCode(t, w, "AccessDenied")
		if !strings.Contains(w.Body.String(), blockedPublicACL) {
			t.Fatal(w.Body.String())
		}
	}
	for _, suffix := range []string{"?uploads", "?list-type=2"} {
		w := doRequest(
			h,
			newRequest(
				"GET",
				"http://example.test/"+bucket+suffix,
				"",
				map[string]string{"Authorization": authHeader("test")},
			),
		)
		requireStatus(t, w, 200)
		if strings.Contains(w.Body.String(), "<Key>") {
			t.Fatalf("failed request published data: %s", w.Body.String())
		}
	}
}

func TestLifecycleScheduleValidation(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	mustCreateBucket(t, b, "schedule")
	transition := func(class, when string) string {
		return "<Transition>" + when + "<StorageClass>" + class + "</StorageClass></Transition>"
	}
	ia := transition("STANDARD_IA", "<Days>30</Days>")
	cold := transition("GLACIER", "<Days>60</Days>")
	for _, tc := range []struct {
		rules  string
		status int
		detail string
	}{
		{cold + ia, 200, ""},
		{ia + ia, 400, "must be different"},
		{ia + transition("GLACIER", "<Date>2099-01-01T00:00:00Z</Date>"), 400, "mixed"},
		{ia + transition("GLACIER", "<Days>59</Days>"), 400, "30 days more"},
		{ia + "<Expiration><Days>30</Days></Expiration>", 400, "must be greater"},
		{cold + "<Expiration><Days>90</Days><Date>2099-01-01T00:00:00Z</Date></Expiration>", 400, "MalformedXML"},
	} {
		body := "<LifecycleConfiguration><Rule><Filter><Prefix>logs/</Prefix></Filter><Status>Enabled</Status>" + tc.rules + "</Rule></LifecycleConfiguration>"
		w := doRequest(h, newRequest("PUT", "http://example.test/schedule?lifecycle", body, nil))
		requireStatus(t, w, tc.status)
		if !strings.Contains(w.Body.String(), tc.detail) {
			t.Fatalf("expected %q: %s", tc.detail, w.Body.String())
		}
	}
}
