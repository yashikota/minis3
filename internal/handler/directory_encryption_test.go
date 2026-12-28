package handler

import (
	"encoding/base64"
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestDirectoryEncryptionAndSessionIsolation(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	const name = "warehouse--use1-az1--x-s3"
	const path = "http://example.test/" + name
	if err := b.CreateDirectoryBucket(name, "use1-az1", "us-east-1", "test", nil); err != nil {
		t.Fatal(err)
	}
	req := func(verb, suffix, body string, headers map[string]string) *httptest.ResponseRecorder {
		t.Helper()
		r := newRequest(verb, path+suffix, body, headers)
		r.Header.Set("Authorization", authHeader("test"))
		return doRequest(h, r)
	}
	scope := h.kmsScope(
		newRequest("PUT", path, "", map[string]string{"Authorization": authHeader("test")}),
	)
	first := b.KMS.Create(scope, "one", "", "")
	second := b.KMS.Create(scope, "two", "", "")
	invalid := b.KMS.Create(scope, "asymmetric", "RSA_2048", "")
	put := func(id string, status int) {
		t.Helper()
		cfg := "<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>aws:kms</SSEAlgorithm><KMSMasterKeyID>" + id + "</KMSMasterKeyID></ApplyServerSideEncryptionByDefault><BucketKeyEnabled>true</BucketKeyEnabled></Rule></ServerSideEncryptionConfiguration>"
		requireStatus(t, req("PUT", "?encryption", cfg, nil), status)
	}
	put(invalid.Arn, 400)
	put(first.KeyId, 200)
	put(second.Arn, 400)
	put(first.Arn, 200)
	w := req("GET", "?session", "", nil)
	requireStatus(t, w, 200)
	if w.Header().Get(encryptionHeader+"-aws-kms-key-id") != first.Arn ||
		w.Header().Get(encryptionHeader+"-bucket-key-enabled") != "true" {
		t.Fatal(w.Header())
	}
	for _, headers := range []map[string]string{
		{encryptionHeader + "-aws-kms-key-id": second.Arn},
		{encryptionHeader + "-bucket-key-enabled": "false"},
		{encryptionHeader + "-context": base64.StdEncoding.EncodeToString([]byte(`{"aws:s3express:arn":"other"}`))},
	} {
		w = req("GET", "?session", "", headers)
		requireStatus(t, w, 400)
		requireS3ErrorCode(t, w, "InvalidRequest")
	}
	w = req("GET", "?session", "", map[string]string{encryptionHeader: "AES256"})
	requireStatus(t, w, 200)
	var result struct {
		Credentials struct{ AccessKeyId, SecretAccessKey, SessionToken string }
	}
	if err := xml.Unmarshal(w.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	c := result.Credentials
	write := func(algorithm string) *httptest.ResponseRecorder {
		r := newRequest(
			"PUT",
			path+"/plain",
			"plain",
			map[string]string{"x-amz-s3session-token": c.SessionToken},
		)
		if algorithm != "" {
			r.Header.Set(encryptionHeader, algorithm)
		}
		date := time.Now().UTC().Format(http.TimeFormat)
		r.Header.Set("Date", date)
		sig := sigV2Signature(c.SecretAccessKey, sigV2StringsToSign(r, date)[0])
		r.Header.Set("Authorization", "AWS "+c.AccessKeyId+":"+sig)
		return doRequest(h, r)
	}
	requireStatus(t, write("aws:kms"), 400)
	w = write("")
	requireStatus(t, w, 200)
	if w.Header().Get(encryptionHeader) != "AES256" ||
		w.Header().Get(encryptionHeader+"-aws-kms-key-id") != "" {
		t.Fatal(w.Header())
	}
	if !strings.Contains(req("GET", "?encryption", "", nil).Body.String(), first.Arn) {
		t.Fatal("session changed default key")
	}
	if err := b.DeleteBucketEncryption(name); err != nil {
		t.Fatal(err)
	}
	put(second.Arn, 400)
	put(first.Arn, 200)
	h.credentialsMu.Lock()
	session := h.directorySessions[c.AccessKeyId]
	session.expires = time.Now().Add(-time.Minute)
	h.directorySessions[c.AccessKeyId] = session
	h.credentialsMu.Unlock()
	requireStatus(t, write(""), 403)
	requireStatus(t, req("GET", "?session", "", nil), 200)
	requireStatus(t, write(""), 403)
}

func TestDirectorySessionPolicy(t *testing.T) {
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
	bucket, _ := b.GetBucket(directoryName)
	doc := `{"Statement":{"Effect":"Deny","Principal":"*","Action":"s3express:CreateSession","Resource":"` + bucket.DirectoryARN + `","Condition":{"StringEquals":{"s3express:SessionMode":"ReadWrite"}}}}`
	if err := b.PutS3BucketPolicy(directoryName, doc, false); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		mode   string
		status int
	}{{"", 403}, {"ReadWrite", 403}, {"readwrite", 403}, {"ReadOnly", 200}, {"readonly", 200}} {
		w := doRequest(
			h,
			newRequest(
				"GET",
				"http://example.test/"+directoryName+"?session",
				"",
				map[string]string{
					"Authorization":             authHeader("test"),
					"x-amz-create-session-mode": tc.mode,
				},
			),
		)
		requireStatus(t, w, tc.status)
	}
}
