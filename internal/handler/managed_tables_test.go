package handler

import (
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/yashikota/minis3/internal/backend"
)

func TestManagedTablesScopeAndCleanup(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	const source = "catalog-source"
	mustCreateBucket(t, b, source)
	b.SetBucketOwner(source, "test")
	config := backend.BucketMetadata{
		Journal:   backend.MetadataTable{Expiration: "DISABLED"},
		Inventory: backend.MetadataTable{Enabled: true},
	}
	if err := b.CreateMetadata(source, config); err != nil {
		t.Fatal(err)
	}
	bucket, _ := b.GetBucket(source)
	m := bucket.Metadata
	if m.TableBucketARN != "arn:aws:s3tables:us-east-1:000000000000:bucket/aws-s3" ||
		m.Namespace != "b_"+source {
		t.Fatalf("destination: %+v", m)
	}
	call := func(caller, method, path string, status int) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		r := newRequest(method, "http://example.test"+path, "", nil)
		h.handleManagedTables(w, withCallerAccessKey(r, caller))
		requireStatus(t, w, status)
		return w
	}
	arn := url.QueryEscape(m.TableBucketARN)
	root := "/tables/" + arn
	journal := root + "/" + m.Namespace + "/journal"
	namespace := "/namespaces/" + arn + "/" + m.Namespace
	call("altroot-access-key", "DELETE", journal, 403)
	call("", "GET", journal+"/encryption", 403)
	call("test", "GET", strings.Replace(journal, "us-east-1", "us-west-2", 1)+"/encryption", 403)
	call("test", "DELETE", journal+"/", 400)
	call("test", "DELETE", namespace, 409)
	call("test", "DELETE", journal+"?versionToken=invalid", 409)
	w := call("test", "GET", journal+"/encryption", 200)
	if !strings.Contains(w.Body.String(), `"sseAlgorithm":"AES256"`) {
		t.Fatal(w.Body.String())
	}
	w = call("test", "GET", "/get-table?tableArn="+url.QueryEscape(m.Journal.ARN), 200)
	if !strings.Contains(w.Body.String(), m.Journal.ARN) {
		t.Fatal(w.Body.String())
	}
	if err := b.DeleteMetadata(source); err != nil {
		t.Fatal(err)
	}
	if err := b.CreateMetadata(source, config); err != nil {
		t.Fatal(err)
	}
	failed, _ := b.GetBucket(source)
	if failed.Metadata.Journal.Failure != "JournalTableAlreadyExists" {
		t.Fatal("leftover table was overwritten")
	}
	if err := b.DeleteMetadata(source); err != nil {
		t.Fatal(err)
	}
	if err := b.DeleteBucket(source); err != nil {
		t.Fatal(err)
	}
	list := root + "?maxTables=1&namespace=" + m.Namespace
	w = call("test", "GET", list, 200)
	var first struct {
		ContinuationToken string
		Tables            []struct{ Name string }
	}
	if err := json.Unmarshal(
		w.Body.Bytes(),
		&first,
	); err != nil || len(first.Tables) != 1 || first.Tables[0].Name != "inventory" ||
		first.ContinuationToken == "" {
		t.Fatal(w.Body.String())
	}
	second := list + "&continuationToken=" + url.QueryEscape(first.ContinuationToken)
	w = call("test", "GET", second, 200)
	if !strings.Contains(w.Body.String(), m.Journal.ARN) {
		t.Fatal(w.Body.String())
	}
	call("test", "GET", second+"&prefix=other", 400)
	call("test", "DELETE", journal, 204)
	call("test", "DELETE", journal, 404)
	call("test", "DELETE", root+"/"+m.Namespace+"/inventory", 204)
	call("test", "DELETE", namespace, 204)
	call("test", "GET", namespace, 404)
	call("test", "GET", "/buckets/"+arn, 200)
}

func TestMetadataRejectsInvalidInputsBeforeProvisioning(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	mustCreateBucket(t, b, "metadata-test")
	const path = "http://example.test/metadata-test?metadataConfiguration"
	const disabled = "<Expiration>DISABLED</Expiration>"
	const body = "<MetadataConfiguration><JournalTableConfiguration><RecordExpiration>" + disabled + "</RecordExpiration></JournalTableConfiguration></MetadataConfiguration>"
	for _, tc := range []struct{ payload, digest, code string }{
		{body, "AAAAAA==", "BadDigest"},
		{strings.Replace(body, disabled, disabled+"<Days>0</Days>", 1), "", "InvalidRequest"},
		{strings.Replace(body, disabled, disabled+"<Unknown/>", 1), "", "InvalidRequest"},
	} {
		w := doRequest(
			h,
			newRequest(
				"POST",
				path,
				tc.payload,
				map[string]string{"x-amz-checksum-crc32": tc.digest},
			),
		)
		requireStatus(t, w, 400)
		requireS3ErrorCode(t, w, tc.code)
	}
	requireStatus(t, doRequest(h, newRequest("GET", path, "", nil)), 404)
	requireStatus(t, doRequest(h, newRequest("POST", path, body, nil)), 200)
	const disable = "<AnnotationTableConfiguration><ConfigurationState>DISABLED</ConfigurationState><EncryptionConfiguration><SseAlgorithm>AES256</SseAlgorithm></EncryptionConfiguration></AnnotationTableConfiguration>"
	w := doRequest(
		h,
		newRequest(
			"PUT",
			"http://example.test/metadata-test?metadataAnnotationTable",
			disable,
			nil,
		),
	)
	requireStatus(t, w, 400)
	requireS3ErrorCode(t, w, "InvalidRequest")
	if !strings.Contains(w.Body.String(), "encryption configuration") {
		t.Fatal(w.Body.String())
	}
}
