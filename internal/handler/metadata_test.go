package handler

import (
	"strings"
	"testing"
	"time"

	"github.com/yashikota/minis3/internal/backend"
)

func TestBucketMetadata(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	mustCreateBucket(t, b, "test-metadata")
	request := func(method, query, body string, want int, code string) string {
		t.Helper()
		w := doRequest(h, newRequest(method, "http://example.test/test-metadata?"+query, body, nil))
		requireStatus(t, w, want)
		if code != "" {
			requireS3ErrorCode(t, w, code)
		}
		return w.Body.String()
	}
	const path = "metadataConfiguration"
	const journal = "<JournalTableConfiguration><RecordExpiration><Expiration>ENABLED</Expiration><Days>30</Days></RecordExpiration></JournalTableConfiguration>"
	const metadata = "<MetadataConfiguration>" + journal + "</MetadataConfiguration>"
	const inventory = "<InventoryTableConfiguration><ConfigurationState>ENABLED</ConfigurationState></InventoryTableConfiguration>"
	request("GET", "metadataTable", "", 405, "V1APIsNotAllowed")
	request("GET", path, "", 404, "MetadataConfigurationNotFound")
	request("POST", path, "", 400, "MissingRequestBodyError")
	request("POST", path, strings.Replace(metadata, "30", "6", 1), 400, "InvalidRequest")
	request(
		"PUT",
		"metadataJournalTable",
		strings.Replace(journal, "30", "6", 1),
		400,
		"InvalidRequest",
	)
	request(
		"PUT",
		"metadataAnnotationTable",
		"<AnnotationTableConfiguration><ConfigurationState>ENABLED</ConfigurationState><Role>arn:aws:iam::999999999999:role/external</Role></AnnotationTableConfiguration>",
		403,
		"AccessDenied",
	)
	request(
		"PUT",
		"metadataInventoryTable",
		strings.Replace(
			inventory,
			"</InventoryTableConfiguration>",
			"<EncryptionConfiguration><SseAlgorithm>aws:kms</SseAlgorithm><KmsKeyArn/></EncryptionConfiguration></InventoryTableConfiguration>",
			1,
		),
		400,
		"InvalidRequest",
	)
	request("POST", path, metadata, 200, "")
	request("POST", path, metadata, 409, "MetadataConfigurationAlreadyExists")
	if got := request("GET", path, "", 200, ""); !strings.Contains(got, "<Days>30</Days>") {
		t.Fatal(got)
	}
	if err := b.UpdateBucket(
		"test-metadata",
		func(bkt *backend.Bucket) { bkt.Metadata.CreatedAt = time.Now().Add(-time.Hour) },
	); err != nil {
		t.Fatal(err)
	}
	request("PUT", "metadataInventoryTable", inventory, 200, "")
	request("PUT", "metadataJournalTable", strings.Replace(journal, "30", "7", 1), 200, "")
	if got := request(
		"GET",
		path,
		"",
		200,
		"",
	); !strings.Contains(got, "<Days>7</Days>") ||
		!strings.Contains(got, "<TableName>inventory</TableName>") {
		t.Fatal(got)
	}
	request("DELETE", path, "", 204, "")
	request("PUT", "metadataInventoryTable", inventory, 404, "MetadataConfigurationNotFound")
	request("DELETE", path, "", 404, "MetadataConfigurationNotFound")
}
