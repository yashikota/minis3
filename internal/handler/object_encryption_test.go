package handler

import (
	"net/http"
	"reflect"
	"testing"

	"github.com/yashikota/minis3/internal/backend"
)

func TestUpdateObjectEncryption(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	const bucket = "encryption-update"
	mustCreateBucket(t, b, bucket)
	if err := b.SetBucketVersioning(
		bucket,
		backend.VersioningEnabled,
		backend.MFADeleteDisabled,
	); err != nil {
		t.Fatal(err)
	}
	first, err := b.PutObject(
		bucket,
		"obj",
		[]byte("initial"),
		backend.PutObjectOptions{
			StorageClass: "GLACIER",
			Metadata:     map[string]string{"name": "value"},
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	mustPutObject(t, b, bucket, "obj", "current")
	first, err = b.GetObjectVersion(bucket, "obj", first.VersionId)
	if err != nil {
		t.Fatal(err)
	}
	key := b.KMS.Create("arn:aws:kms:us-east-1:000000000000:", "", "", "")
	url := "http://example.test/" + bucket + "/obj?encryption&versionId=" + first.VersionId
	const start = "<ObjectEncryption><SSE-KMS><KMSKeyArn>"
	const end = "</KMSKeyArn><BucketKeyEnabled>true</BucketKeyEnabled></SSE-KMS></ObjectEncryption>"
	for body, code := range map[string]string{
		start + "alias/aws/s3" + end:                     "InvalidRequest",
		start + key.Arn + "</KMSKeyArn><Unknown/>" + end: "MalformedXML",
		start + key.Arn + "</KMSKeyArn><BucketKeyEnabled>yes</BucketKeyEnabled></SSE-KMS></ObjectEncryption>": "InvalidRequest",
	} {
		w := doRequest(h, newRequest(http.MethodPut, url, body, nil))
		requireS3ErrorCode(t, w, code)
		got, err := b.GetObjectVersion(bucket, "obj", first.VersionId)
		if err != nil || !reflect.DeepEqual(got, first) {
			t.Fatalf("failed update changed object: %#v %#v %v", got, first, err)
		}
	}
	requireStatus(t, doRequest(h, newRequest(http.MethodPut, url, start+key.Arn+end, nil)), 200)
	first.ServerSideEncryption = "aws:kms"
	first.SSEKMSKeyId = key.Arn
	first.BucketKeyEnabled = true
	got, err := b.GetObjectVersion(bucket, "obj", first.VersionId)
	if err != nil || !reflect.DeepEqual(got, first) {
		t.Fatalf("update changed non-encryption fields: %#v %#v %v", got, first, err)
	}
	latest, err := b.GetObject(bucket, "obj")
	if err != nil || latest.SSEKMSKeyId != "" || string(latest.Data) != "current" {
		t.Fatal(latest, err)
	}
}
