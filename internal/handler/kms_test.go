package handler

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/yashikota/minis3/internal/backend"
)

func TestKMSObjectKeyLifecycle(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	mustCreateBucket(t, b, "kms-lifecycle")
	call := func(op, body string, status int) backend.KMSKey {
		t.Helper()
		w := doRequest(
			h,
			newRequest(
				http.MethodPost,
				"http://example.test/",
				body,
				map[string]string{"X-Amz-Target": "TrentService." + op},
			),
		)
		requireStatus(t, w, status)
		var result struct{ KeyMetadata backend.KMSKey }
		if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		return result.KeyMetadata
	}
	key := call("CreateKey", "{}", 200)
	if !key.Enabled || !strings.HasSuffix(key.Arn, ":key/"+key.KeyId) {
		t.Fatalf("invalid key %#v", key)
	}
	id := "{\"KeyId\":\"" + key.KeyId + "\"}"
	call("CreateAlias", `{"AliasName":"alias/ledger","TargetKeyId":"`+key.KeyId+`"}`, 200)
	if got := call("DescribeKey", `{"KeyId":"alias/ledger"}`, 200); got != key {
		t.Fatal(got)
	}
	const url = "http://example.test/kms-lifecycle/file"
	headers := map[string]string{
		encryptionHeader:                         "aws:kms",
		encryptionHeader + "-aws-kms-key-id":     "alias/ledger",
		encryptionHeader + "-bucket-key-enabled": "true",
	}
	w := doRequest(h, newRequest(http.MethodPut, url, "payload", headers))
	requireStatus(t, w, 200)
	if w.Header().Get(encryptionHeader+"-aws-kms-key-id") != key.Arn ||
		w.Header().Get(encryptionHeader+"-bucket-key-enabled") != "true" {
		t.Fatal(w.Header())
	}
	call("DeleteAlias", `{"AliasName":"alias/ledger"}`, 200)
	call("DisableKey", id, 200)
	w = doRequest(h, newRequest(http.MethodGet, url, "", nil))
	requireS3ErrorCode(t, w, "KMS.DisabledException")
	requireStatus(t, doRequest(h, newRequest(http.MethodHead, url, "", nil)), 200)
	call("EnableKey", id, 200)
	w = doRequest(h, newRequest(http.MethodGet, url, "", nil))
	if w.Body.String() != "payload" {
		t.Fatal(w.Body.String())
	}
	call("ScheduleKeyDeletion", id, 200)
	if got := call(
		"DescribeKey",
		id,
		200,
	); got.KeyState != "PendingDeletion" ||
		got.DeletionDate == 0 {
		t.Fatal(got)
	}
	call("EnableKey", id, 400)
	call("CancelKeyDeletion", id, 200)
	if got := call("DescribeKey", id, 200); got.KeyState != "Disabled" || got.DeletionDate != 0 {
		t.Fatal(got)
	}
	rsa := call("CreateKey", `{"KeySpec":"RSA_2048"}`, 200)
	for id, code := range map[string]string{rsa.KeyId: "KMS.InvalidKeyUsageException", "absent": "KMS.NotFoundException"} {
		headers[encryptionHeader+"-aws-kms-key-id"] = id
		requireS3ErrorCode(
			t,
			doRequest(h, newRequest(http.MethodPut, url, "replacement", headers)),
			code,
		)
	}
}
