package handler

import (
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestStreamingPayloadSignatures(t *testing.T) {
	t.Parallel()
	h, _ := newTestHandler(t)
	const date = "20251101T000000Z"
	const scope = "20251101/us-east-1/s3/aws4_request"
	const seed = "verified-seed"
	key := getSignatureKey("minis3-secret-key", "20251101", "us-east-1", "s3")
	sign := func(previous, data string) string {
		return hmacSHA256Hex(
			key,
			strings.Join(
				[]string{
					"AWS4-HMAC-SHA256-PAYLOAD",
					date,
					scope,
					previous,
					sha256Hash(""),
					sha256Hash(data),
				},
				"\n",
			),
		)
	}
	first := sign(seed, "abc")
	last := sign(first, "")
	body := fmt.Sprintf("3;chunk-signature=%s\r\nabc\r\n0;chunk-signature=%s\r\n\r\n", first, last)
	const auth = "AWS4-HMAC-SHA256 Credential=minis3-access-key/" + scope + ", SignedHeaders=host, Signature=" + seed
	for _, tc := range []struct {
		name, body, length string
		status             int
	}{
		{"valid", body, "3", 200},
		{"missing decoded length", body, "", 411},
		{"altered payload", strings.Replace(body, "\r\nabc", "\r\nxyz", 1), "3", 403},
		{"altered last signature", strings.Replace(body, last, first, 1), "3", 403},
		{"missing final chunk", strings.Split(body, "\r\n0;")[0] + "\r\n", "3", 400},
		{"invalid size", body, "2", 400},
		{"bytes after final chunk", body + "extra", "3", 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req := newRequest(
				"PUT",
				"/bucket/key",
				tc.body,
				map[string]string{
					"Authorization":                auth,
					"x-amz-date":                   date,
					"x-amz-content-sha256":         "STREAMING-AWS4-HMAC-SHA256-PAYLOAD",
					"x-amz-decoded-content-length": tc.length,
				},
			)
			w := httptest.NewRecorder()
			data, _, ok := h.readUploadPayload(w, req)
			requireStatus(t, w, tc.status)
			if ok != (tc.status == 200) || ok && string(data) != "abc" || !ok && data != nil {
				t.Fatalf("ok=%v, data=%q", ok, data)
			}
		})
	}
}

func TestUploadPayloadIntegrity(t *testing.T) {
	t.Parallel()
	h, _ := newTestHandler(t)
	req := newRequest(
		"PUT",
		"/bucket/key",
		"abc",
		map[string]string{"x-amz-content-sha256": sha256Hash("xyz")},
	)
	w := httptest.NewRecorder()
	if _, _, ok := h.readUploadPayload(w, req); ok {
		t.Fatal("accepted altered body")
	}
	requireS3ErrorCode(t, w, "XAmzContentSHA256Mismatch")
	if !strings.Contains(w.Body.String(), sha256Hash("abc")) ||
		!strings.Contains(w.Body.String(), sha256Hash("xyz")) {
		t.Fatal(w.Body)
	}
	req = newRequest(
		"PUT",
		"/bucket/key",
		"3\r\nabc\r\n0\r\nx-amz-checksum-crc32:AAAAAA==\r\n\r\n",
		map[string]string{
			"x-amz-content-sha256":         "STREAMING-UNSIGNED-PAYLOAD-TRAILER",
			"x-amz-trailer":                "x-amz-checksum-crc32c",
			"x-amz-decoded-content-length": "3",
		},
	)
	w = httptest.NewRecorder()
	if _, _, ok := h.readUploadPayload(w, req); ok {
		t.Fatal("accepted wrong trailer name")
	}
	requireS3ErrorCode(t, w, "MalformedTrailerError")
}
