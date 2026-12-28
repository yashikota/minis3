package handler

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/yashikota/minis3/internal/backend"
)

func TestMultipartCompletionValidatesBeforeCommit(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	mustPublicWriteBucket(t, b, "mp-integrity", "minis3-access-key")
	id := createMultipartUpload(t, h, "mp-integrity", "key", map[string]string{"x-amz-checksum-algorithm": "CRC32"})
	target := "http://example.test/mp-integrity/key?uploadId=" + id
	part := doRequest(h, newRequest(http.MethodPut, target+"&partNumber=1", "hello", nil))
	requireStatus(t, part, 200)
	if got := part.Header().Get("x-amz-checksum-crc32"); got != "NhCmhg==" {
		t.Fatalf("part checksum %q", got)
	}
	body := fmt.Sprintf(`<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>%s</ETag><ChecksumCRC32>NhCmhg==</ChecksumCRC32></Part></CompleteMultipartUpload>`, part.Header().Get("ETag"))
	for _, tc := range []struct{ body, header, value, code string }{
		{"", "", "", "InvalidRequest"},
		{strings.Replace(body, "PartNumber", "Missing", 2), "", "", "MalformedXML"},
		{body, "x-amz-mp-object-size", "-1", "InvalidRequest"},
		{body, "x-amz-mp-object-size", "NaN", "InvalidRequest"},
		{body, "x-amz-mp-object-size", "6", "InvalidRequest"},
		{body, "x-amz-checksum-type", "FULL_OBJECT", "InvalidRequest"},
		{body, "x-amz-checksum-type", "unknown", "InvalidRequest"},
		{strings.ReplaceAll(body, "<ChecksumCRC32>NhCmhg==</ChecksumCRC32>", ""), "", "", "InvalidRequest"},
	} {
		headers := map[string]string{}
		if tc.header != "" {
			headers[tc.header] = tc.value
		}
		w := doRequest(h, newRequest(http.MethodPost, target, tc.body, headers))
		requireStatus(t, w, 400)
		requireS3ErrorCode(t, w, tc.code)
		if u, ok := b.GetUpload(id); !ok || u.ChecksumCRC32 != "" || len(u.Parts) != 1 {
			t.Fatalf("failed request changed upload: %+v", u)
		}
	}
	w := doRequest(h, newRequest(http.MethodPost, target, body, map[string]string{"x-amz-mp-object-size": "5"}))
	requireStatus(t, w, 200)
	obj, err := b.GetObject("mp-integrity", "key")
	if err != nil || obj.ChecksumType != "COMPOSITE" || obj.ChecksumCRC32 != "FKTmaw==-1" {
		t.Fatalf("completed object: %+v, %v", obj, err)
	}
}

func TestConcurrentMultipartConditionalCompletion(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	mustPublicWriteBucket(t, b, "mp-race", "minis3-access-key")
	var group sync.WaitGroup
	gate := make(chan struct{})
	results := make(chan int, 4)
	for i := 0; i < cap(results); i++ {
		u, err := b.CreateMultipartUpload("mp-race", "key", backend.CreateMultipartUploadOptions{})
		if err != nil {
			t.Fatal(err)
		}
		part, err := b.UploadPart("mp-race", "key", u.UploadId, 1, []byte{byte(i)})
		if err != nil {
			t.Fatal(err)
		}
		req := newRequest(http.MethodPost, "http://example.test/mp-race/key?uploadId="+u.UploadId, fmt.Sprintf(`<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>%s</ETag></Part></CompleteMultipartUpload>`, part.ETag), map[string]string{"If-None-Match": "*"})
		group.Go(func() { <-gate; results <- doRequest(h, req).Code })
	}
	close(gate)
	group.Wait()
	close(results)
	counts := map[int]int{}
	for code := range results {
		counts[code]++
	}
	if counts[200] != 1 || counts[412] != 3 {
		t.Fatalf("conditional completions: %v", counts)
	}
}

func TestMultipartArgumentErrors(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	mustPublicWriteBucket(t, b, "mp-errors", "minis3-access-key")
	id := createMultipartUpload(t, h, "mp-errors", "key", nil)
	target := "http://example.test/mp-errors/key?uploadId=" + id
	for _, tc := range []struct{ method, path, argument, value string }{
		{http.MethodPut, target + "&partNumber=0", "partNumber", "0"},
		{http.MethodGet, target + "&part-number-marker=-2", "part-number-marker", "-2"},
		{http.MethodGet, target + "&max-parts=x", "max-parts", "x"},
		{http.MethodGet, "http://example.test/mp-errors?uploads&max-uploads=-1", "max-uploads", "-1"},
		{http.MethodGet, "http://example.test/mp-errors?uploads&encoding-type=xml", "encoding-type", "xml"},
		{http.MethodGet, "http://example.test/mp-errors?uploads&key-marker=a&upload-id-marker=fake", "upload-id-marker", "fake"},
	} {
		w := doRequest(h, newRequest(tc.method, tc.path, "", map[string]string{"Authorization": authHeader("minis3-access-key")}))
		requireStatus(t, w, 400)
		requireS3ErrorCode(t, w, "InvalidArgument")
		if !strings.Contains(w.Body.String(), "<ArgumentName>"+tc.argument+"</ArgumentName>") || !strings.Contains(w.Body.String(), "<ArgumentValue>"+tc.value+"</ArgumentValue>") {
			t.Fatalf("argument detail missing: %s", w.Body.String())
		}
	}
	w := doRequest(h, newRequest(http.MethodPut, target+"&partNumber=1", "abc", map[string]string{"Content-MD5": "AAAAAAAAAAAAAAAAAAAAAA=="}))
	requireStatus(t, w, 400)
	requireS3ErrorCode(t, w, "BadDigest")
	if !strings.Contains(w.Body.String(), "<CalculatedDigest>kAFQmDzST7DWlj99KOF/cg==</CalculatedDigest>") {
		t.Fatalf("missing digest: %s", w.Body.String())
	}
}

func TestMultipartAdditionalCompositeDigests(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	mustPublicWriteBucket(t, b, "mp-digests", "minis3-access-key")
	for _, algorithm := range []string{"CRC32C", "MD5", "SHA512", "XXHASH3", "XXHASH64", "XXHASH128"} {
		t.Run(algorithm, func(t *testing.T) {
			id := createMultipartUpload(t, h, "mp-digests", algorithm, map[string]string{"x-amz-checksum-algorithm": algorithm})
			target := "http://example.test/mp-digests/" + algorithm + "?uploadId=" + id
			digest, _ := backend.ComputeChecksumBase64(algorithm, []byte("hello"))
			header := "x-amz-checksum-" + algorithm
			part := doRequest(h, newRequest(http.MethodPut, target+"&partNumber=1", "hello", map[string]string{header: digest}))
			requireStatus(t, part, 200)
			if got := part.Header().Get(header); got != digest {
				t.Fatalf("part checksum %q, want %q", got, digest)
			}
			body := fmt.Sprintf(`<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>%s</ETag><Checksum%s>%s</Checksum%s></Part></CompleteMultipartUpload>`, part.Header().Get("ETag"), algorithm, digest, algorithm)
			done := doRequest(h, newRequest(http.MethodPost, target, body, nil))
			requireStatus(t, done, 200)
			raw, err := base64.StdEncoding.DecodeString(digest)
			if err != nil {
				t.Fatal(err)
			}
			composite, _ := backend.ComputeChecksumBase64(algorithm, raw)
			if !strings.Contains(done.Body.String(), "<Checksum"+algorithm+">"+composite+"-1</Checksum"+algorithm+">") {
				t.Fatalf("composite checksum: %s", done.Body.String())
			}
		})
	}
}
