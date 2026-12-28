package handler

import (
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
