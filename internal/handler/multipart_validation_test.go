package handler

import (
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yashikota/minis3/internal/backend"
)

func TestMultipartCompletionValidatesBeforeCommit(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	mustPublicWriteBucket(t, b, "mp-integrity", "minis3-access-key")
	id := createMultipartUpload(
		t,
		h,
		"mp-integrity",
		"key",
		map[string]string{"x-amz-checksum-algorithm": "CRC32"},
	)
	target := "http://example.test/mp-integrity/key?uploadId=" + id
	part := doRequest(h, newRequest(http.MethodPut, target+"&partNumber=1", "hello", nil))
	requireStatus(t, part, 200)
	if got := part.Header().Get("x-amz-checksum-crc32"); got != "NhCmhg==" {
		t.Fatalf("part checksum %q", got)
	}
	body := fmt.Sprintf(
		`<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>%s</ETag><ChecksumCRC32>NhCmhg==</ChecksumCRC32></Part></CompleteMultipartUpload>`,
		part.Header().Get("ETag"),
	)
	for _, tc := range []struct{ body, header, value, code string }{
		{"", "", "", "InvalidRequest"},
		{strings.Replace(body, "PartNumber", "Missing", 2), "", "", "MalformedXML"},
		{body, "x-amz-mp-object-size", "-1", "InvalidRequest"},
		{body, "x-amz-mp-object-size", "NaN", "InvalidRequest"},
		{body, "x-amz-mp-object-size", "6", "InvalidRequest"},
		{body, "x-amz-checksum-type", "FULL_OBJECT", "InvalidRequest"},
		{body, "x-amz-checksum-type", "unknown", "InvalidRequest"},
		{body, "x-amz-checksum-sha256", "AAAA", "InvalidRequest"},
		{body, "x-amz-checksum-crc32c", "AAAAAA==", "BadDigest"},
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
	w := doRequest(
		h,
		newRequest(http.MethodPost, target, body, map[string]string{"x-amz-mp-object-size": "5"}),
	)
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
		req := newRequest(
			http.MethodPost,
			"http://example.test/mp-race/key?uploadId="+u.UploadId,
			fmt.Sprintf(
				`<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>%s</ETag></Part></CompleteMultipartUpload>`,
				part.ETag,
			),
			map[string]string{"If-None-Match": "*"},
		)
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
		w := doRequest(
			h,
			newRequest(
				tc.method,
				tc.path,
				"",
				map[string]string{"Authorization": authHeader("minis3-access-key")},
			),
		)
		requireStatus(t, w, 400)
		requireS3ErrorCode(t, w, "InvalidArgument")
		if !strings.Contains(w.Body.String(), "<ArgumentName>"+tc.argument+"</ArgumentName>") ||
			!strings.Contains(w.Body.String(), "<ArgumentValue>"+tc.value+"</ArgumentValue>") {
			t.Fatalf("argument detail missing: %s", w.Body.String())
		}
	}
	w := doRequest(
		h,
		newRequest(
			http.MethodPut,
			target+"&partNumber=1",
			"abc",
			map[string]string{"Content-MD5": "AAAAAAAAAAAAAAAAAAAAAA=="},
		),
	)
	requireStatus(t, w, 400)
	requireS3ErrorCode(t, w, "BadDigest")
	if !strings.Contains(
		w.Body.String(),
		"<CalculatedDigest>kAFQmDzST7DWlj99KOF/cg==</CalculatedDigest>",
	) {
		t.Fatalf("missing digest: %s", w.Body.String())
	}
}

func TestMultipartAdditionalCompositeDigests(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	mustPublicWriteBucket(t, b, "mp-digests", "minis3-access-key")
	for _, algorithm := range []string{"CRC32C", "MD5", "SHA512", "XXHASH3", "XXHASH64", "XXHASH128"} {
		t.Run(algorithm, func(t *testing.T) {
			id := createMultipartUpload(
				t,
				h,
				"mp-digests",
				algorithm,
				map[string]string{"x-amz-checksum-algorithm": algorithm},
			)
			target := "http://example.test/mp-digests/" + algorithm + "?uploadId=" + id
			digest, _ := backend.ComputeChecksumBase64(algorithm, []byte("hello"))
			header := "x-amz-checksum-" + algorithm
			part := doRequest(
				h,
				newRequest(
					http.MethodPut,
					target+"&partNumber=1",
					"hello",
					map[string]string{header: digest},
				),
			)
			requireStatus(t, part, 200)
			if got := part.Header().Get(header); got != digest {
				t.Fatalf("part checksum %q, want %q", got, digest)
			}
			body := fmt.Sprintf(
				`<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>%s</ETag><Checksum%s>%s</Checksum%s></Part></CompleteMultipartUpload>`,
				part.Header().Get("ETag"),
				algorithm,
				digest,
				algorithm,
			)
			done := doRequest(h, newRequest(http.MethodPost, target, body, nil))
			requireStatus(t, done, 200)
			raw, err := base64.StdEncoding.DecodeString(digest)
			if err != nil {
				t.Fatal(err)
			}
			composite, _ := backend.ComputeChecksumBase64(algorithm, raw)
			if !strings.Contains(
				done.Body.String(),
				"<Checksum"+algorithm+">"+composite+"-1</Checksum"+algorithm+">",
			) {
				t.Fatalf("composite checksum: %s", done.Body.String())
			}
		})
	}
}

func TestMultipartSparsePartsAndInitiationHeaders(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	mustPublicWriteBucket(t, b, "mp-sparse", "minis3-access-key")
	target := "http://example.test/mp-sparse/key"
	w := doRequest(
		h,
		newRequest(
			"POST",
			target+"?uploads",
			"",
			map[string]string{"x-amz-meta-note": strings.Repeat("x", 2045)},
		),
	)
	requireStatus(t, w, 400)
	requireS3ErrorCode(t, w, "MetadataTooLarge")
	id := createMultipartUpload(
		t,
		h,
		"mp-sparse",
		"key",
		map[string]string{
			"x-amz-meta-note":                 strings.Repeat("x", 2044),
			"x-amz-website-redirect-location": "/index.html",
		},
	)
	target += "?uploadId=" + id
	wrong := doRequest(
		h,
		newRequest(
			"PUT",
			target+"&partNumber=99",
			"hello",
			map[string]string{"x-amz-content-sha256": strings.Repeat("0", 64)},
		),
	)
	requireStatus(t, wrong, 400)
	requireS3ErrorCode(t, wrong, "XAmzContentSHA256Mismatch")
	part, err := b.UploadPart("mp-sparse", "key", id, 99, []byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ fields, code string }{
		{"", "MalformedXML"},
		{"<PartNumber>0</PartNumber>", "InvalidArgument"},
		{"<PartNumber>99</PartNumber><Size>5</Size>", "MalformedXML"},
		{"<PartNumber>99</PartNumber><ChecksumCRC32>!</ChecksumCRC32>", "InvalidArgument"},
		{"<PartNumber>99</PartNumber><ChecksumCRC32>NhCmhg==</ChecksumCRC32><ChecksumSHA1>qvTGHdzF6KLavt4PO0gs2a6pQ00=</ChecksumSHA1>", "InvalidArgument"},
		{"<PartNumber>99</PartNumber>", ""},
	} {
		body := fmt.Sprintf(
			`<CompleteMultipartUpload><Part>%s<ETag>%s</ETag></Part></CompleteMultipartUpload>`,
			tc.fields,
			part.ETag,
		)
		done := doRequest(h, newRequest("POST", target, body, nil))
		if tc.code != "" {
			requireStatus(t, done, 400)
			requireS3ErrorCode(t, done, tc.code)
			continue
		}
		requireStatus(t, done, 200)
	}
	obj, err := b.GetObject("mp-sparse", "key")
	if err != nil || len(obj.Parts) != 1 || obj.Parts[0].PartNumber != 1 ||
		obj.WebsiteRedirectLocation != "/index.html" {
		t.Fatalf("completed sparse upload: %+v, %v", obj, err)
	}
}

func TestMultipartLifecycleAndInitiator(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	const bucket = "mp-identity"
	mustCreateBucket(t, b, bucket)
	b.SetBucketOwner(bucket, "test")
	cfg := &backend.LifecycleConfiguration{Rules: []backend.LifecycleRule{
		{
			ID:     "disabled",
			Status: "Disabled",
			AbortIncompleteMultipartUpload: &backend.AbortIncompleteMultipartUpload{
				DaysAfterInitiation: 1,
			},
		},
		{
			ID:     "all",
			Status: "Enabled",
			AbortIncompleteMultipartUpload: &backend.AbortIncompleteMultipartUpload{
				DaysAfterInitiation: 7,
			},
		},
		{
			ID:     "staging",
			Status: "Enabled",
			Filter: &backend.LifecycleFilter{Prefix: "temp/"},
			AbortIncompleteMultipartUpload: &backend.AbortIncompleteMultipartUpload{
				DaysAfterInitiation: 2,
			},
		},
	}}
	if err := b.PutBucketLifecycleConfiguration(bucket, cfg); err != nil {
		t.Fatal(err)
	}
	const target = "http://example.test/mp-identity/temp/item"
	headers := map[string]string{"Authorization": authHeader("test")}
	w := doRequest(h, newRequest("POST", target+"?uploads", "", headers))
	requireStatus(t, w, 200)
	var start backend.InitiateMultipartUploadResult
	if err := xml.Unmarshal(w.Body.Bytes(), &start); err != nil {
		t.Fatal(err)
	}
	u, ok := b.GetUpload(start.UploadId)
	if !ok {
		t.Fatal("missing upload")
	}
	if u.Initiator.ID != "arn:aws:iam::"+backend.DefaultAccountID+":user/test" ||
		u.Owner.ID != backend.OwnerForAccessKey("test").ID {
		t.Fatalf("initiator %+v owner %+v", u.Initiator, u.Owner)
	}
	init, err := time.Parse(time.RFC3339, u.Initiated)
	if err != nil {
		t.Fatal(err)
	}
	expected := init.Truncate(24*time.Hour).AddDate(0, 0, 3).Format(http.TimeFormat)
	list := doRequest(h, newRequest("GET", target+"?uploadId="+start.UploadId, "", headers))
	requireStatus(t, list, 200)
	for _, hdr := range []http.Header{w.Header(), list.Header()} {
		if hdr.Get("x-amz-abort-rule-id") != "staging" || hdr.Get("x-amz-abort-date") != expected {
			t.Fatalf("unexpected lifecycle headers %v", hdr)
		}
	}
}

func TestMultipartUploadDirectoryPrefix(t *testing.T) {
	t.Parallel()
	_, b := newTestHandler(t)
	if err := b.CreateDirectoryBucket(
		directoryName,
		"usw2-az1",
		"us-west-2",
		"test",
		nil,
	); err != nil {
		t.Fatal(err)
	}
	u, err := b.CreateMultipartUpload(
		directoryName,
		"temp/item",
		backend.CreateMultipartUploadOptions{},
	)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ prefix, delimiter, want string }{{"", "/", "temp/"}, {"temp/", "/", ""}, {"", "", ""}} {
		result, err := b.ListObjectsV2(directoryName, tc.prefix, tc.delimiter, "", "", 1000)
		if err != nil || len(result.Objects) != 0 ||
			strings.Join(result.CommonPrefixes, ",") != tc.want {
			t.Fatalf("pending upload listing %+v: %+v %v", tc, result, err)
		}
	}
	if err := b.AbortMultipartUpload(directoryName, u.Key, u.UploadId); err != nil {
		t.Fatal(err)
	}
	result, err := b.ListObjectsV2(directoryName, "", "/", "", "", 1000)
	if err != nil || len(result.CommonPrefixes) != 0 {
		t.Fatalf("after abort: %+v %v", result, err)
	}
}

func TestUploadPartCopyUsesCheckedSource(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	const bucket = "mp-snapshot"
	mustPublicWriteBucket(t, b, bucket, "minis3-access-key")
	mustPutObject(t, b, bucket, "source", "original")
	src, err := b.GetObject(bucket, "source")
	if err != nil {
		t.Fatal(err)
	}
	u, err := b.CreateMultipartUpload(
		bucket,
		"destination",
		backend.CreateMultipartUploadOptions{ChecksumAlgorithm: "SHA256"},
	)
	if err != nil {
		t.Fatal(err)
	}
	copyPart := h.hooks.copyPart
	h.hooks.copyPart = func(h *Handler, source *backend.Object, bucket, key, id string, number int, start, end int64) (*backend.PartInfo, error) {
		mustPutObject(t, b, bucket, "source", "replaced")
		return copyPart(h, source, bucket, key, id, number, start, end)
	}
	headers := map[string]string{
		"Authorization":              authHeader("minis3-access-key"),
		"x-amz-copy-source":          "/mp-snapshot/source",
		"x-amz-copy-source-if-match": src.ETag,
		"x-amz-copy-source-range":    "bytes=1-4",
	}
	w := doRequest(
		h,
		newRequest(
			"PUT",
			"http://example.test/mp-snapshot/destination?partNumber=1&uploadId="+u.UploadId,
			"",
			headers,
		),
	)
	requireStatus(t, w, 200)
	uploaded, _ := b.GetUpload(u.UploadId)
	digest, _ := backend.ComputeChecksumBase64("SHA256", []byte("rigi"))
	if part := uploaded.Parts[1]; part == nil || string(part.Data) != "rigi" ||
		part.ChecksumSHA256 != digest {
		t.Fatalf("copied wrong source: %+v", part)
	}
	if b.UploadSettings(bucket, "source", u.UploadId) != nil {
		t.Fatal("settings leaked across object keys")
	}
}

func TestMultipartWholeChecksumHeaderType(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	mustPublicWriteBucket(t, b, "mp-crc", "minis3-access-key")
	id := createMultipartUpload(
		t,
		h,
		"mp-crc",
		"item",
		map[string]string{
			"x-amz-checksum-algorithm": "CRC32C",
			"x-amz-checksum-type":      "FULL_OBJECT",
		},
	)
	part, err := b.UploadPart("mp-crc", "item", id, 1, []byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	body := fmt.Sprintf(
		"<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>%s</ETag></Part></CompleteMultipartUpload>",
		part.ETag,
	)
	target := "http://example.test/mp-crc/item?uploadId=" + id
	headers := map[string]string{"x-amz-checksum-crc32c": part.ChecksumCRC32C}
	wrong := doRequest(h, newRequest("POST", target, body, headers))
	requireS3ErrorCode(t, wrong, "BadDigest")
	headers["x-amz-checksum-type"] = "FULL_OBJECT"
	ok := doRequest(h, newRequest("POST", target, body, headers))
	requireStatus(t, ok, 200)
	if got := ok.Header().Get("x-amz-checksum-crc32c"); got != part.ChecksumCRC32C {
		t.Fatalf("object checksum %q, want %q", got, part.ChecksumCRC32C)
	}
}

func TestRGWMultipartCompletion(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	h.options = Options{Ceph: true, LegacyBucketDefaults: true}
	mustPublicWriteBucket(t, b, "mp-rgw", "minis3-access-key")
	allowSSECForTest(t, b, "mp-rgw")
	customer := map[string]string{
		encryptionHeader + "-customer-algorithm": "AES256",
		encryptionHeader + "-customer-key":       "pO3upElrwuEXSoFwCfnZPdSsmt/xWeFa0N9KgDijwVs=",
		encryptionHeader + "-customer-key-md5":   "DWygnHRtgiJ77HCm+1rvHw==",
	}
	for _, tc := range []struct {
		key                        string
		init, part, invalid, valid map[string]string
		code                       string
	}{
		{"encrypted", customer, customer, nil, customer, "InvalidRequest"},
		{"crc", map[string]string{"x-amz-checksum-algorithm": "CRC32", "x-amz-checksum-type": "FULL_OBJECT"}, nil, map[string]string{"x-amz-checksum-crc32": "bad"}, map[string]string{"x-amz-checksum-crc32": "NhCmhg=="}, "BadDigest"},
	} {
		id := createMultipartUpload(t, h, "mp-rgw", tc.key, tc.init)
		target := "https://example.test/mp-rgw/" + tc.key + "?uploadId=" + id
		part := doRequest(h, newRequest(http.MethodPut, target+"&partNumber=1", "hello", tc.part))
		requireStatus(t, part, 200)
		body := fmt.Sprintf(
			`<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>%s</ETag></Part></CompleteMultipartUpload>`,
			part.Header().Get("ETag"),
		)
		invalid := doRequest(h, newRequest(http.MethodPost, target, body, tc.invalid))
		requireStatus(t, invalid, 400)
		requireS3ErrorCode(t, invalid, tc.code)
		requireStatus(t, doRequest(h, newRequest(http.MethodPost, target, body, tc.valid)), 200)
	}
}
