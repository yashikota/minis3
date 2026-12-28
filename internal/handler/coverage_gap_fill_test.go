package handler

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/yashikota/minis3/internal/backend"
)

func TestCoverageGapAuthAndService(t *testing.T) {
	t.Parallel()
	t.Run("verifyAuthorizationHeader v4 body read error", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "http://example.test/bucket/key", nil)
		req.Host = "example.test"
		req.Body = io.NopCloser(failingReader{})
		req.Header.Set("x-amz-date", "20260208T000000Z")
		req.Header.Set(
			"Authorization",
			"AWS4-HMAC-SHA256 Credential=minis3-access-key/20260208/us-east-1/s3/aws4_request, "+
				"SignedHeaders=host;x-amz-date, Signature=deadbeef",
		)

		err := verifyAuthorizationHeader(req)
		requirePresignedErrCode(t, err, "AccessDenied")
	})

	t.Run("handleService owner and prefix filter continue branches", func(t *testing.T) {
		h, b := newTestHandler(t)
		mustCreateBucket(t, b, "alpha")
		mustCreateBucket(t, b, "beta")
		b.SetBucketOwner("alpha", "minis3-access-key")
		b.SetBucketOwner("beta", "root-access-key")

		w := doRequest(
			h,
			newRequest(
				http.MethodGet,
				"http://example.test/?prefix=zzz",
				"",
				map[string]string{"Authorization": authHeader("minis3-access-key")},
			),
		)
		requireStatus(t, w, http.StatusOK)
		if body := w.Body.String(); body == "" {
			t.Fatal("expected XML response body")
		}
	})
}

func TestCoverageGapBucketHelpersAndCreateBranches(t *testing.T) {
	t.Parallel()
	t.Run("bucket helper branch fill", func(t *testing.T) {
		if got := qualifiedBucketARN("bucket", "obj"); got != "arn:aws:s3:::bucket/obj" {
			t.Fatalf("qualifiedBucketARN(bucket,obj) = %q", got)
		}
		if got := qualifiedBucketARN("tenant:bucket", ""); got != "arn:aws:s3::tenant:bucket" {
			t.Fatalf("qualifiedBucketARN(tenant:bucket) = %q", got)
		}

		h, b := newTestHandler(t)
		mustCreateBucket(t, b, "src-h")
		mustCreateBucket(t, b, "dst-h")
		if got := h.resolveLoggingTargetBucketName("tenant-access-key", " "); got != "" {
			t.Fatalf("resolveLoggingTargetBucketName(empty) = %q, want empty", got)
		}
		mustPutBucketPolicy(
			t,
			b,
			"dst-h",
			`{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":{"AWS":"arn:aws:iam::000000000000:root"},"Action":"s3:GetObject","Resource":"*"}]}`,
		)
		if ok, code := h.bucketLoggingTargetAllowed("src-h", "dst-h", "logs/"); ok ||
			code != "AccessDenied" {
			t.Fatalf("bucketLoggingTargetAllowed invalid statement elem = (%v,%q)", ok, code)
		}

		cfg := &backend.LifecycleConfiguration{
			Rules: []backend.LifecycleRule{{
				ID:     "r1",
				Status: backend.LifecycleStatusEnabled,
				NoncurrentVersionTransition: []backend.NoncurrentVersionTransition{{
					NoncurrentDays:          1,
					NewerNoncurrentVersions: -1,
					StorageClass:            "STANDARD_IA",
				}},
			}},
		}
		if code, _, ok := validateLifecycleConfiguration(cfg); ok || code != "InvalidArgument" {
			t.Fatalf(
				"validateLifecycleConfiguration negative newer versions = (%s,%v), want InvalidArgument,false",
				code,
				ok,
			)
		}
	})

	t.Run("create bucket ownership and acl branches", func(t *testing.T) {
		h, b := newTestHandler(t)

		wInvalidOwnership := doRequest(
			h,
			newRequest(
				http.MethodPut,
				"http://example.test/bucket-own-invalid",
				"",
				map[string]string{
					"Authorization":          authHeader("minis3-access-key"),
					"x-amz-object-ownership": "invalid",
				},
			),
		)
		requireStatus(t, wInvalidOwnership, http.StatusBadRequest)
		requireS3ErrorCode(t, wInvalidOwnership, "InvalidArgument")

		wEnforcedACL := doRequest(
			h,
			newRequest(
				http.MethodPut,
				"http://example.test/bucket-own-enforced",
				"",
				map[string]string{
					"Authorization":          authHeader("minis3-access-key"),
					"x-amz-object-ownership": backend.ObjectOwnershipBucketOwnerEnforced,
					"x-amz-acl":              "public-read",
				},
			),
		)
		requireStatus(t, wEnforcedACL, http.StatusBadRequest)
		requireS3ErrorCode(t, wEnforcedACL, "InvalidBucketAclWithObjectOwnership")

		origCreateBucket := h.hooks.createBucket
		h.hooks.createBucket = func(*Handler, string, backend.CreateBucketOptions) error {
			return errors.New("create failed")
		}
		t.Cleanup(func() {
			h.hooks.createBucket = origCreateBucket
		})
		wLocationErr := doRequest(
			h,
			newRequest(
				http.MethodPut,
				"http://example.test/bucket-location-fail",
				"",
				map[string]string{"Authorization": authHeader("minis3-access-key")},
			),
		)
		requireStatus(t, wLocationErr, http.StatusInternalServerError)
		requireS3ErrorCode(t, wLocationErr, "InternalError")
		h.hooks.createBucket = origCreateBucket

		origPutBucketACL := h.hooks.putBucketACL
		h.hooks.putBucketACL = func(*Handler, string, *backend.AccessControlPolicy) error {
			return backend.ErrAccessControlListNotSupported
		}
		t.Cleanup(func() {
			h.hooks.putBucketACL = origPutBucketACL
		})

		wCreateACL := doRequest(
			h,
			newRequest(
				http.MethodPut,
				"http://example.test/bucket-create-acl-fail",
				"",
				map[string]string{
					"Authorization": authHeader("minis3-access-key"),
					"x-amz-acl":     "public-read",
				},
			),
		)
		requireStatus(t, wCreateACL, http.StatusBadRequest)
		requireS3ErrorCode(t, wCreateACL, "InvalidBucketAclWithObjectOwnership")

		mustCreateBucket(t, b, "bucket-put-acl")
		b.SetBucketOwner("bucket-put-acl", "minis3-access-key")

		wPutCanned := doRequest(
			h,
			newRequest(
				http.MethodPut,
				"http://example.test/bucket-put-acl?acl",
				"",
				map[string]string{
					"Authorization": authHeader("minis3-access-key"),
					"x-amz-acl":     "public-read",
				},
			),
		)
		requireStatus(t, wPutCanned, http.StatusBadRequest)
		requireS3ErrorCode(t, wPutCanned, "AccessControlListNotSupported")

		bodyACL := backend.NewDefaultACLForOwner(backend.OwnerForAccessKey("minis3-access-key"))
		bodyBytes, err := xml.Marshal(bodyACL)
		if err != nil {
			t.Fatalf("xml.Marshal ACL failed: %v", err)
		}
		wPutBody := doRequest(
			h,
			newRequest(
				http.MethodPut,
				"http://example.test/bucket-put-acl?acl",
				string(bodyBytes),
				map[string]string{"Authorization": authHeader("minis3-access-key")},
			),
		)
		requireStatus(t, wPutBody, http.StatusBadRequest)
		requireS3ErrorCode(t, wPutBody, "AccessControlListNotSupported")
		h.hooks.putBucketACL = origPutBucketACL
	})
}

func TestCoverageGapMultipartBranches(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	mustPublicWriteBucket(t, b, "mp-gap", "minis3-access-key")

	t.Run("computeCompositeChecksum sha1 path", func(t *testing.T) {
		if got, ok := computeCompositeChecksum("SHA1", []string{"AAAAAA=="}); !ok || got == "" {
			t.Fatalf("computeCompositeChecksum(SHA1) = (%q,%v), want non-empty,true", got, ok)
		}
	})

	t.Run("create multipart ownership and checksum header branches", func(t *testing.T) {
		if err := b.PutBucketACL("mp-gap", backend.CannedACLToPolicy("private")); err != nil {
			t.Fatalf("PutBucketACL mp-gap private failed: %v", err)
		}
		if err := b.PutBucketOwnershipControls("mp-gap", &backend.OwnershipControls{
			Rules: []backend.OwnershipControlsRule{
				{ObjectOwnership: backend.ObjectOwnershipBucketOwnerEnforced},
			},
		}); err != nil {
			t.Fatalf("PutBucketOwnershipControls enforced failed: %v", err)
		}
		wACLNotSupported := doRequest(
			h,
			newRequest(
				http.MethodPost,
				"http://example.test/mp-gap/e1?uploads",
				"",
				map[string]string{
					"Authorization": authHeader("minis3-access-key"),
					"x-amz-acl":     "public-read",
				},
			),
		)
		requireStatus(t, wACLNotSupported, http.StatusBadRequest)
		requireS3ErrorCode(t, wACLNotSupported, "AccessControlListNotSupported")

		if err := b.PutBucketOwnershipControls("mp-gap", &backend.OwnershipControls{
			Rules: []backend.OwnershipControlsRule{
				{ObjectOwnership: backend.ObjectOwnershipBucketOwnerPreferred},
			},
		}); err != nil {
			t.Fatalf("PutBucketOwnershipControls preferred failed: %v", err)
		}
		wCreate := doRequest(
			h,
			newRequest(
				http.MethodPost,
				"http://example.test/mp-gap/ok?uploads",
				"",
				map[string]string{
					"Authorization":                authHeader("minis3-access-key"),
					"x-amz-acl":                    string(backend.ACLBucketOwnerFull),
					"x-amz-sdk-checksum-algorithm": "SHA256",
					"x-amz-checksum-type":          "COMPOSITE",
					"x-amz-checksum-crc32":         "c1",
					"x-amz-checksum-crc32c":        "c2",
					"x-amz-checksum-crc64nvme":     "c3",
					"x-amz-checksum-sha1":          "c4",
					"x-amz-checksum-sha256":        "c5",
					"x-amz-storage-class":          "STANDARD_IA",
				},
			),
		)
		requireStatus(t, wCreate, http.StatusOK)
		if got := wCreate.Header().Get("x-amz-checksum-algorithm"); got != "SHA256" {
			t.Fatalf("x-amz-checksum-algorithm = %q, want SHA256", got)
		}
		if got := wCreate.Header().Get("x-amz-checksum-type"); got != "COMPOSITE" {
			t.Fatalf("x-amz-checksum-type = %q, want COMPOSITE", got)
		}
	})

	t.Run("upload part emits checksum headers from part info", func(t *testing.T) {
		origUploadPart := h.hooks.uploadPart
		h.hooks.uploadPart = func(*Handler, string, string, string, int, []byte) (*backend.PartInfo, error) {
			return &backend.PartInfo{
				ETag:              "\"etag\"",
				ChecksumCRC32:     "a",
				ChecksumCRC32C:    "b",
				ChecksumCRC64NVME: "c",
				ChecksumSHA1:      "d",
				ChecksumSHA256:    "e",
			}, nil
		}
		t.Cleanup(func() {
			h.hooks.uploadPart = origUploadPart
		})
		w := doRequest(
			h,
			newRequest(
				http.MethodPut,
				"http://example.test/mp-gap/u?uploadId="+createMultipartUpload(
					t,
					h,
					"mp-gap",
					"u",
					map[string]string{"Authorization": authHeader("minis3-access-key")},
				)+"&partNumber=1",
				"p",
				map[string]string{"Authorization": authHeader("minis3-access-key")},
			),
		)
		requireStatus(t, w, http.StatusOK)
		if got := w.Header().Get("x-amz-checksum-crc64nvme"); got != "c" {
			t.Fatalf("x-amz-checksum-crc64nvme = %q, want c", got)
		}
		if got := w.Header().Get("x-amz-checksum-sha1"); got != "d" {
			t.Fatalf("x-amz-checksum-sha1 = %q, want d", got)
		}
		if got := w.Header().Get("x-amz-checksum-sha256"); got != "e" {
			t.Fatalf("x-amz-checksum-sha256 = %q, want e", got)
		}
		h.hooks.uploadPart = origUploadPart
	})

	t.Run("complete multipart preconditions and checksum branches", func(t *testing.T) {
		completeBody := `<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>"x"</ETag></Part></CompleteMultipartUpload>`

		wIfMatchNoObj := doRequest(
			h,
			newRequest(
				http.MethodPost,
				"http://example.test/mp-gap/noobj?uploadId="+createMultipartUpload(
					t,
					h,
					"mp-gap",
					"noobj",
					map[string]string{"Authorization": authHeader("minis3-access-key")},
				),
				completeBody,
				map[string]string{
					"Authorization": authHeader("minis3-access-key"),
					"If-Match":      `"etag"`,
				},
			),
		)
		requireStatus(t, wIfMatchNoObj, http.StatusNotFound)
		requireS3ErrorCode(t, wIfMatchNoObj, "NoSuchKey")

		mustPutObject(t, b, "mp-gap", "exists", "v")
		wIfMatchMismatch := doRequest(
			h,
			newRequest(
				http.MethodPost,
				"http://example.test/mp-gap/exists?uploadId="+createMultipartUpload(
					t,
					h,
					"mp-gap",
					"exists",
					map[string]string{"Authorization": authHeader("minis3-access-key")},
				),
				completeBody,
				map[string]string{
					"Authorization": authHeader("minis3-access-key"),
					"If-Match":      `"other"`,
				},
			),
		)
		requireStatus(t, wIfMatchMismatch, http.StatusPreconditionFailed)
		requireS3ErrorCode(t, wIfMatchMismatch, "PreconditionFailed")

		obj, err := b.GetObject("mp-gap", "exists")
		if err != nil {
			t.Fatalf("GetObject failed: %v", err)
		}
		wIfNoneMatch := doRequest(
			h,
			newRequest(
				http.MethodPost,
				"http://example.test/mp-gap/exists?uploadId=u3",
				completeBody,
				map[string]string{
					"Authorization": authHeader("minis3-access-key"),
					"If-None-Match": obj.ETag,
				},
			),
		)
		requireStatus(t, wIfNoneMatch, http.StatusNotImplemented)
		requireS3ErrorCode(t, wIfNoneMatch, "NotImplemented")

		uploadID := createMultipartUpload(
			t,
			h,
			"mp-gap",
			"checksum",
			map[string]string{
				"Authorization":                authHeader("minis3-access-key"),
				"x-amz-checksum-algorithm":     "SHA256",
				"x-amz-sdk-checksum-algorithm": "SHA256",
			},
		)
		wPart := doRequest(
			h,
			newRequest(
				http.MethodPut,
				fmt.Sprintf(
					"http://example.test/mp-gap/checksum?uploadId=%s&partNumber=1",
					uploadID,
				),
				"part",
				map[string]string{"Authorization": authHeader("minis3-access-key")},
			),
		)
		requireStatus(t, wPart, http.StatusOK)
		partETag := wPart.Header().Get("ETag")

		wBadPartDigest := doRequest(
			h,
			newRequest(
				http.MethodPost,
				fmt.Sprintf("http://example.test/mp-gap/checksum?uploadId=%s", uploadID),
				`<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>`+partETag+`</ETag><ChecksumSHA256>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</ChecksumSHA256></Part></CompleteMultipartUpload>`,
				map[string]string{"Authorization": authHeader("minis3-access-key")},
			),
		)
		requireStatus(t, wBadPartDigest, http.StatusBadRequest)
		requireS3ErrorCode(t, wBadPartDigest, "InvalidPart")

		uploadID2 := createMultipartUpload(
			t,
			h,
			"mp-gap",
			"checksum2",
			map[string]string{
				"Authorization":            authHeader("minis3-access-key"),
				"x-amz-checksum-algorithm": "SHA256",
			},
		)
		wPart2 := doRequest(
			h,
			newRequest(
				http.MethodPut,
				fmt.Sprintf(
					"http://example.test/mp-gap/checksum2?uploadId=%s&partNumber=1",
					uploadID2,
				),
				"part-2",
				map[string]string{"Authorization": authHeader("minis3-access-key")},
			),
		)
		requireStatus(t, wPart2, http.StatusOK)
		partETag2 := wPart2.Header().Get("ETag")

		wHeaderBadDigest := doRequest(
			h,
			newRequest(
				http.MethodPost,
				fmt.Sprintf("http://example.test/mp-gap/checksum2?uploadId=%s", uploadID2),
				`<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>`+partETag2+`</ETag><ChecksumSHA256>`+wPart2.Header().
					Get("x-amz-checksum-sha256")+
					`</ChecksumSHA256></Part></CompleteMultipartUpload>`,
				map[string]string{
					"Authorization":         authHeader("minis3-access-key"),
					"x-amz-checksum-sha256": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
				},
			),
		)
		requireStatus(t, wHeaderBadDigest, http.StatusBadRequest)
		requireS3ErrorCode(t, wHeaderBadDigest, "BadDigest")

		uploadID3 := createMultipartUpload(
			t,
			h,
			"mp-gap",
			"missing-part",
			map[string]string{
				"Authorization":            authHeader("minis3-access-key"),
				"x-amz-checksum-algorithm": "SHA256",
			},
		)
		wMissingPart := doRequest(
			h,
			newRequest(
				http.MethodPost,
				fmt.Sprintf("http://example.test/mp-gap/missing-part?uploadId=%s", uploadID3),
				`<CompleteMultipartUpload><Part><PartNumber>2</PartNumber><ETag>"x"</ETag></Part></CompleteMultipartUpload>`,
				map[string]string{"Authorization": authHeader("minis3-access-key")},
			),
		)
		requireStatus(t, wMissingPart, http.StatusBadRequest)
		requireS3ErrorCode(t, wMissingPart, "InvalidPart")

		uploadID4 := createMultipartUpload(
			t,
			h,
			"mp-gap",
			"unknown-algo",
			map[string]string{
				"Authorization":            authHeader("minis3-access-key"),
				"x-amz-checksum-algorithm": "SHA256",
			},
		)
		wPart4 := doRequest(
			h,
			newRequest(
				http.MethodPut,
				fmt.Sprintf(
					"http://example.test/mp-gap/unknown-algo?uploadId=%s&partNumber=1",
					uploadID4,
				),
				"part-4",
				map[string]string{"Authorization": authHeader("minis3-access-key")},
			),
		)
		requireStatus(t, wPart4, http.StatusOK)
		if err := b.UpdateUpload(uploadID4, func(up *backend.MultipartUpload) error {
			up.ChecksumAlgorithm = "UNKNOWN"
			return nil
		}); err != nil {
			t.Fatalf("UpdateUpload: %v", err)
		}
		partETag4 := wPart4.Header().Get("ETag")
		wUnknownAlgo := doRequest(
			h,
			newRequest(
				http.MethodPost,
				fmt.Sprintf("http://example.test/mp-gap/unknown-algo?uploadId=%s", uploadID4),
				`<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>`+partETag4+`</ETag></Part></CompleteMultipartUpload>`,
				map[string]string{"Authorization": authHeader("minis3-access-key")},
			),
		)
		requireStatus(t, wUnknownAlgo, http.StatusBadRequest)
		requireS3ErrorCode(t, wUnknownAlgo, "InvalidRequest")

		origComplete := h.hooks.completeMultipartUpload
		h.hooks.completeMultipartUpload = func(*Handler, string, string, string, []backend.CompletePart, backend.CompletionCheck) (*backend.Object, error) {
			return nil, backend.ErrBadDigest
		}
		t.Cleanup(func() {
			h.hooks.completeMultipartUpload = origComplete
		})
		wCompleteBadDigest := doRequest(
			h,
			newRequest(
				http.MethodPost,
				"http://example.test/mp-gap/complete-hook?uploadId=u-hook",
				completeBody,
				map[string]string{"Authorization": authHeader("minis3-access-key")},
			),
		)
		requireStatus(t, wCompleteBadDigest, http.StatusBadRequest)
		requireS3ErrorCode(t, wCompleteBadDigest, "BadDigest")
		h.hooks.completeMultipartUpload = origComplete
	})
}

func TestCoverageGapObjectBranches(t *testing.T) {
	t.Parallel()
	t.Run("checksum response helpers and torrent", func(t *testing.T) {
		w := httptest.NewRecorder()
		setChecksumResponseHeaders(w, &backend.Object{
			ChecksumType:      "FULL_OBJECT",
			ChecksumCRC64NVME: "crc64",
		})
		if got := w.Header().Get("x-amz-checksum-type"); got != "FULL_OBJECT" {
			t.Fatalf("x-amz-checksum-type = %q, want FULL_OBJECT", got)
		}
		if got := w.Header().Get("x-amz-checksum-crc64nvme"); got != "crc64" {
			t.Fatalf("x-amz-checksum-crc64nvme = %q, want crc64", got)
		}
		setPartChecksumResponseHeaders(w, "FULL_OBJECT", nil)

		h, b := newTestHandler(t)
		mustCreateBucket(t, b, "obj-gap")
		mustPutObject(t, b, "obj-gap", "k", "v")
		wTorrent := doRequest(
			h,
			newRequest(http.MethodGet, "http://example.test/obj-gap/k?torrent", "", nil),
		)
		requireStatus(t, wTorrent, http.StatusMethodNotAllowed)
		requireS3ErrorCode(t, wTorrent, "MethodNotAllowed")
	})

	t.Run("put object and copy acl branches", func(t *testing.T) {
		h, b := newTestHandler(t)
		mustCreateBucket(t, b, "obj-put")
		b.SetBucketOwner("obj-put", "minis3-access-key")
		if err := b.PutBucketACL(
			"obj-put",
			backend.CannedACLToPolicy("public-read-write"),
		); err != nil {
			t.Fatalf("PutBucketACL failed: %v", err)
		}
		if err := b.PutBucketACL("obj-put", backend.CannedACLToPolicy("private")); err != nil {
			t.Fatalf("PutBucketACL obj-put private failed: %v", err)
		}

		if err := b.PutBucketOwnershipControls("obj-put", &backend.OwnershipControls{
			Rules: []backend.OwnershipControlsRule{
				{ObjectOwnership: backend.ObjectOwnershipBucketOwnerEnforced},
			},
		}); err != nil {
			t.Fatalf("PutBucketOwnershipControls enforced failed: %v", err)
		}
		wPutDenied := doRequest(
			h,
			newRequest(
				http.MethodPut,
				"http://example.test/obj-put/a",
				"v",
				map[string]string{
					"Authorization": authHeader("minis3-access-key"),
					"x-amz-acl":     "public-read",
				},
			),
		)
		requireStatus(t, wPutDenied, http.StatusBadRequest)
		requireS3ErrorCode(t, wPutDenied, "AccessControlListNotSupported")

		if err := b.PutBucketOwnershipControls("obj-put", &backend.OwnershipControls{
			Rules: []backend.OwnershipControlsRule{
				{ObjectOwnership: backend.ObjectOwnershipBucketOwnerPreferred},
			},
		}); err != nil {
			t.Fatalf("PutBucketOwnershipControls preferred failed: %v", err)
		}
		wPutOK := doRequest(
			h,
			newRequest(
				http.MethodPut,
				"http://example.test/obj-put/b",
				"v",
				map[string]string{
					"Authorization":       authHeader("minis3-access-key"),
					"x-amz-acl":           string(backend.ACLBucketOwnerFull),
					"x-amz-checksum-sha1": "ejjYy9INmTK6lI76o2S7YmUdWtQ=",
				},
			),
		)
		requireStatus(t, wPutOK, http.StatusOK)

		origPutObject := h.hooks.putObject
		h.hooks.putObject = func(*Handler, string, string, []byte, backend.PutObjectOptions) (*backend.Object, error) {
			return nil, backend.ErrBadDigest
		}
		t.Cleanup(func() {
			h.hooks.putObject = origPutObject
		})
		wPutBadDigest := doRequest(
			h,
			newRequest(
				http.MethodPut,
				"http://example.test/obj-put/c",
				"v",
				map[string]string{"Authorization": authHeader("minis3-access-key")},
			),
		)
		requireStatus(t, wPutBadDigest, http.StatusBadRequest)
		requireS3ErrorCode(t, wPutBadDigest, "BadDigest")
		h.hooks.putObject = origPutObject

		mustCreateBucket(t, b, "src-copy-gap")
		mustPutObject(t, b, "src-copy-gap", "k", "v")
		if err := b.PutObjectACL(
			"src-copy-gap",
			"k",
			"",
			backend.CannedACLToPolicy("public-read"),
		); err != nil {
			t.Fatalf("PutObjectACL source failed: %v", err)
		}

		mustCreateBucket(t, b, "dst-copy-gap")
		b.SetBucketOwner("dst-copy-gap", "minis3-access-key")
		if err := b.PutBucketACL(
			"dst-copy-gap",
			backend.CannedACLToPolicy("public-read-write"),
		); err != nil {
			t.Fatalf("PutBucketACL dst failed: %v", err)
		}
		if err := b.PutBucketACL("dst-copy-gap", backend.CannedACLToPolicy("private")); err != nil {
			t.Fatalf("PutBucketACL dst private failed: %v", err)
		}
		if err := b.PutBucketOwnershipControls("dst-copy-gap", &backend.OwnershipControls{
			Rules: []backend.OwnershipControlsRule{
				{ObjectOwnership: backend.ObjectOwnershipBucketOwnerEnforced},
			},
		}); err != nil {
			t.Fatalf("PutBucketOwnershipControls dst enforced failed: %v", err)
		}
		wCopyDenied := doRequest(
			h,
			newRequest(
				http.MethodPut,
				"http://example.test/dst-copy-gap/k",
				"",
				map[string]string{
					"Authorization":     authHeader("minis3-access-key"),
					"x-amz-copy-source": "/src-copy-gap/k",
					"x-amz-acl":         "public-read",
				},
			),
		)
		requireStatus(t, wCopyDenied, http.StatusBadRequest)
		requireS3ErrorCode(t, wCopyDenied, "AccessControlListNotSupported")

		if err := b.PutBucketOwnershipControls("dst-copy-gap", &backend.OwnershipControls{
			Rules: []backend.OwnershipControlsRule{
				{ObjectOwnership: backend.ObjectOwnershipObjectWriter},
			},
		}); err != nil {
			t.Fatalf("PutBucketOwnershipControls dst writer failed: %v", err)
		}
		origPutObjectACL := h.hooks.putObjectACL
		h.hooks.putObjectACL = func(*Handler, string, string, string, *backend.AccessControlPolicy) error {
			return backend.ErrAccessControlListNotSupported
		}
		t.Cleanup(func() {
			h.hooks.putObjectACL = origPutObjectACL
		})
		wCopyACLFail := doRequest(
			h,
			newRequest(
				http.MethodPut,
				"http://example.test/dst-copy-gap/k2?acl",
				"",
				map[string]string{
					"Authorization": authHeader("minis3-access-key"),
					"x-amz-acl":     "private",
				},
			),
		)
		requireStatus(t, wCopyACLFail, http.StatusBadRequest)
		requireS3ErrorCode(t, wCopyACLFail, "AccessControlListNotSupported")
		h.hooks.putObjectACL = origPutObjectACL

		rec := httptest.NewRecorder()
		h.writePutObjectACLError(rec, backend.ErrAccessControlListNotSupported)
		requireStatus(t, rec, http.StatusBadRequest)
		requireS3ErrorCode(t, rec, "AccessControlListNotSupported")
	})

	t.Run("delete objects and get object attributes branches", func(t *testing.T) {
		h, b := newTestHandler(t)
		mustCreateBucket(t, b, "obj-attrs-gap")
		mustPutObject(t, b, "obj-attrs-gap", "k", "abc")
		if err := b.SetBucketVersioning(
			"obj-attrs-gap",
			backend.VersioningEnabled,
			backend.MFADeleteDisabled,
		); err != nil {
			t.Fatalf("SetBucketVersioning failed: %v", err)
		}
		if _, err := b.DeleteObject("obj-attrs-gap", "only-delete-marker", false); err != nil {
			t.Fatalf("DeleteObject only-delete-marker failed: %v", err)
		}

		wDeleteWithPrecond := doRequest(
			h,
			newRequest(
				http.MethodDelete,
				"http://example.test/obj-attrs-gap/only-delete-marker",
				"",
				map[string]string{"If-Match": `"mismatch"`},
			),
		)
		requireStatus(t, wDeleteWithPrecond, http.StatusNotFound)
		requireS3ErrorCode(t, wDeleteWithPrecond, "NoSuchKey")

		mustPutObject(t, b, "obj-attrs-gap", "precond", "v")
		wDeletePrecondFail := doRequest(
			h,
			newRequest(
				http.MethodDelete,
				"http://example.test/obj-attrs-gap/precond",
				"",
				map[string]string{"If-Match": `"other"`},
			),
		)
		requireStatus(t, wDeletePrecondFail, http.StatusPreconditionFailed)
		requireS3ErrorCode(t, wDeletePrecondFail, "PreconditionFailed")

		etagMismatchBody := `<Delete><Object><Key>precond</Key><ETag>"other"</ETag></Object></Delete>`
		wDeleteObjects := doRequest(
			h,
			newRequest(
				http.MethodPost,
				"http://example.test/obj-attrs-gap?delete",
				etagMismatchBody,
				nil,
			),
		)
		requireStatus(t, wDeleteObjects, http.StatusOK)
		if !bytes.Contains(wDeleteObjects.Body.Bytes(), []byte("<Code>PreconditionFailed</Code>")) {
			t.Fatalf(
				"expected PreconditionFailed in DeleteObjects response: %s",
				wDeleteObjects.Body.String(),
			)
		}

		mustUpdateObject(t, b, "obj-attrs-gap", "k", func(obj *backend.Object) {
			obj.Parts = []backend.ObjectPart{{
				PartNumber:        1,
				Size:              10,
				ChecksumCRC32:     "c1",
				ChecksumCRC32C:    "c2",
				ChecksumCRC64NVME: "c3",
				ChecksumSHA1:      "c4",
				ChecksumSHA256:    "c5",
			}}
		})

		wAttrsHeaderFallback := doRequest(
			h,
			newRequest(
				http.MethodGet,
				"http://example.test/obj-attrs-gap/k?attributes",
				"",
				map[string]string{
					"x-amz-object-attributes":  "ObjectParts,Checksum",
					"x-amz-max-parts":          "0",
					"x-amz-part-number-marker": "0",
				},
			),
		)
		requireStatus(t, wAttrsHeaderFallback, http.StatusOK)
		if !bytes.Contains(wAttrsHeaderFallback.Body.Bytes(), []byte("<ObjectParts>")) {
			t.Fatalf(
				"expected ObjectParts in attributes response: %s",
				wAttrsHeaderFallback.Body.String(),
			)
		}

		wAttrsMarkerLoop := doRequest(
			h,
			newRequest(
				http.MethodGet,
				"http://example.test/obj-attrs-gap/k?attributes",
				"",
				map[string]string{
					"x-amz-object-attributes":  "ObjectParts",
					"x-amz-part-number-marker": "1",
				},
			),
		)
		requireStatus(t, wAttrsMarkerLoop, http.StatusOK)
		if bytes.Contains(wAttrsMarkerLoop.Body.Bytes(), []byte("<PartNumber>")) {
			t.Fatalf(
				"expected no parts after part-number-marker=1, got: %s",
				wAttrsMarkerLoop.Body.String(),
			)
		}
	})
}

// pendingBatchCount returns the number of buffered server access log
// batches, for asserting emit/flush effects in branch tests.
func pendingBatchCount(h *Handler) int {
	h.loggingMu.Lock()
	defer h.loggingMu.Unlock()
	return len(h.pendingLogBatches)
}

func TestCoverageGapRemainingServiceHandlerBucketMultipartObject(t *testing.T) {
	t.Parallel()
	t.Run("service iam fallback and marshal branches", func(t *testing.T) {
		h, _ := newTestHandler(t)

		origOwner := h.hooks.ownerForAccessKey
		origMarshal := h.hooks.xmlMarshal
		t.Cleanup(func() {
			h.hooks.ownerForAccessKey = origOwner
			h.hooks.xmlMarshal = origMarshal
		})

		h.hooks.ownerForAccessKey = func(string) *backend.Owner { return nil }
		wNilOwner := doRequest(
			h,
			newRequest(http.MethodGet, "http://example.test/?Action=GetUser", "", map[string]string{
				"Authorization": authHeader("unknown"),
			}),
		)
		requireStatus(t, wNilOwner, http.StatusOK)

		h.hooks.ownerForAccessKey = func(string) *backend.Owner {
			return &backend.Owner{ID: "id-only", DisplayName: ""}
		}
		wEmptyName := doRequest(
			h,
			newRequest(http.MethodGet, "http://example.test/?Action=GetUser", "", map[string]string{
				"Authorization": authHeader("unknown"),
			}),
		)
		requireStatus(t, wEmptyName, http.StatusOK)
		if !bytes.Contains(wEmptyName.Body.Bytes(), []byte("<UserName>user</UserName>")) {
			t.Fatalf("expected fallback username in body: %s", wEmptyName.Body.String())
		}

		h.hooks.ownerForAccessKey = origOwner
		h.hooks.xmlMarshal = func(any) ([]byte, error) { return nil, errors.New("marshal boom") }
		wMarshalErr := doRequest(
			h,
			newRequest(http.MethodGet, "http://example.test/?Action=GetUser", "", map[string]string{
				"Authorization": authHeader("iam-access-key"),
			}),
		)
		requireS3ErrorCode(t, wMarshalErr, "InternalError")
	})

	t.Run("handler logging and checkAccess remaining branches", func(t *testing.T) {
		h, b := newTestHandler(t)
		mustCreateBucket(t, b, "src-h2")
		mustCreateBucket(t, b, "dst-h2")
		b.SetBucketOwner("src-h2", "minis3-access-key")
		b.SetBucketOwner("dst-h2", "minis3-access-key")
		owner := backend.OwnerForAccessKey("minis3-access-key")
		if owner == nil {
			t.Fatal("owner must not be nil")
			return
		}
		mustPutBucketPolicy(
			t,
			b,
			"dst-h2",
			allowLoggingPolicy("src-h2", "dst-h2", "logs/", owner.ID),
		)

		origOwner := h.hooks.ownerForAccessKey
		origGetBucketForLogging := h.hooks.getBucketForLogging
		origRequestURI := h.hooks.requestURIForLogging
		origGetBucketLogging := h.hooks.getBucketLogging
		origGetBucketACL := h.hooks.getBucketACLForAccessCheck
		t.Cleanup(func() {
			h.hooks.ownerForAccessKey = origOwner
			h.hooks.getBucketForLogging = origGetBucketForLogging
			h.hooks.requestURIForLogging = origRequestURI
			h.hooks.getBucketLogging = origGetBucketLogging
			h.hooks.getBucketACLForAccessCheck = origGetBucketACL
		})

		h.hooks.ownerForAccessKey = func(string) *backend.Owner { return nil }
		if got := h.tenantFromAccessKey("tenant-access-key"); got != "" {
			t.Fatalf("tenantFromAccessKey with nil owner = %q, want empty", got)
		}
		h.hooks.ownerForAccessKey = origOwner

		h.hooks.getBucketLogging = func(*Handler, string) (*backend.BucketLoggingStatus, error) {
			return &backend.BucketLoggingStatus{
				LoggingEnabled: &backend.LoggingEnabled{
					TargetBucket: "dst-h2",
					TargetPrefix: "logs/",
				},
			}, nil
		}
		h.hooks.getBucketForLogging = func(*Handler, string) (*backend.Bucket, bool) {
			return nil, false
		}
		reqMissingSrc := newRequest(http.MethodGet, "http://example.test/src-h2/k", "", nil)
		h.emitServerAccessLog(reqMissingSrc, http.StatusOK, 1, "r", "h")
		h.hooks.getBucketForLogging = origGetBucketForLogging
		if got := pendingBatchCount(h); got != 0 {
			t.Fatalf("missing source bucket buffered %d batches, want 0", got)
		}

		h.hooks.getBucketLogging = func(*Handler, string) (*backend.BucketLoggingStatus, error) {
			return &backend.BucketLoggingStatus{
				LoggingEnabled: &backend.LoggingEnabled{
					TargetBucket: "",
					TargetPrefix: "logs/",
				},
			}, nil
		}
		reqEmptyTarget := newRequest(http.MethodGet, "http://example.test/src-h2/k", "", nil)
		h.emitServerAccessLog(reqEmptyTarget, http.StatusOK, 1, "r", "h")
		if got := pendingBatchCount(h); got != 0 {
			t.Fatalf("empty target bucket buffered %d batches, want 0", got)
		}

		h.hooks.getBucketLogging = func(*Handler, string) (*backend.BucketLoggingStatus, error) {
			return &backend.BucketLoggingStatus{
				LoggingEnabled: &backend.LoggingEnabled{
					TargetBucket: "dst-h2",
					TargetPrefix: "logs/",
				},
			}, nil
		}
		h.hooks.requestURIForLogging = func(*http.Request) string { return "" }
		reqEmit := newRequest(
			http.MethodGet,
			"http://example.test/src-h2/k?X-Amz-Signature=s",
			"",
			nil,
		)
		reqEmit.RemoteAddr = ""
		h.emitServerAccessLog(reqEmit, http.StatusOK, 1, "r", "h")
		h.hooks.requestURIForLogging = origRequestURI
		if got := pendingBatchCount(h); got != 1 {
			t.Fatalf("empty request URI buffered %d batches, want 1", got)
		}

		h.hooks.getBucketLogging = func(*Handler, string) (*backend.BucketLoggingStatus, error) {
			return &backend.BucketLoggingStatus{
				LoggingEnabled: &backend.LoggingEnabled{
					TargetBucket: "dst-h2",
					TargetPrefix: "logs/",
					TargetObjectKeyFormat: &backend.TargetObjectKeyFormat{
						PartitionedPrefix: &backend.PartitionedPrefix{
							PartitionDateSource: "DeliveryTime",
						},
					},
				},
			}, nil
		}
		reqPartitioned := newRequest(http.MethodGet, "http://example.test/src-h2/k", "", nil)
		reqPartitioned.RemoteAddr = ""
		h.emitServerAccessLog(reqPartitioned, http.StatusOK, 1, "r", "h")
		h.hooks.getBucketLogging = origGetBucketLogging
		if got := pendingBatchCount(h); got != 2 {
			t.Fatalf("partitioned prefix buffered %d batches total, want 2", got)
		}

		// not-due branch
		h.loggingMu.Lock()
		h.pendingLogBatches["not-due"] = &serverAccessLogBatch{
			TargetBucket: "dst-h2",
			TargetPrefix: "logs/",
			FirstEventAt: time.Now().UTC(),
			Entries: []serverAccessLogEntry{{
				SourceBucket: "src-h2",
				Line:         "l",
			}},
		}
		h.loggingMu.Unlock()
		if err := h.flushServerAccessLogsIfDue("src-h2"); err != nil {
			t.Fatalf("flush not-due failed: %v", err)
		}

		// flush error branch
		h.loggingMu.Lock()
		h.pendingLogBatches["denied"] = &serverAccessLogBatch{
			TargetBucket: "dst-denied-h2",
			TargetPrefix: "logs/",
			FirstEventAt: time.Now().UTC().Add(-10 * time.Second),
			Entries: []serverAccessLogEntry{{
				SourceBucket: "src-h2",
				Line:         "l",
			}},
		}
		h.loggingMu.Unlock()
		if err := h.flushServerAccessLogsIfDue("src-h2"); err != nil {
			t.Fatalf("flushServerAccessLogsIfDue denied branch failed: %v", err)
		}

		// flush partitioned object key path
		partitionedKey, err := h.flushServerAccessLogBatch(&serverAccessLogBatch{
			TargetBucket: "dst-h2",
			TargetPrefix: "logs/",
			ObjectKeyFormat: &backend.TargetObjectKeyFormat{
				PartitionedPrefix: &backend.PartitionedPrefix{PartitionDateSource: "EventTime"},
			},
			Entries: []serverAccessLogEntry{{
				SourceBucket: "src-h2",
				Line:         "line",
			}},
		}, time.Now().UTC())
		if err != nil {
			t.Fatalf("flushServerAccessLogBatch partitioned failed: %v", err)
		}
		if !strings.Contains(partitionedKey, "/default/") {
			t.Fatalf("partitioned log key = %q, want /default/ layout", partitionedKey)
		}

		reqPutObj := newRequest(http.MethodPut, "http://example.test/src-h2/k", "", nil)
		if got := mapRequestToLoggingOperation(reqPutObj, "k"); got != "REST.PUT.OBJECT" {
			t.Fatalf("mapRequestToLoggingOperation put object = %q, want REST.PUT.OBJECT", got)
		}

		allowPolicy := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::src-h2/*"}]}`
		mustPutBucketPolicy(t, b, "src-h2", allowPolicy)
		if got := h.loggingACLRequired(
			newRequest(http.MethodGet, "http://example.test/src-h2/k", "", nil),
			"src-h2",
			"k",
		); got != "-" {
			t.Fatalf("loggingACLRequired policy allow = %q, want -", got)
		}
		mustPutBucketPolicy(
			t,
			b,
			"src-h2",
			`{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":{"AWS":"arn:aws:iam::000000000000:root"},"Action":"s3:GetObject","Resource":"*"}]}`,
		)
		if got := h.loggingACLRequired(
			newRequest(http.MethodGet, "http://example.test/src-h2/k", "", map[string]string{
				"Authorization": authHeader("root-access-key"),
			}),
			"src-h2",
			"k",
		); got != "-" {
			t.Fatalf("loggingACLRequired non-owner fallback = %q, want -", got)
		}

		h.hooks.getBucketACLForAccessCheck = func(*Handler, string) (*backend.AccessControlPolicy, error) {
			return nil, errors.New("acl read failed")
		}
		if ok := h.checkAccess(
			newRequest(http.MethodGet, "http://example.test/src-h2", "", map[string]string{
				"Authorization": authHeader("root-access-key"),
			}),
			"src-h2",
			"s3:GetBucketOwnershipControls",
			"",
		); ok {
			t.Fatal("checkAccess should fail when bucket ACL read fails (get)")
		}
		if ok := h.checkAccess(
			newRequest(http.MethodPut, "http://example.test/src-h2", "", map[string]string{
				"Authorization": authHeader("root-access-key"),
			}),
			"src-h2",
			"s3:PutBucketOwnershipControls",
			"",
		); ok {
			t.Fatal("checkAccess should fail when bucket ACL read fails (put)")
		}
		h.hooks.getBucketACLForAccessCheck = origGetBucketACL

		if err := b.PutBucketOwnershipControls("src-h2", &backend.OwnershipControls{
			Rules: []backend.OwnershipControlsRule{
				{ObjectOwnership: backend.ObjectOwnershipBucketOwnerEnforced},
			},
		}); err != nil {
			t.Fatalf("PutBucketOwnershipControls enforced failed: %v", err)
		}
		if ok := h.checkAccess(
			newRequest(http.MethodGet, "http://example.test/src-h2/k", "", map[string]string{
				"Authorization": authHeader("root-access-key"),
			}),
			"src-h2",
			"s3:GetObject",
			"k",
		); ok {
			t.Fatal("checkAccess should deny on BucketOwnerEnforced without policy allow")
		}
	})

	t.Run("bucket ownership/logging control handler branches", func(t *testing.T) {
		h, b := newTestHandler(t)
		mustCreateBucket(t, b, "ctl")
		b.SetBucketOwner("ctl", "minis3-access-key")

		// denied branches
		for _, tc := range []struct {
			method string
			target string
		}{
			{http.MethodPut, "http://example.test/ctl?ownershipControls"},
			{http.MethodDelete, "http://example.test/ctl?ownershipControls"},
			{http.MethodPut, "http://example.test/ctl?requestPayment"},
			{http.MethodPut, "http://example.test/ctl?logging"},
			{http.MethodDelete, "http://example.test/ctl?logging"},
		} {
			w := doRequest(h, newRequest(tc.method, tc.target, `<x/>`, nil))
			requireStatus(t, w, http.StatusForbidden)
			requireS3ErrorCode(t, w, "AccessDenied")
		}

		// create bucket ownership success path (requestedOwnership -> PutBucketOwnershipControls success)
		wCreateWithOwnership := doRequest(
			h,
			newRequest(
				http.MethodPut,
				"http://example.test/created-own-success",
				"",
				map[string]string{
					"Authorization":          authHeader("minis3-access-key"),
					"x-amz-object-ownership": backend.ObjectOwnershipBucketOwnerPreferred,
				},
			),
		)
		requireStatus(t, wCreateWithOwnership, http.StatusOK)

		origCreate := h.hooks.createBucket
		h.hooks.createBucket = func(*Handler, string, backend.CreateBucketOptions) error {
			return errors.New("create ownership boom")
		}
		t.Cleanup(func() {
			h.hooks.createBucket = origCreate
		})
		wCreateWithOwnershipErr := doRequest(
			h,
			newRequest(
				http.MethodPut,
				"http://example.test/created-own-fail",
				"",
				map[string]string{
					"Authorization":          authHeader("minis3-access-key"),
					"x-amz-object-ownership": backend.ObjectOwnershipBucketOwnerPreferred,
				},
			),
		)
		requireStatus(t, wCreateWithOwnershipErr, http.StatusInternalServerError)
		requireS3ErrorCode(t, wCreateWithOwnershipErr, "InternalError")
		h.hooks.createBucket = origCreate

		wNoBucketPutOwnership := doRequest(
			h,
			newRequest(
				http.MethodPut,
				"http://example.test/no-bucket-ctl?ownershipControls",
				`<OwnershipControls><Rule><ObjectOwnership>BucketOwnerPreferred</ObjectOwnership></Rule></OwnershipControls>`,
				map[string]string{"Authorization": authHeader("minis3-access-key")},
			),
		)
		requireStatus(t, wNoBucketPutOwnership, http.StatusNotFound)
		requireS3ErrorCode(t, wNoBucketPutOwnership, "NoSuchBucket")

		wNoBucketPutLogging := doRequest(
			h,
			newRequest(
				http.MethodPut,
				"http://example.test/no-bucket-ctl?logging",
				`<BucketLoggingStatus/>`,
				map[string]string{"Authorization": authHeader("minis3-access-key")},
			),
		)
		requireStatus(t, wNoBucketPutLogging, http.StatusNotFound)
		requireS3ErrorCode(t, wNoBucketPutLogging, "NoSuchBucket")

		origGetOwnership := h.hooks.getBucketOwnershipControls
		origPutOwnership := h.hooks.putBucketOwnershipControls
		origDeleteOwnership := h.hooks.deleteBucketOwnershipControls
		origGetPayment := h.hooks.getBucketRequestPayment
		origPutPayment := h.hooks.putBucketRequestPayment
		origGetLogging := h.hooks.getBucketLogging
		origPutLogging := h.hooks.putBucketLogging
		origDeleteLogging := h.hooks.deleteBucketLogging
		origMarshal := h.hooks.xmlMarshal
		t.Cleanup(func() {
			h.hooks.getBucketOwnershipControls = origGetOwnership
			h.hooks.putBucketOwnershipControls = origPutOwnership
			h.hooks.deleteBucketOwnershipControls = origDeleteOwnership
			h.hooks.getBucketRequestPayment = origGetPayment
			h.hooks.putBucketRequestPayment = origPutPayment
			h.hooks.getBucketLogging = origGetLogging
			h.hooks.putBucketLogging = origPutLogging
			h.hooks.deleteBucketLogging = origDeleteLogging
			h.hooks.xmlMarshal = origMarshal
		})

		if err := b.PutBucketOwnershipControls("ctl", &backend.OwnershipControls{
			Rules: []backend.OwnershipControlsRule{
				{ObjectOwnership: backend.ObjectOwnershipBucketOwnerPreferred},
			},
		}); err != nil {
			t.Fatalf("PutBucketOwnershipControls setup failed: %v", err)
		}

		h.hooks.getBucketOwnershipControls = func(*Handler, string) (*backend.OwnershipControls, error) {
			return nil, errors.New("get ownership boom")
		}
		wGetOwnershipErr := doRequest(
			h,
			newRequest(
				http.MethodGet,
				"http://example.test/ctl?ownershipControls",
				"",
				map[string]string{"Authorization": authHeader("minis3-access-key")},
			),
		)
		requireStatus(t, wGetOwnershipErr, http.StatusInternalServerError)
		requireS3ErrorCode(t, wGetOwnershipErr, "InternalError")
		h.hooks.getBucketOwnershipControls = origGetOwnership

		h.hooks.xmlMarshal = func(any) ([]byte, error) { return nil, errors.New("marshal boom") }
		wGetOwnershipMarshal := doRequest(
			h,
			newRequest(
				http.MethodGet,
				"http://example.test/ctl?ownershipControls",
				"",
				map[string]string{"Authorization": authHeader("minis3-access-key")},
			),
		)
		requireS3ErrorCode(t, wGetOwnershipMarshal, "InternalError")
		h.hooks.xmlMarshal = origMarshal

		h.hooks.putBucketOwnershipControls = func(*Handler, string, *backend.OwnershipControls) error {
			return errors.New("put ownership boom")
		}
		wPutOwnershipErr := doRequest(
			h,
			newRequest(
				http.MethodPut,
				"http://example.test/ctl?ownershipControls",
				`<OwnershipControls><Rule><ObjectOwnership>BucketOwnerPreferred</ObjectOwnership></Rule></OwnershipControls>`,
				map[string]string{"Authorization": authHeader("minis3-access-key")},
			),
		)
		requireStatus(t, wPutOwnershipErr, http.StatusInternalServerError)
		requireS3ErrorCode(t, wPutOwnershipErr, "InternalError")
		h.hooks.putBucketOwnershipControls = origPutOwnership

		h.hooks.deleteBucketOwnershipControls = func(*Handler, string) error {
			return errors.New("delete ownership boom")
		}
		wDeleteOwnershipErr := doRequest(
			h,
			newRequest(
				http.MethodDelete,
				"http://example.test/ctl?ownershipControls",
				"",
				map[string]string{"Authorization": authHeader("minis3-access-key")},
			),
		)
		requireStatus(t, wDeleteOwnershipErr, http.StatusInternalServerError)
		requireS3ErrorCode(t, wDeleteOwnershipErr, "InternalError")
		h.hooks.deleteBucketOwnershipControls = origDeleteOwnership

		h.hooks.getBucketRequestPayment = func(*Handler, string) (*backend.RequestPaymentConfiguration, error) {
			return nil, errors.New("get payment boom")
		}
		wGetPaymentErr := doRequest(
			h,
			newRequest(
				http.MethodGet,
				"http://example.test/ctl?requestPayment",
				"",
				map[string]string{"Authorization": authHeader("minis3-access-key")},
			),
		)
		requireStatus(t, wGetPaymentErr, http.StatusInternalServerError)
		requireS3ErrorCode(t, wGetPaymentErr, "InternalError")
		h.hooks.getBucketRequestPayment = origGetPayment

		h.hooks.xmlMarshal = func(any) ([]byte, error) { return nil, errors.New("marshal boom") }
		wGetPaymentMarshal := doRequest(
			h,
			newRequest(
				http.MethodGet,
				"http://example.test/ctl?requestPayment",
				"",
				map[string]string{"Authorization": authHeader("minis3-access-key")},
			),
		)
		requireS3ErrorCode(t, wGetPaymentMarshal, "InternalError")
		h.hooks.xmlMarshal = origMarshal

		h.hooks.putBucketRequestPayment = func(*Handler, string, *backend.RequestPaymentConfiguration) error {
			return errors.New("put payment boom")
		}
		wPutPaymentErr := doRequest(
			h,
			newRequest(
				http.MethodPut,
				"http://example.test/ctl?requestPayment",
				`<RequestPaymentConfiguration><Payer>BucketOwner</Payer></RequestPaymentConfiguration>`,
				map[string]string{"Authorization": authHeader("minis3-access-key")},
			),
		)
		requireStatus(t, wPutPaymentErr, http.StatusInternalServerError)
		requireS3ErrorCode(t, wPutPaymentErr, "InternalError")
		h.hooks.putBucketRequestPayment = origPutPayment

		h.hooks.getBucketLogging = func(*Handler, string) (*backend.BucketLoggingStatus, error) {
			return nil, errors.New("get logging boom")
		}
		wGetLoggingErr := doRequest(
			h,
			newRequest(
				http.MethodGet,
				"http://example.test/ctl?logging",
				"",
				map[string]string{"Authorization": authHeader("minis3-access-key")},
			),
		)
		requireStatus(t, wGetLoggingErr, http.StatusInternalServerError)
		requireS3ErrorCode(t, wGetLoggingErr, "InternalError")
		h.hooks.getBucketLogging = origGetLogging

		h.hooks.xmlMarshal = func(any) ([]byte, error) { return nil, errors.New("marshal boom") }
		wGetLoggingMarshal := doRequest(
			h,
			newRequest(
				http.MethodGet,
				"http://example.test/ctl?logging",
				"",
				map[string]string{"Authorization": authHeader("minis3-access-key")},
			),
		)
		requireS3ErrorCode(t, wGetLoggingMarshal, "InternalError")
		h.hooks.xmlMarshal = origMarshal

		h.hooks.putBucketLogging = func(*Handler, string, *backend.BucketLoggingStatus) error {
			return backend.ErrBucketNotFound
		}
		wPutLoggingNoBucket := doRequest(
			h,
			newRequest(
				http.MethodPut,
				"http://example.test/ctl?logging",
				`<BucketLoggingStatus/>`,
				map[string]string{"Authorization": authHeader("minis3-access-key")},
			),
		)
		requireStatus(t, wPutLoggingNoBucket, http.StatusNotFound)
		requireS3ErrorCode(t, wPutLoggingNoBucket, "NoSuchBucket")

		h.hooks.putBucketLogging = func(*Handler, string, *backend.BucketLoggingStatus) error {
			return backend.ErrObjectNotFound
		}
		wPutLoggingNoKey := doRequest(
			h,
			newRequest(
				http.MethodPut,
				"http://example.test/ctl?logging",
				`<BucketLoggingStatus/>`,
				map[string]string{"Authorization": authHeader("minis3-access-key")},
			),
		)
		requireStatus(t, wPutLoggingNoKey, http.StatusBadRequest)
		requireS3ErrorCode(t, wPutLoggingNoKey, "InvalidTargetBucketForLogging")

		h.hooks.putBucketLogging = func(*Handler, string, *backend.BucketLoggingStatus) error {
			return errors.New("put logging boom")
		}
		wPutLoggingErr := doRequest(
			h,
			newRequest(
				http.MethodPut,
				"http://example.test/ctl?logging",
				`<BucketLoggingStatus/>`,
				map[string]string{"Authorization": authHeader("minis3-access-key")},
			),
		)
		requireStatus(t, wPutLoggingErr, http.StatusInternalServerError)
		requireS3ErrorCode(t, wPutLoggingErr, "InternalError")
		h.hooks.putBucketLogging = origPutLogging

		h.hooks.deleteBucketLogging = func(*Handler, string) error {
			return errors.New("delete logging boom")
		}
		wDeleteLoggingErr := doRequest(
			h,
			newRequest(
				http.MethodDelete,
				"http://example.test/ctl?logging",
				"",
				map[string]string{"Authorization": authHeader("minis3-access-key")},
			),
		)
		requireStatus(t, wDeleteLoggingErr, http.StatusMethodNotAllowed)
		requireS3ErrorCode(t, wDeleteLoggingErr, "MethodNotAllowed")
	})

	t.Run("post object form and remaining multipart/object branches", func(t *testing.T) {
		h, b := newTestHandler(t)
		mustCreateBucket(t, b, "post-gap")
		b.SetBucketOwner("post-gap", "minis3-access-key")
		// Anonymous form uploads need s3:PutObject.
		if err := b.PutBucketPolicy(
			"post-gap",
			`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:PutObject","Resource":"arn:aws:s3:::post-gap/*"}]}`,
			false,
		); err != nil {
			t.Fatalf("PutBucketPolicy post-gap failed: %v", err)
		}

		origOwner := h.hooks.ownerForAccessKey
		origPostPutACL := h.hooks.postObjectPutACL
		origPutObjectACL := h.hooks.putObjectACL
		t.Cleanup(func() {
			h.hooks.ownerForAccessKey = origOwner
			h.hooks.postObjectPutACL = origPostPutACL
			h.hooks.putObjectACL = origPutObjectACL
		})

		if err := b.PutBucketOwnershipControls("post-gap", &backend.OwnershipControls{
			Rules: []backend.OwnershipControlsRule{
				{ObjectOwnership: backend.ObjectOwnershipBucketOwnerEnforced},
			},
		}); err != nil {
			t.Fatalf("PutBucketOwnershipControls enforced failed: %v", err)
		}
		reqPostACLUnsupported := makeMultipartReqWithFilename(
			t,
			"http://example.test/post-gap",
			map[string]string{"key": "k1", "acl": "public-read"},
			"file",
			"f.txt",
			"body",
		)
		wPostACLUnsupported := doRequest(h, reqPostACLUnsupported)
		requireStatus(t, wPostACLUnsupported, http.StatusBadRequest)
		requireS3ErrorCode(t, wPostACLUnsupported, "AccessControlListNotSupported")

		reqPostBOEOk := makeMultipartReqWithFilename(
			t,
			"http://example.test/post-gap",
			map[string]string{"key": "k2", "acl": string(backend.ACLBucketOwnerFull)},
			"file",
			"f.txt",
			"body",
		)
		wPostBOEOk := doRequest(h, reqPostBOEOk)
		requireStatus(t, wPostBOEOk, http.StatusNoContent)

		if err := b.PutBucketOwnershipControls("post-gap", &backend.OwnershipControls{
			Rules: []backend.OwnershipControlsRule{
				{ObjectOwnership: backend.ObjectOwnershipBucketOwnerPreferred},
			},
		}); err != nil {
			t.Fatalf("PutBucketOwnershipControls preferred failed: %v", err)
		}
		reqPostPreferred := makeMultipartReqWithFilename(
			t,
			"http://example.test/post-gap",
			map[string]string{"key": "k3", "acl": string(backend.ACLBucketOwnerFull)},
			"file",
			"f.txt",
			"body",
		)
		wPostPreferred := doRequest(h, reqPostPreferred)
		requireStatus(t, wPostPreferred, http.StatusNoContent)

		if err := b.PutBucketOwnershipControls("post-gap", &backend.OwnershipControls{
			Rules: []backend.OwnershipControlsRule{
				{ObjectOwnership: backend.ObjectOwnershipObjectWriter},
			},
		}); err != nil {
			t.Fatalf("PutBucketOwnershipControls writer failed: %v", err)
		}
		h.hooks.postObjectPutACL = func(*Handler, string, string, string, *backend.AccessControlPolicy) error {
			return backend.ErrAccessControlListNotSupported
		}
		reqPostACLPutFail := makeMultipartReqWithFilename(
			t,
			"http://example.test/post-gap",
			map[string]string{"key": "k4", "acl": "public-read"},
			"file",
			"f.txt",
			"body",
		)
		wPostACLPutFail := doRequest(h, reqPostACLPutFail)
		requireStatus(t, wPostACLPutFail, http.StatusBadRequest)
		requireS3ErrorCode(t, wPostACLPutFail, "AccessControlListNotSupported")
		h.hooks.postObjectPutACL = origPostPutACL

		h.hooks.ownerForAccessKey = func(string) *backend.Owner { return nil }
		reqPostNilOwner := makeMultipartReqWithFilename(
			t,
			"http://example.test/post-gap",
			map[string]string{"key": "k5"},
			"file",
			"f.txt",
			"body",
		)
		wPostNilOwner := doRequest(h, reqPostNilOwner)
		requireStatus(t, wPostNilOwner, http.StatusNoContent)
		h.hooks.ownerForAccessKey = origOwner

		// Multipart remaining lines: BOE owner assignment and FULL_OBJECT checksum finalization.
		mustPublicWriteBucket(t, b, "mp-left", "minis3-access-key")
		if err := b.PutBucketACL("mp-left", backend.CannedACLToPolicy("private")); err != nil {
			t.Fatalf("PutBucketACL mp-left private failed: %v", err)
		}
		if err := b.PutBucketOwnershipControls("mp-left", &backend.OwnershipControls{
			Rules: []backend.OwnershipControlsRule{
				{ObjectOwnership: backend.ObjectOwnershipBucketOwnerEnforced},
			},
		}); err != nil {
			t.Fatalf("PutBucketOwnershipControls mp-left failed: %v", err)
		}
		wCreateBOE := doRequest(
			h,
			newRequest(
				http.MethodPost,
				"http://example.test/mp-left/obj?uploads",
				"",
				map[string]string{"Authorization": authHeader("minis3-access-key")},
			),
		)
		requireStatus(t, wCreateBOE, http.StatusOK)

		mustPublicWriteBucket(t, b, "mp-full", "minis3-access-key")
		uploadID := createMultipartUpload(
			t,
			h,
			"mp-full",
			"obj",
			map[string]string{
				"Authorization":            authHeader("minis3-access-key"),
				"x-amz-checksum-algorithm": "CRC32",
				"x-amz-checksum-type":      "FULL_OBJECT",
			},
		)
		wPart := doRequest(
			h,
			newRequest(
				http.MethodPut,
				fmt.Sprintf("http://example.test/mp-full/obj?uploadId=%s&partNumber=1", uploadID),
				"part-data",
				map[string]string{"Authorization": authHeader("minis3-access-key")},
			),
		)
		requireStatus(t, wPart, http.StatusOK)
		etag := wPart.Header().Get("ETag")
		wComplete := doRequest(
			h,
			newRequest(
				http.MethodPost,
				fmt.Sprintf("http://example.test/mp-full/obj?uploadId=%s", uploadID),
				`<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>`+etag+`</ETag></Part></CompleteMultipartUpload>`,
				nil,
			),
		)
		requireStatus(t, wComplete, http.StatusOK)
		if up, ok := b.GetUpload(uploadID); ok && up != nil {
			t.Fatalf("upload should be removed after complete: %s", uploadID)
		}

		// Object remaining lines.
		mustCreateBucket(t, b, "obj-left")
		b.SetBucketOwner("obj-left", "minis3-access-key")
		if err := b.PutBucketACL(
			"obj-left",
			backend.CannedACLToPolicy("public-read-write"),
		); err != nil {
			t.Fatalf("PutBucketACL obj-left failed: %v", err)
		}
		if err := b.PutBucketACL("obj-left", backend.CannedACLToPolicy("private")); err != nil {
			t.Fatalf("PutBucketACL obj-left private failed: %v", err)
		}
		if err := b.PutBucketOwnershipControls("obj-left", &backend.OwnershipControls{
			Rules: []backend.OwnershipControlsRule{
				{ObjectOwnership: backend.ObjectOwnershipBucketOwnerEnforced},
			},
		}); err != nil {
			t.Fatalf("PutBucketOwnershipControls obj-left enforced failed: %v", err)
		}
		wPutBOE := doRequest(
			h,
			newRequest(
				http.MethodPut,
				"http://example.test/obj-left/boe",
				"v",
				map[string]string{"Authorization": authHeader("minis3-access-key")},
			),
		)
		requireStatus(t, wPutBOE, http.StatusOK)

		if err := b.PutBucketOwnershipControls("obj-left", &backend.OwnershipControls{
			Rules: []backend.OwnershipControlsRule{
				{ObjectOwnership: backend.ObjectOwnershipObjectWriter},
			},
		}); err != nil {
			t.Fatalf("PutBucketOwnershipControls obj-left writer failed: %v", err)
		}
		h.hooks.ownerForAccessKey = func(string) *backend.Owner { return nil }
		wPutNilOwner := doRequest(
			h,
			newRequest(
				http.MethodPut,
				"http://example.test/obj-left/nil-owner",
				"v",
				map[string]string{"Authorization": authHeader("minis3-access-key")},
			),
		)
		requireStatus(t, wPutNilOwner, http.StatusOK)
		h.hooks.ownerForAccessKey = origOwner

		h.hooks.putObjectACL = func(*Handler, string, string, string, *backend.AccessControlPolicy) error {
			return backend.ErrAccessControlListNotSupported
		}
		wPutACLFail := doRequest(
			h,
			newRequest(
				http.MethodPut,
				"http://example.test/obj-left/acl-fail?acl",
				"",
				map[string]string{
					"Authorization": authHeader("minis3-access-key"),
					"x-amz-acl":     "private",
				},
			),
		)
		requireStatus(t, wPutACLFail, http.StatusBadRequest)
		requireS3ErrorCode(t, wPutACLFail, "AccessControlListNotSupported")
		h.hooks.putObjectACL = origPutObjectACL

		mustPutObject(t, b, "obj-left", "part", "abc")
		wBadPartNumber := doRequest(
			h,
			newRequest(
				http.MethodGet,
				"http://example.test/obj-left/part?partNumber=0",
				"",
				map[string]string{"Authorization": authHeader("minis3-access-key")},
			),
		)
		requireStatus(t, wBadPartNumber, http.StatusBadRequest)
		requireS3ErrorCode(t, wBadPartNumber, "InvalidArgument")

		wMissingPart := doRequest(
			h,
			newRequest(
				http.MethodGet,
				"http://example.test/obj-left/part?partNumber=2",
				"",
				map[string]string{"Authorization": authHeader("minis3-access-key")},
			),
		)
		requireStatus(t, wMissingPart, http.StatusRequestedRangeNotSatisfiable)
		requireS3ErrorCode(t, wMissingPart, "InvalidPartNumber")

		if err := b.SetBucketVersioning(
			"obj-left",
			backend.VersioningEnabled,
			backend.MFADeleteDisabled,
		); err != nil {
			t.Fatalf("SetBucketVersioning obj-left failed: %v", err)
		}
		if _, err := b.DeleteObject("obj-left", "dm", false); err != nil {
			t.Fatalf("DeleteObject dm#1 failed: %v", err)
		}
		if _, err := b.DeleteObject("obj-left", "dm", false); err != nil {
			t.Fatalf("DeleteObject dm#2 failed: %v", err)
		}
		wDeleteDM := doRequest(
			h,
			newRequest(
				http.MethodDelete,
				"http://example.test/obj-left/dm",
				"",
				map[string]string{"Authorization": authHeader("minis3-access-key")},
			),
		)
		requireStatus(t, wDeleteDM, http.StatusNoContent)

		mustCreateBucket(t, b, "src-left")
		mustPutObject(t, b, "src-left", "k", "v")
		if err := b.PutObjectACL(
			"src-left",
			"k",
			"",
			backend.CannedACLToPolicy("public-read"),
		); err != nil {
			t.Fatalf("PutObjectACL src-left failed: %v", err)
		}
		mustCreateBucket(t, b, "dst-left")
		b.SetBucketOwner("dst-left", "minis3-access-key")
		if err := b.PutBucketACL(
			"dst-left",
			backend.CannedACLToPolicy("public-read-write"),
		); err != nil {
			t.Fatalf("PutBucketACL dst-left failed: %v", err)
		}
		if err := b.PutBucketACL("dst-left", backend.CannedACLToPolicy("private")); err != nil {
			t.Fatalf("PutBucketACL dst-left private failed: %v", err)
		}
		if err := b.PutBucketOwnershipControls("dst-left", &backend.OwnershipControls{
			Rules: []backend.OwnershipControlsRule{
				{ObjectOwnership: backend.ObjectOwnershipBucketOwnerEnforced},
			},
		}); err != nil {
			t.Fatalf("PutBucketOwnershipControls dst-left enforced failed: %v", err)
		}
		wCopyBOE := doRequest(
			h,
			newRequest(
				http.MethodPut,
				"http://example.test/dst-left/boe",
				"",
				map[string]string{
					"Authorization":     authHeader("minis3-access-key"),
					"x-amz-copy-source": "/src-left/k",
					"x-amz-acl":         string(backend.ACLBucketOwnerFull),
				},
			),
		)
		requireStatus(t, wCopyBOE, http.StatusOK)

		if err := b.PutBucketOwnershipControls("dst-left", &backend.OwnershipControls{
			Rules: []backend.OwnershipControlsRule{
				{ObjectOwnership: backend.ObjectOwnershipBucketOwnerPreferred},
			},
		}); err != nil {
			t.Fatalf("PutBucketOwnershipControls dst-left preferred failed: %v", err)
		}
		wCopyPreferred := doRequest(
			h,
			newRequest(
				http.MethodPut,
				"http://example.test/dst-left/preferred",
				"",
				map[string]string{
					"Authorization":     authHeader("minis3-access-key"),
					"x-amz-copy-source": "/src-left/k",
					"x-amz-acl":         string(backend.ACLBucketOwnerFull),
				},
			),
		)
		requireStatus(t, wCopyPreferred, http.StatusOK)

		wAttrsDenied := doRequest(
			h,
			newRequest(
				http.MethodGet,
				"http://example.test/obj-left/part?attributes",
				"",
				map[string]string{
					"x-amz-object-attributes": "ETag",
				},
			),
		)
		requireStatus(t, wAttrsDenied, http.StatusForbidden)
		requireS3ErrorCode(t, wAttrsDenied, "AccessDenied")

		mustUpdateObject(t, b, "obj-left", "part", func(obj *backend.Object) {
			obj.Parts = []backend.ObjectPart{
				{
					PartNumber:        1,
					Size:              10,
					ChecksumCRC32:     "a",
					ChecksumCRC32C:    "b",
					ChecksumCRC64NVME: "c",
					ChecksumSHA1:      "d",
					ChecksumSHA256:    "e",
				},
				{
					PartNumber: 2,
					Size:       1,
				},
			}
		})
		wAttrsParts := doRequest(
			h,
			newRequest(
				http.MethodGet,
				"http://example.test/obj-left/part?attributes&max-parts=1&part-number-marker=0",
				"",
				map[string]string{
					"Authorization":           authHeader("minis3-access-key"),
					"x-amz-object-attributes": "ObjectParts,Checksum",
				},
			),
		)
		requireStatus(t, wAttrsParts, http.StatusOK)
		if !bytes.Contains(
			wAttrsParts.Body.Bytes(),
			[]byte("<NextPartNumberMarker>1</NextPartNumberMarker>"),
		) {
			t.Fatalf("expected NextPartNumberMarker in response: %s", wAttrsParts.Body.String())
		}
	})
}

func TestCoverageGapFlushLogPutPath(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	mustCreateBucket(t, b, "obj-flush-gap")
	b.SetBucketOwner("obj-flush-gap", "minis3-access-key")
	h.loggingMu.Lock()
	h.pendingLogBatches["flush-denied"] = &serverAccessLogBatch{
		TargetBucket: "missing-target",
		TargetPrefix: "logs/",
		FirstEventAt: time.Now().UTC().Add(-10 * time.Second),
		Entries: []serverAccessLogEntry{{
			SourceBucket: "obj-flush-gap",
			Line:         "line",
		}},
	}
	h.loggingMu.Unlock()

	w := doRequest(
		h,
		newRequest(
			http.MethodPut,
			"http://example.test/obj-flush-gap/k",
			"v",
			map[string]string{"Authorization": authHeader("minis3-access-key")},
		),
	)
	requireStatus(t, w, http.StatusOK)
}

func TestCoverageGapEmitRequestURIFallbackBranch(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	mustCreateBucket(t, b, "uri-gap")
	mustCreateBucket(t, b, "uri-gap-target")
	b.SetBucketOwner("uri-gap", "minis3-access-key")
	b.SetBucketOwner("uri-gap-target", "minis3-access-key")
	owner := backend.OwnerForAccessKey("minis3-access-key")
	if owner == nil {
		t.Fatal("owner must not be nil")
		return
	}
	mustPutBucketPolicy(
		t,
		b,
		"uri-gap-target",
		allowLoggingPolicy("uri-gap", "uri-gap-target", "logs/", owner.ID),
	)

	origGetLogging := h.hooks.getBucketLogging
	origReqURI := h.hooks.requestURIForLogging
	t.Cleanup(func() {
		h.hooks.getBucketLogging = origGetLogging
		h.hooks.requestURIForLogging = origReqURI
	})

	h.hooks.getBucketLogging = func(*Handler, string) (*backend.BucketLoggingStatus, error) {
		return &backend.BucketLoggingStatus{
			LoggingEnabled: &backend.LoggingEnabled{
				TargetBucket: "uri-gap-target",
				TargetPrefix: "logs/",
			},
		}, nil
	}
	h.hooks.requestURIForLogging = func(*http.Request) string { return "" }
	req := &http.Request{
		Method:     http.MethodGet,
		Header:     make(http.Header),
		URL:        &url.URL{Path: "/uri-gap/key"},
		RemoteAddr: "",
		Host:       "example.test",
		Proto:      "HTTP/1.1",
	}
	h.emitServerAccessLog(req, http.StatusOK, 1, "r", "h")
}

func TestCoverageGapObjectPartAndDeleteMarkerBranches(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	mustCreateBucket(t, b, "obj-part-branch")
	b.SetBucketOwner("obj-part-branch", "minis3-access-key")
	if err := b.PutBucketACL(
		"obj-part-branch",
		backend.CannedACLToPolicy("public-read-write"),
	); err != nil {
		t.Fatalf("PutBucketACL failed: %v", err)
	}
	mustPutObject(t, b, "obj-part-branch", "k", "abc")

	wInvalidPartNumber := doRequest(
		h,
		newRequest(
			http.MethodGet,
			"http://example.test/obj-part-branch/k?partNumber=abc",
			"",
			map[string]string{"Authorization": authHeader("minis3-access-key")},
		),
	)
	requireStatus(t, wInvalidPartNumber, http.StatusBadRequest)
	requireS3ErrorCode(t, wInvalidPartNumber, "InvalidArgument")

	wMissingPart := doRequest(
		h,
		newRequest(
			http.MethodGet,
			"http://example.test/obj-part-branch/k?partNumber=2",
			"",
			map[string]string{"Authorization": authHeader("minis3-access-key")},
		),
	)
	requireStatus(t, wMissingPart, http.StatusRequestedRangeNotSatisfiable)
	requireS3ErrorCode(t, wMissingPart, "InvalidPartNumber")

	if err := b.SetBucketVersioning(
		"obj-part-branch",
		backend.VersioningEnabled,
		backend.MFADeleteDisabled,
	); err != nil {
		t.Fatalf("SetBucketVersioning failed: %v", err)
	}
	mustPutObject(t, b, "obj-part-branch", "dm-live", "v")
	if _, err := b.DeleteObject("obj-part-branch", "dm-live", false); err != nil {
		t.Fatalf("DeleteObject dm-live failed: %v", err)
	}
	wDeleteLive := doRequest(
		h,
		newRequest(
			http.MethodDelete,
			"http://example.test/obj-part-branch/dm-live",
			"",
			map[string]string{"Authorization": authHeader("minis3-access-key")},
		),
	)
	requireStatus(t, wDeleteLive, http.StatusNoContent)

	if _, err := b.DeleteObject("obj-part-branch", "dm", false); err != nil {
		t.Fatalf("DeleteObject #1 failed: %v", err)
	}
	if _, err := b.DeleteObject("obj-part-branch", "dm", false); err != nil {
		t.Fatalf("DeleteObject #2 failed: %v", err)
	}
	wDelete := doRequest(
		h,
		newRequest(
			http.MethodDelete,
			"http://example.test/obj-part-branch/dm",
			"",
			map[string]string{"Authorization": authHeader("minis3-access-key")},
		),
	)
	requireStatus(t, wDelete, http.StatusNoContent)
}
