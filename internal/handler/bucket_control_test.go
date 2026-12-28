package handler

import (
	"strings"
	"testing"

	"github.com/yashikota/minis3/internal/backend"
)

func TestBucketPolicyStatusAndEncryptionDefaults(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		opts Options
	}{
		{"S3", Options{}},
		{"RGW", Options{LegacyBucketDefaults: true, Ceph: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := NewWithOptions(backend.New(), tc.opts)
			const path = "http://example.test/defaults"
			send := func(method, query, body, acl string, status int, contains string) {
				t.Helper()
				headers := map[string]string{"Authorization": authHeader("minis3-access-key")}
				if acl != "" {
					headers["x-amz-acl"] = acl
					headers["x-amz-object-ownership"] = "ObjectWriter"
				}
				w := doRequest(h, newRequest(method, path+query, body, headers))
				requireStatus(t, w, status)
				if !strings.Contains(w.Body.String(), contains) {
					t.Fatalf("expected %q in %s", contains, w.Body.String())
				}
			}
			if !tc.opts.LegacyBucketDefaults {
				send(
					"PUT",
					"",
					"",
					"public-read",
					400,
					"InvalidBucketAclWithBlockPublicAccessError",
				)
			}
			send("PUT", "", "", "", 200, "")
			if tc.opts.Ceph {
				send("GET", "?policyStatus", "", "", 200, "<IsPublic>false</IsPublic>")
				send("PUT", "?acl", "", "public-read", 200, "")
				send("GET", "?policyStatus", "", "", 200, "<IsPublic>true</IsPublic>")
			} else {
				send("GET", "?policyStatus", "", "", 404, "NoSuchBucketPolicy")
			}
			check := func() {
				t.Helper()
				if tc.opts.Ceph {
					send(
						"GET",
						"?encryption",
						"",
						"",
						404,
						"ServerSideEncryptionConfigurationNotFoundError",
					)
				} else {
					send("GET", "?encryption", "", "", 200, "AES256")
				}
			}
			check()
			send(
				"PUT",
				"?encryption",
				"<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>",
				"",
				200,
				"",
			)
			send("GET", "?encryption", "", "", 200, "AES256")
			send("DELETE", "?encryption", "", "", 204, "")
			check()
		})
	}
}
