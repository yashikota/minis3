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

func TestBucketSettingSchemaAndMFA(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	mustCreateBucket(t, b, "validation")
	call := func(method, query, doc string, status int, want string) {
		t.Helper()
		w := doRequest(h, newRequest(method, "http://example.test/validation?"+query, doc, nil))
		requireStatus(t, w, status)
		if !strings.Contains(w.Body.String(), want) {
			t.Fatalf("missing %s in %s", want, w.Body.String())
		}
	}
	call(
		"PUT",
		"versioning",
		"<VersioningConfiguration><Status>Enabled</Status><MfaDelete>Disabled</MfaDelete></VersioningConfiguration>",
		200,
		"",
	)
	call("GET", "versioning", "", 200, "<MfaDelete>Disabled</MfaDelete>")
	call(
		"PUT",
		"versioning",
		"<VersioningConfiguration><Status>Enabled</Status><Status>Suspended</Status></VersioningConfiguration>",
		400,
		"MalformedXML",
	)
	call(
		"PUT",
		"ownershipControls",
		"<OwnershipControls><Rule><ObjectOwnership>ObjectWriter</ObjectOwnership><Other/></Rule></OwnershipControls>",
		400,
		"MalformedXML",
	)
	call(
		"PUT",
		"tagging",
		"<Tagging><TagSet><Tag><Key>AWS:Key</Key><Value>x</Value></Tag></TagSet></Tagging>",
		400,
		"InvalidTag",
	)
	call(
		"PUT",
		"publicAccessBlock",
		"<PublicAccessBlockConfiguration><BlockPublicAcls>yes</BlockPublicAcls></PublicAccessBlockConfiguration>",
		200,
		"",
	)
	call("GET", "publicAccessBlock", "", 200, "<BlockPublicAcls>false</BlockPublicAcls>")
	call(
		"PUT",
		"publicAccessBlock",
		"<PublicAccessBlockConfiguration><Foo/></PublicAccessBlockConfiguration>",
		400,
		"MalformedXML",
	)
}

func TestRGWBucketControls(t *testing.T) {
	t.Parallel()
	b := backend.New()
	h := NewWithOptions(b, Options{LegacyBucketDefaults: true, Ceph: true})
	for _, name := range []string{"src-rgw", "dst-rgw"} {
		mustCreateBucket(t, b, name)
		b.SetBucketOwner(name, "minis3-access-key")
	}
	headers := map[string]string{"Authorization": authHeader("minis3-access-key")}
	const path = "http://example.test/src-rgw?"
	r := newRequest("GET", path+"acl", "", headers)
	r.Header.Set("x-amz-expected-bucket-owner", "other-user")
	requireStatus(t, doRequest(h, r), 403)

	const rule = `<LifecycleConfiguration><Rule><Prefix>logs/</Prefix><Status>Enabled</Status>
 <NoncurrentVersionTransition><NoncurrentDays>2</NoncurrentDays><StorageClass>STANDARD_IA</StorageClass></NoncurrentVersionTransition>
 <NoncurrentVersionTransition><NoncurrentDays>4</NoncurrentDays><StorageClass>GLACIER</StorageClass></NoncurrentVersionTransition>
 </Rule></LifecycleConfiguration>`
	requireStatus(t, doRequest(h, newRequest("PUT", path+"lifecycle", rule, headers)), 200)
	cfg, err := b.GetBucketLifecycleConfiguration("src-rgw")
	if err != nil || cfg.TransitionDefaultMinimumObjectSize != "" {
		t.Fatalf("RGW transition size policy: %+v %v", cfg, err)
	}

	put := func(target string, status int) {
		t.Helper()
		body := "<BucketLoggingStatus><LoggingEnabled><TargetBucket>" + target + "</TargetBucket><TargetPrefix>logs/</TargetPrefix></LoggingEnabled></BucketLoggingStatus>"
		requireStatus(t, doRequest(h, newRequest("PUT", path+"logging", body, headers)), status)
	}
	put("not-found", 404)
	put("src-rgw", 400)
	put("dst-rgw", 403)
	const policy = `{"Statement":[{"Effect":"Allow","Principal":{"Service":"logging.s3.amazonaws.com"},"Action":"s3:PutObject","Resource":"arn:aws:s3:::dst-rgw/logs/*"}]}`
	if err := b.PutBucketPolicy("dst-rgw", policy, false); err != nil {
		t.Fatal(err)
	}
	put("dst-rgw", 200)
	w := doRequest(h, newRequest("GET", path+"logging", "", headers))
	requireStatus(t, w, 200)
	if !strings.Contains(w.Body.String(), "<SimplePrefix>") ||
		!strings.Contains(w.Body.String(), "<LoggingType>Standard</LoggingType>") {
		t.Fatal(w.Body.String())
	}
}
