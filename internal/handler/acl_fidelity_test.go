package handler

import (
	"testing"

	"github.com/yashikota/minis3/internal/backend"
)

func TestObjectACLValidation(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	headers := map[string]string{"Authorization": authHeader("test")}
	const bucket = "http://example.test/acl-bucket"
	requireStatus(t, doRequest(h, newRequest("PUT", bucket, "", headers)), 200)
	public := map[string]string{"Authorization": authHeader("test"), "x-amz-acl": "public-read"}
	for _, target := range []string{"/file", "/file?uploads"} {
		method := "PUT"
		if target != "/file" {
			method = "POST"
		}
		w := doRequest(h, newRequest(method, bucket+target, "", public))
		requireStatus(t, w, 400)
		requireS3ErrorCode(t, w, "AccessControlListNotSupported")
	}
	w := doRequest(
		h,
		newRequest(
			"PUT",
			bucket+"?publicAccessBlock",
			"<PublicAccessBlockConfiguration/>",
			headers,
		),
	)
	requireStatus(t, w, 400)
	requireS3ErrorCode(t, w, "InvalidRequest")
	cfg, err := b.GetPublicAccessBlock("acl-bucket")
	if err != nil || !cfg.BlockPublicAcls {
		t.Fatalf("public ACLs must remain blocked: %v %v", cfg, err)
	}
	owner := backend.OwnerForAccessKey("test").ID
	for _, body := range []string{
		"<AccessControlList/>",
		"<Owner><ID>" + owner + "</ID></Owner>",
		"<Owner><ID>" + owner + "</ID></Owner><AccessControlList><Grant><Grantee><ID>" + owner + "</ID></Grantee><Permission>READ</Permission></Grant></AccessControlList>",
		"<Owner><ID>" + owner + "</ID></Owner>" + `<AccessControlList><Grant><Grantee xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="CanonicalUser"><ID>` + owner + "</ID></Grantee><Permission>READ_WRITE</Permission></Grant></AccessControlList>",
	} {
		w := doRequest(
			h,
			newRequest(
				"PUT",
				bucket+"?acl",
				"<AccessControlPolicy>"+body+"</AccessControlPolicy>",
				headers,
			),
		)
		requireStatus(t, w, 400)
		requireS3ErrorCode(t, w, "MalformedACLError")
	}
}

func TestReadPermissionDisclosure(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	const bucket = "http://example.test/permission-bucket"
	headers := map[string]string{"Authorization": authHeader("test")}
	requireStatus(t, doRequest(h, newRequest("PUT", bucket, "", headers)), 200)
	requireStatus(t, doRequest(h, newRequest("PUT", bucket+"/existing", "value", headers)), 200)
	requireStatus(t, doRequest(h, newRequest("HEAD", bucket+"/absent", "", headers)), 404)
	policy := `{"Statement":[{"Effect":"Deny","Action":"s3:ListBucket","Principal":"*","Resource":"arn:aws:s3:::permission-bucket"}]}`
	requireStatus(t, doRequest(h, newRequest("PUT", bucket+"?policy", policy, headers)), 204)
	requireStatus(t, doRequest(h, newRequest("HEAD", bucket+"/absent", "", headers)), 403)
	requireStatus(t, doRequest(h, newRequest("GET", bucket+"/existing", "", headers)), 200)
	if err := b.PutBucketRequestPayment(
		"permission-bucket",
		&backend.RequestPaymentConfiguration{Payer: backend.RequestPayerRequester},
	); err != nil {
		t.Fatal(err)
	}
	w := doRequest(
		h,
		newRequest(
			"GET",
			bucket+"/existing",
			"",
			map[string]string{"x-amz-request-payer": "requester"},
		),
	)
	requireStatus(t, w, 403)
	requireS3ErrorCode(t, w, "AccessDenied")
	requireStatus(t, doRequest(h, newRequest("GET", bucket+"/existing", "", headers)), 200)
}

func TestSelectObjectContentChecksIdentityPolicy(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	mustCreateBucket(t, b, "private")
	b.SetBucketOwner("private", "test")
	mustPutObject(t, b, "private", "data", "secret")
	user, err := b.CreateIAMUserInAccount(backend.DefaultAccountID, "reader", "/")
	if err != nil {
		t.Fatal(err)
	}
	key, err := b.CreateIAMAccessKey(user.UserName)
	if err != nil {
		t.Fatal(err)
	}
	headers := map[string]string{"Authorization": authHeader(key.AccessKeyId)}
	const target = "http://example.test/private/data?select&select-type=2"
	requireStatus(t, doRequest(h, newRequest("POST", target, "", headers)), 403)
	for _, effect := range []string{"Allow", "Deny"} {
		doc := `{"Version":"2012-10-17","Statement":{"Effect":"` + effect + `","Action":"s3:GetObject","Resource":"arn:aws:s3:::private/data"}}`
		if err := b.PutIAMUserPolicy(user.UserName, "read", doc); err != nil {
			t.Fatal(err)
		}
		w := doRequest(h, newRequest("POST", target, "", headers))
		if effect == "Allow" {
			requireStatus(t, w, 405)
			requireS3ErrorCode(t, w, "MethodNotAllowed")
		} else {
			requireStatus(t, w, 403)
			requireS3ErrorCode(t, w, "AccessDenied")
		}
	}
}

func TestACLRequestShape(t *testing.T) {
	t.Parallel()
	h, _ := newTestHandler(t)
	const bucket = "http://example.test/shape-bucket"
	headers := map[string]string{"Authorization": authHeader("test")}
	requireStatus(t, doRequest(h, newRequest("PUT", bucket, "", headers)), 200)
	requireStatus(t, doRequest(h, newRequest("PUT", bucket+"/k", "payload", headers)), 200)
	for _, rule := range []string{"<ObjectOwnership>ObjectWriter</ObjectOwnership>", "<Unknown/>"} {
		doc := "<OwnershipControls><Rule><ObjectOwnership>BucketOwnerEnforced</ObjectOwnership>" + rule + "</Rule></OwnershipControls>"
		w := doRequest(h, newRequest("PUT", bucket+"?ownershipControls", doc, headers))
		requireStatus(t, w, 400)
		requireS3ErrorCode(t, w, "MalformedXML")
	}
	w := doRequest(h, newRequest("GET", bucket+"/k?acl&versionId=invalid", "", headers))
	requireStatus(t, w, 400)
	requireS3ErrorCode(t, w, "InvalidArgument")
}
