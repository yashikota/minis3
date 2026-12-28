package backend

import (
	"errors"
	"strings"
	"testing"
)

func TestPutS3BucketPolicyRejectsInvalidUpdates(t *testing.T) {
	t.Parallel()
	b := New()
	if err := b.CreateBucket("policy"); err != nil {
		t.Fatal(err)
	}
	const doc = `{"Statement":{"Effect":"Deny","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::policy/*","Condition":{"StringEquals":{"s3:ExistingObjectTag/class":"private"}}}}`
	if err := b.PutS3BucketPolicy("policy", doc, false); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ old, new, detail string }{
		{`"Resource":"arn:aws:s3:::policy/*",`, "", `missing "Resource"`},
		{`"Action":"s3:GetObject"`, `"Action":[]`, ""},
		{`"Principal":"*"`, `"Principal":{"AWS":"arn:aws:iam::123456789012:role/Missing"}`, "role/Missing"},
		{"s3:GetObject", "s3:ListBucket", "s3:ListBucket"},
		{"s3:ExistingObjectTag/class", "s3:UnsupportedCondition", ""},
	} {
		candidate := strings.Replace(doc, tc.old, tc.new, 1)
		err := b.PutS3BucketPolicy("policy", candidate, false)
		var validation *PolicyValidationError
		if !errors.As(err, &validation) || !strings.Contains(validation.Detail, tc.detail) {
			t.Errorf("validation of %s returned %#v", candidate, err)
		}
		if got, err := b.GetBucketPolicy("policy"); err != nil || got != doc {
			t.Fatalf("previous policy lost: %q %v", got, err)
		}
	}
}

func TestFixedRoleSessionPolicyPublic(t *testing.T) {
	t.Parallel()
	const doc = `{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"*","Condition":{"StringLike":{"aws:userid":"AROA12345678901234567:*"}}}]}`
	if IsPolicyPublic(doc) ||
		!IsPolicyPublic(strings.Replace(doc, "StringLike", "StringLikeIfExists", 1)) ||
		!IsPolicyPublic(strings.Replace(doc, "123456", "12345*", 1)) {
		t.Fatal("only a fixed role ID with required condition may restrict all sessions")
	}
}

func TestDirectoryPolicyRequiresSessionActionAndBucketARN(t *testing.T) {
	t.Parallel()
	b := New()
	const name = "finance--use1-az1--x-s3"
	if err := b.CreateDirectoryBucket(name, "use1-az1", "us-east-1", "test", nil); err != nil {
		t.Fatal(err)
	}
	const doc = `{"Statement":[{"Effect":"Allow","Principal":{"AWS":"000000000000"},"Action":"s3express:CreateSession","Resource":"arn:aws:s3express:us-east-1:000000000000:bucket/finance--use1-az1--x-s3"}]}`
	if err := b.PutS3BucketPolicy(name, doc, false); err != nil {
		t.Fatal(err)
	}
	for _, change := range []struct{ from, to string }{{"s3express:CreateSession", "s3:GetObject"}, {"us-east-1", "us-west-2"}, {name, "other--use1-az1--x-s3"}} {
		err := b.PutS3BucketPolicy(name, strings.Replace(doc, change.from, change.to, 1), false)
		if !errors.Is(err, ErrMalformedPolicy) {
			t.Errorf("unexpected result for %s: %v", change.to, err)
		}
	}
	if got, err := b.GetBucketPolicy(name); err != nil || got != doc {
		t.Fatalf("stored policy changed: %s, %v", got, err)
	}
}
