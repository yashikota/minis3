package handler

import (
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/yashikota/minis3/internal/backend"
)

func TestStackResourceIdentity(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	const owner = "minis3-access-key"
	const template = `Parameters:
  Name: {Type: String}
Resources:
  Data:
    Type: AWS::S3::Bucket
    UpdateReplacePolicy: Retain
    Properties:
      BucketName: !Ref Name
      VersioningConfiguration: {Status: Enabled}
Outputs:
  Name: {Value: !Ref Data}
`
	call := func(action, target string) string {
		t.Helper()
		r := httptest.NewRequest("POST", "/", nil)
		r.Form = url.Values{
			"StackName":                          {"stack"},
			"TemplateBody":                       {template},
			"Parameters.member.1.ParameterKey":   {"Name"},
			"Parameters.member.1.ParameterValue": {target},
			"UsePreviousTemplate":                {"true"},
		}
		r.Header.Set(
			"Authorization",
			"AWS4-HMAC-SHA256 Credential="+owner+"/20260201/us-east-1/cloudformation/aws4_request",
		)
		w := httptest.NewRecorder()
		h.handleBucketStack(w, r, action)
		requireStatus(t, w, 200)
		return w.Body.String()
	}
	call("CreateStack", "stack-data")
	if _, err := b.PutObject(
		"stack-data",
		"key",
		[]byte("value"),
		backend.PutObjectOptions{},
	); err != nil {
		t.Fatal(err)
	}
	if err := b.CreateBucket("collision"); err != nil {
		t.Fatal(err)
	}
	call("UpdateStack", "collision")
	if !strings.Contains(call("DescribeStacks", ""), "UPDATE_ROLLBACK_COMPLETE") ||
		!strings.Contains(call("DescribeStackEvents", ""), "collision") {
		t.Fatal("missing rollback event")
	}
	if obj, err := b.GetObject("stack-data", "key"); err != nil || string(obj.Data) != "value" {
		t.Fatal("failed update changed object")
	}
	call("UpdateStack", "stack-next")
	if err := b.DeleteBucket("stack-next"); err != nil {
		t.Fatal(err)
	}
	if err := b.CreateGeneralBucket(
		"stack-next",
		backend.CreateBucketOptions{Owner: owner},
	); err != nil {
		t.Fatal(err)
	}
	call("DeleteStack", "")
	for _, name := range []string{"collision", "stack-next", "stack-data"} {
		if _, ok := b.GetBucket(name); !ok {
			t.Errorf("unexpected deletion of %s", name)
		}
	}
}

func TestStackRejectsUnsafeReferences(t *testing.T) {
	t.Parallel()
	for _, body := range []string{"Resources: {A: &a [*a]}", "Resources: {A: !Unsupported value}", "Resources: ["} {
		var doc stackTemplate
		if parseStackTemplate(body, &doc) == nil {
			t.Errorf("accepted %q", body)
		}
	}
}
