package handler

import (
	"github.com/yashikota/minis3/internal/backend"
	"net/http"
	"strings"
	"testing"
)

func TestRegionalBucketREST(t *testing.T) {
	t.Parallel()
	h, _ := newTestHandler(t)
	request := func(method, path, body string, status int, want ...string) http.Header {
		t.Helper()
		w := doRequest(h, newRequest(method, "http://example.test/"+path, body, map[string]string{"Authorization": authHeader("test")}))
		requireStatus(t, w, status)
		for _, part := range want {
			if !strings.Contains(w.Body.String(), part) {
				t.Fatalf("%s: missing %q in %s", path, part, w.Body.String())
			}
		}
		return w.Header()
	}
	request("GET", "?Action=GetCallerIdentity", "", 200, "<Account>"+backend.DefaultAccountID+"</Account>", "arn:aws:iam::"+backend.DefaultAccountID+":root")
	const name = "regional-test"
	const config = "<CreateBucketConfiguration><LocationConstraint>us-west-2</LocationConstraint><Tags><Tag><Key>team</Key><Value>red</Value></Tag></Tags></CreateBucketConfiguration>"
	request("PUT", name, strings.Replace(config, "team", "aws:team", 1), 400, "InvalidTag")
	request("HEAD", name, "", 404)
	request("PUT", name, config, 200)
	head := request("HEAD", name, "", 200)
	if head.Get("x-amz-bucket-region") != "us-west-2" || head.Get("x-amz-bucket-arn") != "arn:aws:s3:::"+name {
		t.Fatal(head)
	}
	request("PUT", name, config, 409, "BucketAlreadyOwnedByYou", "<BucketName>"+name+"</BucketName>")
	request("GET", name+"?tagging", "", 200, "<Key>team</Key><Value>red</Value>")
	request("GET", "?prefix=regional", "", 200, "<BucketRegion>us-west-2</BucketRegion>", "<BucketArn>arn:aws:s3:::"+name+"</BucketArn>")
	request("GET", "?max-buckets=0", "", 400, "<ArgumentName>max-buckets</ArgumentName>", "<ArgumentValue>0</ArgumentValue>")
	request("GET", name+"?list-type=2&continuation-token=garbage", "", 400, "InvalidArgument")
	request("GET", name+"?versions&version-id-marker=x", "", 400, "without a key marker")
	request("GET", name+"?encoding-type=other", "", 400, "<ArgumentName>encoding-type</ArgumentName>")
	header := request("GET", name+"/nonexistent", "", 404, "<Key>nonexistent</Key>")
	if header.Get("Content-Type") != "application/xml" {
		t.Fatal(header)
	}
	request("PUT", name+"/"+strings.Repeat("a", 1025), "", 400, "KeyTooLongError", "<Size>1025</Size>")
}
