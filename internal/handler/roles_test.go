package handler

import (
	"encoding/xml"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestRoleSessionPermissions(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	mustCreateBucket(t, b, "scoped")
	b.SetBucketOwner("scoped", "test")
	mustPutObject(t, b, "scoped", "ok", "data")
	mustPutObject(t, b, "scoped", "other", "data")
	call := func(action string, form url.Values, status int) string {
		t.Helper()
		form.Set("Action", action)
		if action != "AssumeRole" {
			form.Set("RoleName", "reader")
		}
		w := doRequest(
			h,
			newRequest(
				"POST",
				"http://example.test/",
				form.Encode(),
				map[string]string{
					"Content-Type":  "application/x-www-form-urlencoded",
					"Authorization": authHeader("test"),
				},
			),
		)
		requireStatus(t, w, status)
		return w.Body.String()
	}
	trust := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::000000000000:root"},"Action":"sts:AssumeRole"}]}`
	const arn = "arn:aws:iam::000000000000:role/reader"
	create := url.Values{"AssumeRolePolicyDocument": {trust}}
	if got := call(
		"CreateRole",
		create,
		200,
	); !strings.Contains(got, "<CreateRoleResult>") ||
		!strings.Contains(got, arn) {
		t.Fatal(got)
	}
	call("CreateRole", create, 409)
	call("GetRole", url.Values{}, 200)
	call("ListRoles", url.Values{}, 200)
	policy := url.Values{
		"PolicyName": {"read"},
		"PolicyDocument": {
			`{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::scoped/ok"}}`,
		},
	}
	call("PutRolePolicy", policy, 200)
	call("GetRolePolicy", policy, 200)
	call("ListRolePolicies", url.Values{}, 200)
	call("DeleteRole", url.Values{}, 409)
	got := call("AssumeRole", url.Values{"RoleArn": {arn}, "RoleSessionName": {"session"}}, 200)
	var result struct {
		ID     string `xml:"AssumeRoleResult>Credentials>AccessKeyId"`
		Token  string `xml:"AssumeRoleResult>Credentials>SessionToken"`
		Secret string `xml:"AssumeRoleResult>Credentials>SecretAccessKey"`
	}
	if err := xml.Unmarshal([]byte(got), &result); err != nil || result.Token == "" {
		t.Fatal(got, err)
	}
	read := func(key, token string, want int) {
		t.Helper()
		date := time.Now().UTC().Format(http.TimeFormat)
		r := newRequest(
			"GET",
			"http://example.test/scoped/"+key,
			"",
			map[string]string{"Date": date, "X-Amz-Security-Token": token},
		)
		r.Header.Set(
			"Authorization",
			"AWS "+result.ID+":"+sigV2Signature(result.Secret, sigV2StringsToSign(r, date)[0]),
		)
		requireStatus(t, doRequest(h, r), want)
	}
	read("ok", "bad", 403)
	read("ok", result.Token, 200)
	read("other", result.Token, 403)
	call("DeleteRolePolicy", policy, 200)
	read("ok", result.Token, 403)
	call("DeleteRole", url.Values{}, 200)
	call("GetRole", url.Values{}, 404)
	call("AssumeRole", url.Values{"RoleArn": {arn}, "RoleSessionName": {"session"}}, 403)
}
