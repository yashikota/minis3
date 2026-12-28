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

func TestSessionTagsRequireTrustAndBucketABAC(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	mustCreateBucket(t, b, "finance")
	b.SetBucketOwner("finance", "test")
	if err := b.PutBucketTagging("finance", map[string]string{"Team": "Finance"}); err != nil {
		t.Fatal(err)
	}
	caller := b.PrincipalForAccessKey("test")
	create := func(name, actions string) string {
		t.Helper()
		trust := `{"Statement":{"Effect":"Allow","Principal":{"AWS":"` + caller.ARN + `"},"Action":` + actions + `}}`
		role, err := b.CreateRole(caller.AccountID, name, "/", trust, 3600)
		if err != nil {
			t.Fatal(err)
		}
		return role.Arn
	}
	tags := map[string]string{"team": "Finance"}
	plain := create("plain", `"sts:AssumeRole"`)
	if _, err := b.AssumeRole(caller, plain, "session", 3600, tags); err == nil {
		t.Fatal("session tag accepted without sts:TagSession")
	}
	reader := create("reader", `["sts:AssumeRole","sts:TagSession"]`)
	policy := `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::finance/*","Condition":{"StringEquals":{"aws:ResourceTag/Team":"${aws:PrincipalTag/Team}"}}}}`
	if err := b.SetRolePolicy(caller.AccountID, "reader", "read", &policy); err != nil {
		t.Fatal(err)
	}
	session, err := b.AssumeRole(caller, reader, "session", 3600, tags)
	if err != nil {
		t.Fatal(err)
	}
	tags["team"] = "Other"
	session.Tags["team"] = "Other"
	canRead := func(id string) bool {
		r := newRequest(
			"GET",
			"http://example.test/finance/report",
			"",
			map[string]string{"Authorization": authHeader(id)},
		)
		return h.checkAccess(r, "finance", "s3:GetObject", "report")
	}
	if canRead(session.AccessKeyId) {
		t.Fatal("bucket ABAC disabled")
	}
	if err := b.SetBucketABAC("finance", true); err != nil {
		t.Fatal(err)
	}
	if !canRead(session.AccessKeyId) {
		t.Fatal("matching session tag did not grant access")
	}
	other, err := b.AssumeRole(caller, reader, "other", 3600, tags)
	if err != nil {
		t.Fatal(err)
	}
	if canRead(other.AccessKeyId) {
		t.Fatal("mismatched session tag granted access")
	}
}
