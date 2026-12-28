package handler

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/yashikota/minis3/internal/backend"
)

func TestFunctionNotificationLifecycle(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	const account = backend.DefaultAccountID
	const arn = "arn:aws:lambda:us-east-1:" + account + ":function:ingest"
	const trust = `{"Statement":[{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}]}`
	role, err := b.CreateRole(account, "execution", "/", trust, 3600)
	if err != nil {
		t.Fatal(err)
	}
	request := func(method, op, body string, status int) string {
		t.Helper()
		r := newRequest(method, lambdaRoot+op, body, nil)
		w := httptest.NewRecorder()
		h.handleFunction(w, withCallerAccessKey(r, "test"))
		requireStatus(t, w, status)
		return w.Body.String()
	}
	create := fmt.Sprintf(
		`{"FunctionName":"ingest","Role":%q,"Handler":"index.handler","Runtime":"python3.12","Code":{"ZipFile":"aGVsbG8="}}`,
		role.Arn,
	)
	request("POST", "", strings.Replace(create, role.Arn, role.Arn+"-missing", 1), 400)
	request(http.MethodPost, "", create, 201)
	request(http.MethodPost, "", create, 409)
	if got := request(
		"GET",
		"/ingest/configuration",
		"",
		200,
	); !strings.Contains(got, arn) || !strings.Contains(got, `"CodeSize":5`) ||
		strings.Contains(got, "aGVsbG8=") {
		t.Fatal(got)
	}
	mustCreateBucket(t, b, "incoming")
	b.SetBucketOwner("incoming", "test")
	install := func(want bool) {
		t.Helper()
		rules := []backend.Notification{
			{Destination: arn, Prefix: "data/", Events: []string{"s3:ObjectCreated:*"}},
		}
		if _, err := b.SetNotifications("incoming", "config", rules, false); (err == nil) != want {
			t.Fatalf("install=%v, err=%v", want, err)
		}
	}
	install(false)
	const grant = `{"StatementId":"allow","Action":"lambda:InvokeFunction","Principal":"s3.amazonaws.com","SourceArn":"arn:aws:s3:::incoming","SourceAccount":"000000000000"}`
	request("POST", "/ingest/policy", strings.Replace(grant, "000000000000", "abc", 1), 400)
	request(
		"POST",
		"/ingest/policy",
		strings.Replace(grant, "000000000000", "111111111111", 1),
		201,
	)
	install(false)
	request("DELETE", "/ingest/policy/allow", "", 204)
	request("POST", "/ingest/policy", strings.Replace(grant, "incoming", "different", 1), 201)
	install(false)
	request("DELETE", "/ingest/policy/allow", "", 204)
	request("POST", "/ingest/policy", grant, 201)
	request("POST", "/ingest/policy", grant, 409)
	request("GET", "/ingest/policy", "", 200)
	install(true)
	mustPutObject(t, b, "incoming", "outside", "test")
	mustPutObject(t, b, "incoming", "data/in", "test")
	msgs, _ := b.ReceiveMessages(arn, 2, time.Minute)
	if len(msgs) != 1 || !strings.Contains(msgs[0].Body, "data/in") {
		t.Fatalf("notifications %+v", msgs)
	}
	request("DELETE", "/ingest/policy/allow", "", 204)
	mustPutObject(t, b, "incoming", "data/drop", "test")
	if msgs, _ := b.ReceiveMessages(arn, 2, time.Minute); len(msgs) != 0 {
		t.Fatal(msgs)
	}
	request("DELETE", "/ingest", "", 204)
	request("GET", "/ingest/configuration", "", 404)
	install(false)
	if bucket, _ := b.GetBucket("incoming"); bucket.NotificationDocument != "config" {
		t.Fatal("lost dangling notification")
	}
}

func TestFilteredNotificationEventValidation(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	mustCreateBucket(t, b, "incoming")
	const body = `<NotificationConfiguration>
 <CloudFunctionConfiguration>
 <CloudFunction>arn:aws:lambda:us-east-1:000000000000:function:ingest</CloudFunction>
 <Event>s3:ObjectCreated:*</Event><Event>s3:ObjectCreated:Put</Event>
 <Filter><S3Key><FilterRule><Name>prefix</Name><Value>raw/</Value></FilterRule></S3Key></Filter>
 </CloudFunctionConfiguration></NotificationConfiguration>`
	r := newRequest("PUT", "/incoming?notification", body, nil)
	e := h.putNotifications(r, "incoming")
	if e == nil || e.ArgumentName != "Event" || e.ArgumentValue == nil ||
		*e.ArgumentValue != "s3:ObjectCreated:*, s3:ObjectCreated:Put" {
		t.Fatalf("event overlap: %+v", e)
	}
}
