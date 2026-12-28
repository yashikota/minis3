package handler

import (
	"strings"
	"testing"
	"time"
)

func TestEventHoldHeaderAndXML(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	mustCreateObjectLockBucket(t, b, "held-bucket")
	const path = "http://example.test/held-bucket/key"
	const bodyMD5 = "hBotaJrYa9FhFEdFPCLG/A==" // Content-MD5 of "body".
	const mode = "x-amz-object-lock-mode"
	const date = "x-amz-object-lock-retain-until-date"
	for _, tc := range []struct {
		headers map[string]string
		code    string
	}{
		{map[string]string{eventHoldHeader: "ON"}, "InvalidRequest"},
		{map[string]string{eventHoldHeader: "ON", mode: "GOVERNANCE", holdDaysHeader: "2", holdYearsHeader: "1"}, "InvalidRequest"},
		{map[string]string{eventHoldHeader: "ON", mode: "GOVERNANCE", holdYearsHeader: "101"}, "InvalidArgument"},
		{map[string]string{eventHoldHeader: "ON", mode: "GOVERNANCE", holdDaysHeader: "1", date: time.Now().UTC().Add(time.Hour).Format(time.RFC3339)}, "InvalidArgument"},
	} {
		tc.headers["Content-MD5"] = bodyMD5
		w := doRequest(h, newRequest("PUT", path, "body", tc.headers))
		requireStatus(t, w, 400)
		requireS3ErrorCode(t, w, tc.code)
	}
	requireStatus(t, doRequest(h, newRequest("HEAD", path, "", nil)), 404)
	headers := map[string]string{eventHoldHeader: "ON", mode: "GOVERNANCE", holdYearsHeader: "1"}
	headers["Content-MD5"] = bodyMD5
	requireStatus(t, doRequest(h, newRequest("PUT", path, "body", headers)), 200)
	for _, verb := range []string{"HEAD", "GET"} {
		w := doRequest(h, newRequest(verb, path, "", nil))
		requireStatus(t, w, 200)
		if w.Header().Get(eventHoldHeader) != "ON" || w.Header().Get(holdYearsHeader) != "1" ||
			w.Header().Get(holdDaysHeader) != "" ||
			w.Header().Get(date) == "" {
			t.Fatal(w.Header())
		}
	}
	const retention = path + "?retention"
	const invalid = `<Retention><Mode>GOVERNANCE</Mode><EventHold>PENDING</EventHold><EventHoldDuration><Days>1</Days></EventHoldDuration></Retention>`
	w := doRequest(h, newRequest("PUT", retention, invalid, nil))
	requireStatus(t, w, 400)
	requireS3ErrorCode(t, w, "MalformedXML")
	w = doRequest(h, newRequest("GET", retention, "", nil))
	requireStatus(t, w, 200)
	if !strings.Contains(
		w.Body.String(),
		"<EventHoldDuration><Years>1</Years></EventHoldDuration>",
	) {
		t.Fatal(w.Body.String())
	}
	const off = `<Retention><Mode>GOVERNANCE</Mode><EventHold>OFF</EventHold></Retention>`
	requireStatus(t, doRequest(h, newRequest("PUT", retention, off, nil)), 200)
	w = doRequest(h, newRequest("HEAD", path, "", nil))
	requireStatus(t, w, 200)
	if w.Header().Get(eventHoldHeader) != "OFF" || w.Header().Get(holdYearsHeader) != "" ||
		w.Header().Get(date) == "" {
		t.Fatal(w.Header())
	}
}
