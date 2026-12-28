package handler

import (
	"net/url"
	"strings"
	"testing"
)

func TestObjectTaggingSizeAndSyntax(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	mustCreateBucket(t, b, "object-tags")
	const target = "http://example.test/object-tags/o"
	key := strings.Repeat("𐐀", 64)
	for _, tc := range []struct {
		k, v   string
		status int
	}{
		{key, strings.Repeat("𐐀", 128), 200},
		{key + "z", "ok", 400},
		{"ok", strings.Repeat("𐐀", 129), 400},
		{"aws:system", "tag", 400},
	} {
		w := doRequest(
			h,
			newRequest(
				"PUT",
				target,
				"data",
				map[string]string{
					"x-amz-tagging": url.QueryEscape(tc.k) + "=" + url.QueryEscape(tc.v),
				},
			),
		)
		requireStatus(t, w, tc.status)
		if tc.status == 400 {
			requireS3ErrorCode(t, w, "InvalidTag")
			if !strings.Contains(w.Body.String(), "<TagKey>"+tc.k+"</TagKey>") {
				t.Fatal(w.Body.String())
			}
		}
	}
	tags, _, err := b.GetObjectTagging("object-tags", "o", "")
	if err != nil || len(tags) != 1 || tags[key] != strings.Repeat("𐐀", 128) {
		t.Fatalf("stored tags changed after rejected writes: %v %v", tags, err)
	}
	const xml = `<Tagging><TagSet><Tag><Key>color</Key><Value>blue</Value><Extra/></Tag></TagSet></Tagging>`
	w := doRequest(h, newRequest("PUT", target+"?tagging", xml, nil))
	requireStatus(t, w, 400)
	requireS3ErrorCode(t, w, "MalformedXML")
	requireStatus(t, doRequest(h, newRequest("PUT", target+"?tagging", "<Tagging/>", nil)), 200)
	if tags, _, err = b.GetObjectTagging("object-tags", "o", ""); err != nil || len(tags) != 0 {
		t.Fatal(tags, err)
	}
}

func TestObjectDeleteSubresourcesPreserveData(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	mustCreateBucket(t, b, "preserved")
	mustPutObject(t, b, "preserved", "key", "payload")
	for _, sub := range []string{"acl", "torrent", "legal-hold", "retention"} {
		w := doRequest(h, newRequest("DELETE", "http://example.test/preserved/key?"+sub, "", nil))
		requireStatus(t, w, 405)
		requireS3ErrorCode(t, w, "MethodNotAllowed")
	}
	if _, err := b.GetObject("preserved", "key"); err != nil {
		t.Fatal(err)
	}
}

func TestDeleteObjectsValidationAndQuietErrors(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	mustCreateBucket(t, b, "batch-keys")
	mustPutObject(t, b, "batch-keys", "existing", "value")
	const target = "http://example.test/batch-keys?delete"
	for _, tc := range []struct{ xml, code string }{
		{"<VersionId>missing</VersionId>", "MalformedXML"},
		{"<Key>" + strings.Repeat("á", 513) + "</Key>", "KeyTooLongError"},
		{"<Key>bad\vkey</Key>", "MalformedXML"},
	} {
		body := "<Delete><Object><Key>existing</Key></Object><Object>" + tc.xml + "</Object></Delete>"
		w := doRequest(h, newRequest("POST", target, body, nil))
		requireStatus(t, w, 400)
		requireS3ErrorCode(t, w, tc.code)
		if _, err := b.GetObject("batch-keys", "existing"); err != nil {
			t.Fatalf("partial mutation on %s: %v", tc.code, err)
		}
	}
	body := "<Delete><Quiet>true</Quiet><Object><Key>existing</Key><VersionId>bogus</VersionId></Object><Object><Key>absent</Key></Object></Delete>"
	w := doRequest(h, newRequest("POST", target, body, nil))
	requireStatus(t, w, 200)
	if !strings.Contains(w.Body.String(), "<Code>NoSuchVersion</Code>") ||
		strings.Contains(w.Body.String(), "<Deleted>") {
		t.Fatal(w.Body.String())
	}
	if _, err := b.GetObject("batch-keys", "existing"); err != nil {
		t.Fatal(err)
	}
}
