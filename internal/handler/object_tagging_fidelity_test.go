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
