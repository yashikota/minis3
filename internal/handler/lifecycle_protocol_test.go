package handler

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/yashikota/minis3/internal/backend"
)

func TestLifecycleXMLValidationAndPresence(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	mustCreateBucket(t, b, "lifecycle")
	const path = "http://example.test/lifecycle?lifecycle"
	const expiry = "<Expiration><Days>2</Days></Expiration>"
	put := func(rule string) string {
		t.Helper()
		w := doRequest(
			h,
			newRequest(
				"PUT",
				path,
				"<LifecycleConfiguration><Rule><Status>Enabled</Status>"+rule+"</Rule></LifecycleConfiguration>",
				nil,
			),
		)
		if w.Code == 200 {
			return ""
		}
		requireStatus(t, w, 400)
		return w.Body.String()
	}
	const active = "<Filter><And><Prefix/><ObjectSizeGreaterThan>0</ObjectSizeGreaterThan></And></Filter><Transition><Days>0</Days><StorageClass>GLACIER</StorageClass></Transition>"
	if err := put(active); err != "" {
		t.Fatal(err)
	}
	for _, tc := range []struct{ rule, code string }{
		{expiry, "MalformedXML"},
		{"<Filter><Tag><Key>a</Key></Tag></Filter>" + expiry, "MalformedXML"},
		{"<Filter><Prefix/><Prefix>b</Prefix></Filter>" + expiry, "MalformedXML"},
		{"<Filter><And><Prefix/><Prefix>b</Prefix></And></Filter>" + expiry, "InvalidRequest"},
		{"<Filter><ObjectSizeLessThan>0</ObjectSizeLessThan></Filter>" + expiry, "InvalidRequest"},
		{"<Filter/><NoncurrentVersionTransition><NoncurrentDays>0</NoncurrentDays><StorageClass>GLACIER</StorageClass><NewerNoncurrentVersions>0</NewerNoncurrentVersions></NoncurrentVersionTransition>", "InvalidArgument"},
		{active + "<Transition><Days>89</Days><StorageClass>DEEP_ARCHIVE</StorageClass></Transition>", "InvalidArgument"},
		{active + "<Transition><Date>2099-01-01T12:00:00Z</Date><StorageClass>DEEP_ARCHIVE</StorageClass></Transition>", "InvalidArgument"},
	} {
		if err := put(tc.rule); !strings.Contains(err, "<Code>"+tc.code+"</Code>") {
			t.Errorf("rule %q got %s, want %s", tc.rule, err, tc.code)
		}
	}
	w := doRequest(h, newRequest("GET", path, "", nil))
	requireStatus(t, w, 200)
	for _, field := range []string{"<Prefix></Prefix>", "<ObjectSizeGreaterThan>0</ObjectSizeGreaterThan>", "<Days>0</Days>"} {
		if !strings.Contains(w.Body.String(), field) {
			t.Errorf("missing %s in %s", field, w.Body.String())
		}
	}
	cfg, err := b.GetBucketLifecycleConfiguration("lifecycle")
	if err != nil {
		t.Fatal(err)
	}
	if backend.LifecycleRuleMatchesObject(cfg.Rules[0], "zero", &backend.Object{}) {
		t.Fatal("explicit lower bound matched zero-byte object")
	}
}

func TestEarliestLifecycleDeadline(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 31, 21, 0, 0, 0, time.UTC)
	c := &backend.LifecycleConfiguration{}
	for _, days := range []int{5, 1, 3} {
		c.Rules = append(
			c.Rules,
			backend.LifecycleRule{
				ID:         strconv.Itoa(days),
				Status:     "Enabled",
				Expiration: &backend.LifecycleExpiration{Days: days},
				AbortIncompleteMultipartUpload: &backend.AbortIncompleteMultipartUpload{
					DaysAfterInitiation: days,
				},
			},
		)
	}
	want := time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC)
	id, date, ok := findLifecycleExpirationForObject(c, "key", &backend.Object{LastModified: now})
	if !ok || id != "1" || !date.Equal(want) {
		t.Fatalf("object got %s %v, want earliest rule at %v", id, date, want)
	}
	id, date = c.UploadAbort(
		&backend.MultipartUpload{Key: "key", Initiated: now.Format(time.RFC3339)},
		24*time.Hour,
	)
	if id != "1" || !date.Equal(want) {
		t.Fatalf("upload got %s %v, want earliest rule at %v", id, date, want)
	}
}
