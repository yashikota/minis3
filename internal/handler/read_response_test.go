package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/yashikota/minis3/internal/backend"
)

func TestReadResponseOverrides(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	mustCreateBucket(t, b, "overrides")
	mustPutObject(t, b, "overrides", "key", "data")
	const target = "http://example.test/overrides/key"
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		w := doRequest(
			h,
			newRequest(
				method,
				target+"?response-content-language=it&response-content-disposition=inline",
				"",
				map[string]string{"If-None-Match": "*"},
			),
		)
		requireStatus(t, w, 304)
		if w.Header().Get("Content-Language") != "it" ||
			w.Header().Get("Content-Disposition") != "inline" {
			t.Fatalf("missing %s response overrides: %v", method, w.Header())
		}
	}
	w := doRequest(
		h,
		newRequest(http.MethodGet, target+"?response-Content-Type=text%2Fplain", "", nil),
	)
	requireStatus(t, w, 400)
	requireS3ErrorCode(t, w, "InvalidArgument")
	if !strings.Contains(w.Body.String(), "<ArgumentValue>text/plain</ArgumentValue>") {
		t.Fatal(w.Body)
	}
}

func TestEmptyObjectReads(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	mustCreateBucket(t, b, "empty")
	const target = "http://example.test/empty/key"
	w := doRequest(
		h,
		newRequest(
			http.MethodPut,
			target,
			"",
			map[string]string{"Content-Type": "", "x-amz-meta-note": "café"},
		),
	)
	requireStatus(t, w, 200)
	w = doRequest(h, newRequest(http.MethodHead, target+"?partNumber=1", "", nil))
	requireStatus(t, w, 200)
	if w.Header().Get("Content-Range") != "" || w.Header().Get("Content-Type") != "" {
		t.Fatal(w.Header())
	}
	if v := getHeaderValuesCaseInsensitive(
		w.Header(),
		"x-amz-meta-note",
	); len(v) != 1 ||
		v[0] != "=?UTF-8?Q?caf=C3=83=C2=A9?=" {
		t.Fatalf("wrong encoded metadata %q", v)
	}
	for _, tc := range []struct {
		attrs  string
		status int
	}{{"ETag,ObjectSize,", 200}, {"ETag,,ObjectSize", 400}, {"", 400}} {
		w = doRequest(
			h,
			newRequest(
				http.MethodGet,
				target+"?attributes",
				"",
				map[string]string{"x-amz-object-attributes": tc.attrs},
			),
		)
		requireStatus(t, w, tc.status)
	}
}

func TestObjectLockHeaderPrecision(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		ns   int
		want string
	}{
		{0, "2100-01-01T00:00:00Z"},
		{999999, "2100-01-01T00:00:00Z"},
		{500123456, "2100-01-01T00:00:00.500Z"},
	} {
		w := httptest.NewRecorder()
		until := time.Date(2100, 1, 1, 0, 0, 0, tc.ns, time.UTC)
		setObjectLockHeaders(w, &backend.Object{RetainUntilDate: &until})
		if got := w.Header().Get("x-amz-object-lock-retain-until-date"); got != tc.want {
			t.Fatalf("date = %s, want %s", got, tc.want)
		}
	}
}

func TestCustomerKeyRequiredBeforeReadMetadata(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	mustCreateBucket(t, b, "protected")
	mustPutObject(t, b, "protected", "key", "data")
	mustUpdateObject(t, b, "protected", "key", func(obj *backend.Object) {
		obj.SSECustomerAlgorithm = "AES256"
		obj.SSECustomerKeyMD5 = "MTIzNDU2Nzg5MDEyMzQ1Ng=="
	})
	const missingPart = "http://example.test/protected/key?partNumber=2"
	w := doRequest(h, newRequest(http.MethodGet, missingPart, "", nil))
	requireS3ErrorCode(t, w, "InvalidRequest")
	ceph := NewWithOptions(b, Options{Ceph: true})
	w = doRequest(ceph, newRequest(http.MethodGet, missingPart, "", nil))
	requireS3ErrorCode(t, w, "InvalidPart")
	w = doRequest(
		ceph,
		newRequest(http.MethodGet, "http://example.test/protected/key?partNumber=1", "", nil),
	)
	requireS3ErrorCode(t, w, "InvalidRequest")
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		for _, headers := range []map[string]string{
			nil,
			{"If-None-Match": "*"},
			{"If-Match": "nonmatching"},
			{"Range": "bytes=100-200"},
		} {
			w := doRequest(h, newRequest(method, "http://example.test/protected/key", "", headers))
			requireStatus(t, w, http.StatusBadRequest)
			for _, name := range []string{"ETag", "Last-Modified", "Content-Range"} {
				if value := w.Header().Get(name); value != "" {
					t.Fatalf("%s %v disclosed %s %q", method, headers, name, value)
				}
			}
			if strings.Contains(w.Body.String(), "ActualObjectSize") {
				t.Fatalf("%s %v disclosed the size", method, headers)
			}
		}
	}
}

func TestPlainObjectChecksConditionsBeforeCustomerHeaders(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	mustCreateBucket(t, b, "plain")
	mustPutObject(t, b, "plain", "key", "data")
	for _, tc := range []struct {
		header, value string
		status        int
	}{
		{"If-Match", "\"other\"", http.StatusPreconditionFailed},
		{"Range", "bytes=10-20", http.StatusRequestedRangeNotSatisfiable},
		{"Range", "bytes=0-1", http.StatusBadRequest},
	} {
		r := newRequest(http.MethodGet, "http://example.test/plain/key", "", map[string]string{
			tc.header:                                tc.value,
			encryptionHeader + "-customer-algorithm": "AES256",
			encryptionHeader + "-customer-key":       "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
			encryptionHeader + "-customer-key-md5":   "cLyPS3KoaSFGi/joRB3OUQ==",
		})
		requireStatus(t, doRequest(h, r), tc.status)
	}
}
