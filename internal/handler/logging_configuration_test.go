package handler

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestLoggingDestinationAndGrantValidation(t *testing.T) {
	t.Parallel()
	h, b := newTestHandler(t)
	mustCreateBucket(t, b, "source-logging")
	mustCreateBucket(t, b, "target-logging")
	b.SetBucketOwner("source-logging", "minis3-access-key")
	b.SetBucketOwner("target-logging", "minis3-access-key")
	const path = "http://example.test/source-logging?logging"
	headers := map[string]string{"Authorization": authHeader("minis3-access-key")}
	const grant = `<TargetGrants><Grant><Grantee xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="Group"><URI>http://acs.amazonaws.com/groups/s3/LogDelivery</URI></Grantee><Permission>READ</Permission></Grant></TargetGrants>`
	put := func(target, option, code string) {
		t.Helper()
		body := "<BucketLoggingStatus><LoggingEnabled><TargetBucket>" + target + "</TargetBucket><TargetPrefix>logs/</TargetPrefix>" + option + "</LoggingEnabled></BucketLoggingStatus>"
		w := doRequest(h, newRequest("PUT", path, body, headers))
		if code == "" {
			requireStatus(t, w, 200)
			return
		}
		requireStatus(t, w, 400)
		requireS3ErrorCode(t, w, code)
	}
	put("target-logging", grant, "")
	put("target-logging", strings.ReplaceAll(grant, "READ", "INVALID"), "MalformedXML")
	put("target-logging", strings.ReplaceAll(grant, "LogDelivery", "unknown"), "InvalidArgument")
	put(
		"target-logging",
		"<TargetObjectKeyFormat><SimplePrefix/><PartitionedPrefix/></TargetObjectKeyFormat>",
		"MalformedXML",
	)
	put("unknown-target", "", "InvalidTargetBucketForLogging")
	w := doRequest(h, newRequest("GET", path, "", headers))
	requireStatus(t, w, 200)
	if !strings.Contains(w.Body.String(), grant) ||
		strings.Contains(w.Body.String(), "<TargetObjectKeyFormat>") {
		t.Fatal(w.Body.String())
	}
	if _, err := h.flushServerAccessLogBatch(
		&serverAccessLogBatch{
			TargetBucket: "target-logging",
			Entries:      []serverAccessLogEntry{{SourceBucket: "source-logging"}},
		},
		time.Now(),
	); !errors.Is(
		err,
		errLogFlushAccessDenied,
	) {
		t.Fatalf("delivery without permission: %v", err)
	}
}
