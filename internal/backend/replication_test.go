package backend

import (
	"errors"
	"testing"
)

func TestReplicationSelectsVersionsAndDestinations(t *testing.T) {
	t.Parallel()
	b := New()
	for _, name := range []string{"source", "mirror", "archive"} {
		if err := b.CreateGeneralBucket(name, CreateBucketOptions{Owner: "test"}); err != nil {
			t.Fatal(err)
		}
		if err := b.SetBucketVersioning(name, VersioningEnabled, MFADeleteDisabled); err != nil {
			t.Fatal(err)
		}
	}
	const trust = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"s3.amazonaws.com"},"Action":"sts:AssumeRole"}]}`
	role, err := b.CreateRole(DefaultAccountID, "replicate", "/", trust, 3600)
	if err != nil {
		t.Fatal(err)
	}
	const policy = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObjectVersionForReplication","s3:GetObjectVersionTagging","s3:ReplicateObject","s3:ReplicateTags","s3:ReplicateDelete"],"Resource":"arn:aws:s3:::*/*"}]}`
	if err = b.SetRolePolicy(DefaultAccountID, "replicate", "sync", new(policy)); err != nil {
		t.Fatal(err)
	}
	plan := &ReplicationPlan{Role: role.Arn, Rules: []ReplicationRule{
		{Destination: "mirror", Prefix: "keep/", DeleteMarkers: true},
		{
			Destination:  "archive",
			Prefix:       "keep/",
			Priority:     4,
			Tags:         map[string]string{"class": "cold"},
			StorageClass: "GLACIER",
		},
		{Destination: "archive", Prefix: "keep/", Priority: 2, StorageClass: "STANDARD_IA"},
	}}
	if err = b.SetReplication("source", plan); err != nil {
		t.Fatal(err)
	}
	if err = b.SetBucketVersioning(
		"source",
		VersioningSuspended,
		MFADeleteDisabled,
	); !errors.Is(
		err,
		ErrReplicationConfigured,
	) {
		t.Fatal(err)
	}
	plan.Rules[1].Tags["class"] = "changed"
	put := func(key string) *Object {
		t.Helper()
		obj, err := b.PutObject(
			"source",
			key,
			[]byte("abc"),
			PutObjectOptions{Tags: map[string]string{"class": "cold"}},
		)
		if err != nil {
			t.Fatal(err)
		}
		return obj
	}
	if got := put("skip").ReplicationStatus; got != "" {
		t.Fatalf("unmatched object status %q", got)
	}
	const key = "keep/data"
	src := put(key)
	if src.ReplicationStatus != "COMPLETED" {
		t.Fatalf("source status %q", src.ReplicationStatus)
	}
	for _, dest := range []string{"archive", "mirror"} {
		got, err := b.GetObjectVersion(dest, key, src.VersionId)
		if err != nil || got.ReplicationStatus != "REPLICA" || string(got.Data) != "abc" ||
			got.Tags["class"] != "cold" ||
			dest == "archive" && got.StorageClass != "GLACIER" {
			t.Fatalf("%s: %+v %v", dest, got, err)
		}
	}
	if _, err = b.PutObjectTagging(
		"source",
		key,
		src.VersionId,
		map[string]string{"class": "new"},
	); err != nil {
		t.Fatal(err)
	}
	if _, err = b.DeleteObject("source", key, false); err != nil {
		t.Fatal(err)
	}
	if latest, err := b.GetObject("mirror", key); err != nil || !latest.IsDeleteMarker {
		t.Fatalf("expected replicated delete marker: %v %v", latest, err)
	}
	if archived, err := b.GetObject(
		"archive",
		key,
	); err != nil || archived.IsDeleteMarker ||
		archived.Tags["class"] != "new" {
		t.Fatalf("unexpected archive state: %v %v", archived, err)
	}
	if err = b.SetRolePolicy(DefaultAccountID, "replicate", "sync", nil); err != nil {
		t.Fatal(err)
	}
	if got := put(key).ReplicationStatus; got != "FAILED" {
		t.Fatalf("expected failed status after permissions revoked: %q", got)
	}
	if err = b.SetReplication("source", nil); err != nil {
		t.Fatal(err)
	}
	if latest := put(key); latest.ReplicationStatus != "" {
		t.Fatal(latest.ReplicationStatus)
	} else if _, err = b.GetObjectVersion("mirror", key, latest.VersionId); !errors.Is(err, ErrVersionNotFound) {
		t.Fatal(err)
	}
}
