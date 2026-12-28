package backend

import (
	"errors"
	"strconv"
	"testing"
	"time"
)

func TestConfigurationLimitsAndIsolation(t *testing.T) {
	t.Parallel()
	b := New()
	const name = "settings"
	if err := b.SetConfiguration(
		name,
		"metrics",
		"first",
		"test",
	); !errors.Is(
		err,
		ErrBucketNotFound,
	) {
		t.Fatalf("missing bucket: %v", err)
	}
	if err := b.CreateBucket(name); err != nil {
		t.Fatal(err)
	}
	for i := range 1000 {
		if err := b.SetConfiguration(name, "metrics", strconv.Itoa(i), "one"); err != nil {
			t.Fatal(err)
		}
	}
	if err := b.SetConfiguration(
		name,
		"metrics",
		"extra",
		"two",
	); !errors.Is(
		err,
		ErrTooManyConfigurations,
	) {
		t.Fatalf("limit: %v", err)
	}
	if err := b.SetConfiguration(name, "analytics", "extra", "independent"); err != nil {
		t.Fatal(err)
	}
	old, _ := b.GetBucket(name)
	if err := b.SetConfiguration(name, "metrics", "0", "two"); err != nil {
		t.Fatal(err)
	}
	if got := old.Configurations["metrics"]["0"]; got != "one" {
		t.Fatalf("snapshot changed to %s", got)
	}
	delete(old.Configurations, "metrics")
	now, _ := b.GetBucket(name)
	if got := now.Configurations["metrics"]["0"]; got != "two" {
		t.Fatalf("replacement at limit: %s", got)
	}
	if err := b.SetConfiguration(name, "metrics", "0", ""); err != nil {
		t.Fatal(err)
	}
	if err := b.SetConfiguration(
		name,
		"metrics",
		"0",
		"",
	); !errors.Is(
		err,
		ErrNoSuchConfiguration,
	) {
		t.Fatalf("missing document: %v", err)
	}
	if err := b.SetConfiguration(name, "metrics", "extra", "three"); err != nil {
		t.Fatal(err)
	}
}

func TestMetadataUpdates(t *testing.T) {
	t.Parallel()
	b := New()
	const name = "metadata-bucket"
	if err := b.CreateBucket(name); err != nil {
		t.Fatal(err)
	}
	if err := b.CreateMetadata(
		name,
		BucketMetadata{Journal: MetadataTable{Expiration: "DISABLED", Algorithm: "AES256"}},
	); err != nil {
		t.Fatal(err)
	}
	if err := b.UpdateBucket(
		name,
		func(bucket *Bucket) { bucket.Metadata.CreatedAt = time.Now().Add(time.Hour) },
	); err != nil {
		t.Fatal(err)
	}
	if err := b.UpdateMetadata(
		name,
		"inventory",
		MetadataTable{Enabled: true},
	); !errors.Is(
		err,
		ErrMetadataPending,
	) {
		t.Fatal(err)
	}
	if err := b.UpdateBucket(
		name,
		func(bucket *Bucket) { bucket.Metadata.CreatedAt = time.Now().Add(-time.Hour) },
	); err != nil {
		t.Fatal(err)
	}
	if err := b.UpdateMetadata(
		name,
		"journal",
		MetadataTable{Expiration: "ENABLED", Days: 10},
	); err != nil {
		t.Fatal(err)
	}
	if err := b.UpdateMetadata(name, "annotation", MetadataTable{Enabled: true}); err != nil {
		t.Fatal(err)
	}
	bucket, _ := b.GetBucket(name)
	if bucket.Metadata.Journal.Algorithm != "AES256" || bucket.Metadata.Journal.Days != 10 ||
		!bucket.Metadata.Annotation.Enabled ||
		bucket.Metadata.Inventory.Enabled {
		t.Fatalf("unexpected metadata: %+v", bucket.Metadata)
	}
	if err := b.DeleteBucket(name); err != nil {
		t.Fatal(err)
	}
	if err := b.DeleteMetadata(name); !errors.Is(err, ErrBucketNotFound) {
		t.Fatal(err)
	}
}
