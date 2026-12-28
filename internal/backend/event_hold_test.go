package backend

import (
	"errors"
	"testing"
	"time"
)

func TestEventHoldRollingAndFixedDeadlines(t *testing.T) {
	t.Parallel()
	now := time.Date(2030, time.June, 1, 12, 0, 0, 0, time.UTC)
	fixed := now.AddDate(0, 0, 3)
	obj := Object{
		RetentionMode:   RetentionModeGovernance,
		RetainUntilDate: &fixed,
		EventHold:       EventHold{Status: "ON", Duration: EventHoldDuration{Days: 2}},
	}
	if got := obj.EffectiveRetainUntil(now); !got.Equal(fixed) {
		t.Fatalf("fixed deadline shortened: %v", got)
	}
	release := now.AddDate(0, 0, 2)
	want := release.AddDate(0, 0, 2)
	if got := obj.EffectiveRetainUntil(
		release,
	); !got.Equal(want) ||
		!obj.RetainUntilDate.Equal(fixed) {
		t.Fatalf("rolling deadline %v, stored %v", got, obj.RetainUntilDate)
	}
	hold, until, err := obj.retentionChange(
		&ObjectLockRetention{Mode: obj.RetentionMode, EventHold: "OFF"},
		release,
	)
	if err != nil || hold.Status != "OFF" || !until.Equal(want) {
		t.Fatalf("release: %+v %v %v", hold, until, err)
	}
	obj.EventHold, obj.RetainUntilDate = hold, until
	if got := obj.EffectiveRetainUntil(release.Add(time.Hour)); !got.Equal(want) {
		t.Fatalf("released deadline moved: %v", got)
	}
}

func TestEventHoldVersionProtection(t *testing.T) {
	t.Parallel()
	b := New()
	const bucket = "held-versions"
	if err := b.CreateBucketWithObjectLock(bucket); err != nil {
		t.Fatal(err)
	}
	cfg := &ObjectLockConfiguration{
		ObjectLockEnabled: "Enabled",
		Rule: &ObjectLockRule{
			DefaultRetention: &DefaultRetention{
				Mode:             RetentionModeGovernance,
				DefaultEventHold: &EventHoldDuration{Years: 1},
			},
		},
	}
	if err := b.PutObjectLockConfiguration(bucket, cfg); err != nil {
		t.Fatal(err)
	}
	held, err := b.PutObject(bucket, "key", nil, PutObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	explicit := time.Now().Add(48 * time.Hour)
	latest, err := b.PutObject(
		bucket,
		"key",
		nil,
		PutObjectOptions{RetentionMode: RetentionModeGovernance, RetainUntilDate: &explicit},
	)
	if err != nil || latest.EventHold.Status != "" {
		t.Fatalf("explicit retention: %+v %v", latest, err)
	}
	if _, err := b.DeleteObjectVersion(
		bucket,
		"key",
		held.VersionId,
		true,
	); !errors.Is(
		err,
		ErrObjectLocked,
	) {
		t.Fatalf("bypass deleted held version: %v", err)
	}
	if err := b.PutObjectRetention(
		bucket,
		"key",
		held.VersionId,
		&ObjectLockRetention{},
		true,
	); !errors.Is(
		err,
		ErrObjectLocked,
	) {
		t.Fatalf("clearing retention removed event hold: %v", err)
	}
	for _, duration := range []EventHoldDuration{{}, {Days: 1, Years: 1}, {Days: 36501}, {Years: 101}, {Days: -1}} {
		change := &ObjectLockRetention{
			Mode:              RetentionModeGovernance,
			EventHold:         "ON",
			EventHoldDuration: &duration,
		}
		if err := b.PutObjectRetention(bucket, "key", held.VersionId, change, true); err == nil {
			t.Errorf("accepted invalid duration %+v", duration)
		}
	}
	current, err := b.GetObjectRetention(bucket, "key", held.VersionId)
	if err != nil || current.EventHold != "ON" || current.EventHoldDuration == nil ||
		current.EventHoldDuration.Years != 1 {
		t.Fatalf("invalid update changed hold: %+v %v", current, err)
	}
	if err := b.PutObjectRetention(
		bucket,
		"key",
		held.VersionId,
		&ObjectLockRetention{Mode: RetentionModeGovernance, EventHold: "OFF"},
		false,
	); err != nil {
		t.Fatal(err)
	}
	if _, err := b.DeleteObjectVersion(
		bucket,
		"key",
		held.VersionId,
		false,
	); !errors.Is(
		err,
		ErrObjectLocked,
	) {
		t.Fatalf("release removed fixed retention: %v", err)
	}
	if _, err := b.DeleteObjectVersion(bucket, "key", held.VersionId, true); err != nil {
		t.Fatal(err)
	}
}

func TestEventHoldCopyAndMultipart(t *testing.T) {
	t.Parallel()
	b := New()
	const bucket = "event-hold-copy"
	if err := b.CreateBucketWithObjectLock(bucket); err != nil {
		t.Fatal(err)
	}
	hold := EventHold{Status: "ON", Duration: EventHoldDuration{Days: 3}}
	upload, err := b.CreateMultipartUpload(
		bucket,
		"source",
		CreateMultipartUploadOptions{RetentionMode: RetentionModeGovernance, EventHold: hold},
	)
	if err != nil {
		t.Fatal(err)
	}
	part, err := b.UploadPart(bucket, "source", upload.UploadId, 1, []byte("data"))
	if err != nil {
		t.Fatal(err)
	}
	src, err := b.CompleteMultipartUpload(
		bucket,
		"source",
		upload.UploadId,
		[]CompletePart{{PartNumber: 1, ETag: part.ETag}},
	)
	if err != nil || src.EventHold != hold {
		t.Fatalf("completed version: %+v %v", src, err)
	}
	copyObj, _, err := b.CopyObject(bucket, "source", "", bucket, "plain", CopyObjectOptions{})
	if err != nil || copyObj.EventHold.Status != "" {
		t.Fatalf("copy inherited source hold: %+v %v", copyObj, err)
	}
	hold.Duration = EventHoldDuration{Years: 1}
	copyObj, _, err = b.CopyObject(
		bucket,
		"source",
		"",
		bucket,
		"locked",
		CopyObjectOptions{RetentionMode: RetentionModeCompliance, EventHold: hold},
	)
	if err != nil || copyObj.EventHold != hold {
		t.Fatalf("explicit copy: %+v %v", copyObj, err)
	}
}
