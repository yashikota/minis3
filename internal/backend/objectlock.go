package backend

import (
	"time"
)

// retainUntilDateLayouts lists the accepted RetainUntilDate formats.
// AWS documents RetainUntilDate as ISO 8601, and clients in the wild send
// variants (fractional seconds, Zulu, numeric offsets) that strict RFC3339
// parsing rejects. RFC3339Nano already covers fractional variants, while the
// explicit millis/Zulu layouts keep intent obvious and guard against
// toolchain layout changes.
var retainUntilDateLayouts = []string{
	time.RFC3339Nano,
	time.RFC3339,
	"2006-01-02T15:04:05.000Z",
	"2006-01-02T15:04:05Z",
}

// ParseRetainUntilDate parses an S3 RetainUntilDate value, accepting ISO 8601
// variants (RFC3339Nano, RFC3339, millisecond Zulu, plain Zulu, numeric
// offsets). It returns an error when none of the layouts match.
func ParseRetainUntilDate(value string) (time.Time, error) {
	for _, layout := range retainUntilDateLayouts {
		if t, err := time.Parse(layout, value); err == nil {
			return t, nil
		}
	}
	return time.Time{}, ErrInvalidRequest
}

// GetObjectLockConfiguration returns the Object Lock configuration for a bucket.
func (b *Backend) GetObjectLockConfiguration(bucketName string) (*ObjectLockConfiguration, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	bucket, exists := b.buckets[bucketName]
	if !exists {
		return nil, ErrBucketNotFound
	}

	if !bucket.ObjectLockEnabled {
		return nil, ErrObjectLockNotEnabled
	}

	if bucket.ObjectLockConfiguration == nil {
		return &ObjectLockConfiguration{
			ObjectLockEnabled: "Enabled",
		}, nil
	}

	return snapshot(bucket.ObjectLockConfiguration), nil
}

// PutObjectLockConfiguration sets the Object Lock configuration for a bucket.
func (b *Backend) PutObjectLockConfiguration(
	bucketName string,
	config *ObjectLockConfiguration,
) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	bucket, exists := b.buckets[bucketName]
	if !exists {
		return ErrBucketNotFound
	}

	// If Object Lock is not yet enabled, allow enabling it only if versioning is Enabled
	if !bucket.ObjectLockEnabled && bucket.VersioningStatus != VersioningEnabled {
		return ErrObjectLockNotEnabled
	}

	// ObjectLockEnabled must be "Enabled"
	if config.ObjectLockEnabled != "" && config.ObjectLockEnabled != "Enabled" {
		return ErrInvalidObjectLockConfig
	}

	// Validate DefaultRetention if present
	if config.Rule != nil && config.Rule.DefaultRetention != nil {
		dr := config.Rule.DefaultRetention
		// Mode must be GOVERNANCE or COMPLIANCE
		if dr.Mode != RetentionModeGovernance && dr.Mode != RetentionModeCompliance {
			return ErrInvalidObjectLockConfig
		}
		// Cannot specify both Days and Years
		if dr.Days > 0 && dr.Years > 0 {
			return ErrInvalidObjectLockConfig
		}
		// Days/Years must be positive
		if dr.Days < 0 || dr.Years < 0 {
			return ErrInvalidRetentionPeriod
		}
		if dr.DefaultEventHold != nil {
			if err := dr.DefaultEventHold.Validate(); err != nil {
				return ErrInvalidObjectLockConfig
			}
		} else if dr.Days == 0 && dr.Years == 0 {
			return ErrInvalidRetentionPeriod
		}
	}

	// Enable Object Lock only once the configuration is known to be valid:
	// enabling is irreversible, so a rejected request must not flip it.
	bucket.ObjectLockEnabled = true
	bucket.ObjectLockConfiguration = snapshot(config)
	return nil
}

// GetObjectRetention returns the retention settings for an object.
func (b *Backend) GetObjectRetention(
	bucketName, key, versionId string,
) (*ObjectLockRetention, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	obj, err := b.lockTargetLocked(bucketName, key, versionId)
	if err != nil {
		return nil, err
	}

	if obj.RetentionMode == "" {
		return nil, ErrNoSuchObjectLockConfig
	}

	retention := &ObjectLockRetention{
		Mode: obj.RetentionMode,
	}
	retention.EventHold = obj.EventHold.Status
	if obj.EventHold.Status == "ON" {
		duration := obj.EventHold.Duration
		retention.EventHoldDuration = &duration
	}
	if until := obj.EffectiveRetainUntil(time.Now()); until != nil {
		retention.RetainUntilDate = until.Format(time.RFC3339Nano)
	}

	return retention, nil
}

// PutObjectRetention sets the retention settings for an object.
func (b *Backend) PutObjectRetention(
	bucketName, key, versionId string,
	retention *ObjectLockRetention,
	bypassGovernance bool,
) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	obj, err := b.lockTargetLocked(bucketName, key, versionId)
	if err != nil {
		return err
	}

	// Validate retention mode
	if retention.Mode != "" && retention.Mode != RetentionModeGovernance &&
		retention.Mode != RetentionModeCompliance {
		return ErrInvalidObjectLockConfig
	}

	now := time.Now().UTC()
	hold, newRetainUntil, err := obj.retentionChange(retention, now)
	if err != nil {
		return err
	}
	// Both fixed and rolling retention must be accounted for when checking
	// whether a change would shorten the existing protection.
	current := obj.EffectiveRetainUntil(now)
	protected := obj.RetentionMode == RetentionModeCompliance ||
		(obj.RetentionMode == RetentionModeGovernance && !bypassGovernance)
	if protected && current != nil && now.Before(*current) {
		next := Object{RetainUntilDate: newRetainUntil, EventHold: hold}
		deadline := next.EffectiveRetainUntil(now)
		if retention.Mode != obj.RetentionMode || deadline == nil || deadline.Before(*current) {
			return ErrObjectLocked
		}
	}
	obj.EventHold = hold
	obj.RetentionMode = retention.Mode
	obj.RetainUntilDate = newRetainUntil
	b.syncReplicaMetadataLocked(
		bucketName,
		obj,
		"GetObjectRetention",
		"ReplicateObject",
		func(replica *Object) {
			replica.EventHold = obj.EventHold
			replica.RetentionMode = obj.RetentionMode
			replica.RetainUntilDate = snapshot(obj.RetainUntilDate)
		},
	)

	return nil
}

// validateRetentionMode validates an Object Lock retention mode.
// Empty mode is allowed (no retention). Only GOVERNANCE and COMPLIANCE are
// accepted; any other value returns ErrInvalidRequest to keep the
// Put/Copy/Multipart paths consistent with PutObjectRetention validation.
func validateRetentionMode(mode string) error {
	if mode == "" {
		return nil
	}
	if mode != RetentionModeGovernance && mode != RetentionModeCompliance {
		return ErrInvalidRequest
	}
	return nil
}

// validateWriteLock checks an explicit destination lock before initiating an
// upload or publishing a new object version.
func (bucket *Bucket) validateWriteLock(
	mode string,
	until *time.Time,
	legal string,
	hold EventHold,
) error {
	if !bucket.ObjectLockEnabled && (mode != "" || legal != "" || hold.Status != "") {
		return ErrInvalidRequest
	}
	if !hold.valid() || hold.Status != "" && mode == "" {
		return ErrInvalidRequest
	}
	if mode != "" && until == nil && hold.Status != "ON" {
		return ErrInvalidRequest
	}
	return validateRetentionMode(mode)
}

// Put, Copy and multipart completion all create a new version. Never inherit a
// source lock during copy. Apply the bucket default only to implicit retention.
func (obj *Object) applyWriteLock(
	bucket *Bucket,
	mode string,
	until *time.Time,
	legal string,
	hold EventHold,
) error {
	if err := bucket.validateWriteLock(mode, until, legal, hold); err != nil {
		return err
	}
	obj.RetentionMode = mode
	obj.RetainUntilDate = until
	obj.LegalHoldStatus = legal
	obj.EventHold = hold
	applyDefaultRetention(bucket, obj)
	return nil
}

// GetObjectLegalHold returns the legal hold status for an object.
func (b *Backend) GetObjectLegalHold(
	bucketName, key, versionId string,
) (*ObjectLockLegalHold, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	obj, err := b.lockTargetLocked(bucketName, key, versionId)
	if err != nil {
		return nil, err
	}

	status := obj.LegalHoldStatus
	if status == "" {
		return nil, ErrNoSuchObjectLockConfig
	}

	return &ObjectLockLegalHold{
		Status: status,
	}, nil
}

// PutObjectLegalHold sets the legal hold status for an object.
func (b *Backend) PutObjectLegalHold(
	bucketName, key, versionId string,
	legalHold *ObjectLockLegalHold,
) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	obj, err := b.lockTargetLocked(bucketName, key, versionId)
	if err != nil {
		return err
	}

	// Validate legal hold status
	if legalHold.Status != LegalHoldStatusOn && legalHold.Status != LegalHoldStatusOff {
		return ErrInvalidObjectLockConfig
	}

	obj.LegalHoldStatus = legalHold.Status
	b.syncReplicaMetadataLocked(
		bucketName,
		obj,
		"GetObjectLegalHold",
		"ReplicateObject",
		func(replica *Object) { replica.LegalHoldStatus = obj.LegalHoldStatus },
	)
	return nil
}

// applyDefaultRetention applies the bucket's default retention configuration
// to an object that does not already have explicit retention set.
// Caller must hold the lock.
func applyDefaultRetention(bucket *Bucket, obj *Object) {
	if !bucket.ObjectLockEnabled || obj.RetentionMode != "" {
		return
	}
	cfg := bucket.ObjectLockConfiguration
	if cfg == nil || cfg.Rule == nil || cfg.Rule.DefaultRetention == nil {
		return
	}
	dr := cfg.Rule.DefaultRetention
	if dr.Mode == "" {
		return
	}
	obj.RetentionMode = dr.Mode
	if dr.DefaultEventHold != nil {
		obj.EventHold = EventHold{Status: "ON", Duration: *dr.DefaultEventHold}
	}
	if dr.Days == 0 && dr.Years == 0 {
		return
	}
	retainUntil := obj.LastModified
	if dr.Days > 0 {
		retainUntil = retainUntil.AddDate(0, 0, dr.Days)
	} else if dr.Years > 0 {
		retainUntil = retainUntil.AddDate(dr.Years, 0, 0)
	}
	obj.RetainUntilDate = &retainUntil
}

// CreateBucketWithObjectLock creates a bucket with Object Lock enabled.
func (b *Backend) CreateBucketWithObjectLock(name string) error {
	if err := ValidateBucketName(name); err != nil {
		return err
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	if _, exists := b.buckets[name]; exists {
		return ErrBucketAlreadyOwnedByYou
	}

	b.buckets[name] = &Bucket{
		Name:                name,
		CreationDate:        time.Now().UTC(),
		VersioningStatus:    VersioningEnabled, // Object Lock requires versioning
		MFADelete:           MFADeleteDisabled,
		Objects:             make(map[string]*ObjectVersions),
		ObjectOwnership:     "",
		RequestPaymentPayer: RequestPayerBucketOwner,
		ObjectLockEnabled:   true,
	}
	return nil
}

type LockDeleteMarkerError struct{ VersionID string }

func (e *LockDeleteMarkerError) Error() string { return "delete marker: " + ErrObjectNotFound.Error() }
func (e *LockDeleteMarkerError) Unwrap() error { return ErrObjectNotFound }

// lockTargetLocked shares version resolution across retention and legal holds.
// The caller must hold the backend lock.
func (b *Backend) lockTargetLocked(bucketName, key, versionID string) (*Object, error) {
	bucket := b.buckets[bucketName]
	if bucket == nil {
		return nil, ErrBucketNotFound
	}
	if !bucket.ObjectLockEnabled {
		return nil, ErrObjectLockNotEnabled
	}
	obj, err := b.objectVersionLocked(bucketName, key, versionID)
	if versionID != "" && err == ErrObjectNotFound {
		return nil, ErrVersionNotFound
	}
	if err != nil {
		return nil, err
	}
	if obj.IsDeleteMarker {
		return nil, &LockDeleteMarkerError{VersionID: obj.VersionId}
	}
	return obj, nil
}
