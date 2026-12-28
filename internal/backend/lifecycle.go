package backend

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// ApplyLifecycle evaluates lifecycle rules against current backend state.
// dayDuration is used as the "one day" unit for debug/test environments.
func (b *Backend) ApplyLifecycle(now time.Time, dayDuration time.Duration) {
	if dayDuration <= 0 {
		dayDuration = 24 * time.Hour
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	for _, bucket := range b.buckets {
		b.expireRestoredArchivedObjects(bucket, now)
		if bucket.LifecycleConfiguration == nil {
			continue
		}
		b.applyBucketLifecycle(bucket, now, dayDuration)
	}
	b.applyMultipartLifecycle(now, dayDuration)
}

func (b *Backend) expireRestoredArchivedObjects(bucket *Bucket, now time.Time) {
	if bucket == nil {
		return
	}
	for _, versions := range bucket.Objects {
		if versions == nil {
			continue
		}
		for _, obj := range versions.Versions {
			if obj == nil {
				continue
			}
			_ = b.restoreExpiredArchivedObjectIfNeeded(obj, now)
		}
	}
}

func (b *Backend) applyBucketLifecycle(bucket *Bucket, now time.Time, dayDuration time.Duration) {
	for key, versions := range bucket.Objects {
		if versions == nil || len(versions.Versions) == 0 {
			delete(bucket.Objects, key)
			continue
		}

		if b.shouldExpireCurrentVersion(bucket, key, versions, now, dayDuration) {
			if bucket.VersioningStatus == VersioningEnabled ||
				bucket.VersioningStatus == VersioningSuspended {
				if !versions.Versions[0].IsDeleteMarker {
					_ = createDeleteMarkerUnlocked(bucket, key)
				}
			} else {
				delete(bucket.Objects, key)
				continue
			}
		}

		updated := bucket.Objects[key]
		b.applyCurrentTransitionRules(
			bucket,
			key,
			updated.Versions,
			bucket.LifecycleConfiguration.Rules,
			now,
			dayDuration,
		)
		b.applyNoncurrentTransitionRules(
			bucket,
			key,
			updated.Versions,
			bucket.LifecycleConfiguration.Rules,
			now,
			dayDuration,
		)
		updated.Versions = applyNoncurrentExpirationRules(
			key,
			updated.Versions,
			bucket.LifecycleConfiguration.Rules,
			now,
			dayDuration,
		)
		if len(updated.Versions) == 0 {
			delete(bucket.Objects, key)
			continue
		}
		if shouldDeleteExpiredObjectDeleteMarker(
			key,
			updated.Versions,
			bucket.LifecycleConfiguration.Rules,
			now,
			dayDuration,
		) {
			delete(bucket.Objects, key)
			continue
		}
		updated.Versions[0].IsLatest = true
	}
}

func (b *Backend) applyCurrentTransitionRules(
	bucket *Bucket,
	key string,
	versions []*Object,
	rules []LifecycleRule,
	now time.Time,
	dayDuration time.Duration,
) {
	if len(versions) == 0 || versions[0] == nil || versions[0].IsDeleteMarker {
		return
	}

	current := versions[0]
	bestClass := ""
	bestDueAt := time.Time{}
	found := false
	for _, rule := range rules {
		if !isLifecycleRuleEnabled(rule) || len(rule.Transition) == 0 {
			continue
		}
		if !lifecycleRuleMatchesObject(rule, key, current) {
			continue
		}
		targetStorageClass, dueAt, ok := dueLifecycleTransitionStorageClass(
			rule.Transition,
			current.LastModified,
			now,
			dayDuration,
		)
		if !ok || !transitionSizeAllowed(bucket, rule, current, targetStorageClass) {
			continue
		}
		if !found || !dueAt.Before(bestDueAt) {
			bestClass = targetStorageClass
			bestDueAt = dueAt
			found = true
		}
	}
	if found {
		b.applyLifecycleStorageClassTransition(bucket, key, current, bestClass, now)
	}
}

func dueLifecycleTransitionStorageClass(
	transitions []LifecycleTransition,
	lastModified, now time.Time,
	dayDuration time.Duration,
) (string, time.Time, bool) {
	bestClass := ""
	bestDueAt := time.Time{}
	found := false

	for _, transition := range transitions {
		if strings.TrimSpace(transition.StorageClass) == "" {
			continue
		}

		dueAt, ok := lifecycleTransitionDueAt(transition, lastModified, dayDuration)
		if !ok || dueAt.After(now) {
			continue
		}
		if !found || !dueAt.Before(bestDueAt) {
			bestClass = transition.StorageClass
			bestDueAt = dueAt
			found = true
		}
	}

	return bestClass, bestDueAt, found
}

func lifecycleTransitionDueAt(
	transition LifecycleTransition,
	lastModified time.Time,
	dayDuration time.Duration,
) (time.Time, bool) {
	if transition.Days > 0 || transition.DaysSet {
		return LifecycleDeadline(lastModified, transition.Days, dayDuration), true
	}
	if transition.Date == "" {
		return time.Time{}, false
	}

	transitionDate, err := parseLifecycleDate(transition.Date)
	if err != nil {
		return time.Time{}, false
	}
	return transitionDate, true
}

func (b *Backend) applyNoncurrentTransitionRules(
	bucket *Bucket,
	key string,
	versions []*Object,
	rules []LifecycleRule,
	now time.Time,
	dayDuration time.Duration,
) {
	if len(versions) == 0 {
		return
	}

	type transitionCandidate struct {
		storageClass string
		dueAt        time.Time
	}
	candidates := make(map[*Object]transitionCandidate)

	for _, rule := range rules {
		if !isLifecycleRuleEnabled(rule) || len(rule.NoncurrentVersionTransition) == 0 {
			continue
		}

		seenMatchingNoncurrent := 0
		for _, obj := range versions {
			if obj == nil || obj.IsLatest || obj.IsDeleteMarker {
				continue
			}
			if !lifecycleRuleMatchesObject(rule, key, obj) {
				continue
			}
			seenMatchingNoncurrent++

			targetStorageClass, dueAt, ok := dueNoncurrentTransitionStorageClass(
				rule.NoncurrentVersionTransition,
				obj.LastModified,
				now,
				dayDuration,
				seenMatchingNoncurrent,
			)
			if !ok || !transitionSizeAllowed(bucket, rule, obj, targetStorageClass) {
				continue
			}
			current, exists := candidates[obj]
			if !exists || !dueAt.Before(current.dueAt) {
				candidates[obj] = transitionCandidate{
					storageClass: targetStorageClass,
					dueAt:        dueAt,
				}
			}
		}
	}

	for obj, candidate := range candidates {
		b.applyLifecycleStorageClassTransition(
			bucket,
			key,
			obj,
			candidate.storageClass,
			now,
		)
	}
}

func cloudStorageClass() string {
	value := strings.TrimSpace(os.Getenv("MINIS3_CLOUD_STORAGE_CLASS"))
	if value == "" {
		return "GLACIER"
	}
	return value
}

func cloudTargetBucketName(storageClass string) string {
	value := strings.TrimSpace(os.Getenv("MINIS3_CLOUD_TARGET_BUCKET"))
	if value != "" {
		return value
	}
	return fmt.Sprintf("rgwx-default-%s-cloud-bucket", strings.ToLower(storageClass))
}

func cloudTargetStorageClass() string {
	value := strings.TrimSpace(os.Getenv("MINIS3_CLOUD_TARGET_STORAGE_CLASS"))
	if value == "" {
		return "STANDARD"
	}
	return value
}

func cloudRetainHeadObject() bool {
	value := strings.TrimSpace(os.Getenv("MINIS3_CLOUD_RETAIN_HEAD_OBJECT"))
	if value == "" {
		return true
	}
	parsed, err := strconv.ParseBool(value)
	if err != nil {
		return true
	}
	return parsed
}

func cloudObjectKey(sourceBucket, sourceKey, versionID string) string {
	key := sourceBucket + "/" + sourceKey
	if versionID != "" && versionID != NullVersionId {
		key += "-" + versionID
	}
	return key
}

func (b *Backend) applyLifecycleStorageClassTransition(
	sourceBucket *Bucket,
	sourceKey string,
	obj *Object,
	targetStorageClass string,
	now time.Time,
) {
	if obj == nil {
		return
	}
	if strings.EqualFold(obj.StorageClass, targetStorageClass) {
		return
	}
	obj.StorageClass = targetStorageClass
	obj.CloudTransitionedAt = nil
	if !strings.EqualFold(targetStorageClass, cloudStorageClass()) {
		return
	}
	transitionedAt := now
	obj.CloudTransitionedAt = &transitionedAt

	targetBucketName := cloudTargetBucketName(targetStorageClass)
	targetBucket, exists := b.buckets[targetBucketName]
	if !exists {
		targetBucket = &Bucket{
			Name:           targetBucketName,
			CreationDate:   now,
			OwnerAccessKey: sourceBucket.OwnerAccessKey,
			Objects:        make(map[string]*ObjectVersions),
		}
		b.buckets[targetBucketName] = targetBucket
	}

	cloudKey := cloudObjectKey(sourceBucket.Name, sourceKey, obj.VersionId)
	copied := *obj
	copied.Key = cloudKey
	copied.StorageClass = cloudTargetStorageClass()
	copied.IsLatest = true
	copied.VersionId = NullVersionId
	copied.LastModified = now
	copied.Data = append([]byte(nil), obj.Data...)
	copied.Size = int64(len(copied.Data))

	targetBucket.Objects[cloudKey] = &ObjectVersions{Versions: []*Object{&copied}}

	if cloudRetainHeadObject() {
		obj.Data = nil
		obj.Size = 0
		obj.RestoreOngoing = false
		obj.RestoreExpiryDate = nil
	}
}

func (b *Backend) restoreExpiredArchivedObjectIfNeeded(obj *Object, now time.Time) bool {
	if obj == nil || !IsArchivedStorageClass(obj.StorageClass) || obj.RestoreExpiryDate == nil {
		return false
	}
	if obj.RestoreExpiryDate.After(now) {
		return false
	}
	obj.Data = nil
	obj.Size = 0
	obj.RestoreOngoing = false
	obj.RestoreExpiryDate = nil
	return true
}

func dueNoncurrentTransitionStorageClass(
	transitions []NoncurrentVersionTransition,
	lastModified, now time.Time,
	dayDuration time.Duration,
	seenMatchingNoncurrent int,
) (string, time.Time, bool) {
	bestClass := ""
	bestDueAt := time.Time{}
	found := false

	for _, transition := range transitions {
		if transition.NoncurrentDays < 0 || !transition.DaysSet && transition.NoncurrentDays == 0 ||
			strings.TrimSpace(transition.StorageClass) == "" {
			continue
		}
		if transition.NewerNoncurrentVersions > 0 &&
			seenMatchingNoncurrent <= transition.NewerNoncurrentVersions {
			continue
		}

		dueAt := LifecycleDeadline(lastModified, transition.NoncurrentDays, dayDuration)
		if dueAt.After(now) {
			continue
		}
		if !found || !dueAt.Before(bestDueAt) {
			bestClass = transition.StorageClass
			bestDueAt = dueAt
			found = true
		}
	}

	return bestClass, bestDueAt, found
}

func (b *Backend) shouldExpireCurrentVersion(
	bucket *Bucket,
	key string,
	versions *ObjectVersions,
	now time.Time,
	dayDuration time.Duration,
) bool {
	if versions == nil || len(versions.Versions) == 0 {
		return false
	}
	current := versions.Versions[0]
	if current.IsDeleteMarker {
		return false
	}

	for _, rule := range bucket.LifecycleConfiguration.Rules {
		if !isLifecycleRuleEnabled(rule) || rule.Expiration == nil {
			continue
		}
		if !lifecycleRuleMatchesObject(rule, key, current) {
			continue
		}
		expiryBaseTime := current.LastModified
		if current.CloudTransitionedAt != nil &&
			strings.EqualFold(current.StorageClass, cloudStorageClass()) {
			expiryBaseTime = *current.CloudTransitionedAt
		}
		if lifecycleExpirationDue(rule.Expiration, expiryBaseTime, now, dayDuration) {
			return true
		}
	}
	return false
}

func applyNoncurrentExpirationRules(
	key string,
	versions []*Object,
	rules []LifecycleRule,
	now time.Time,
	dayDuration time.Duration,
) []*Object {
	if len(versions) == 0 {
		return versions
	}

	toDelete := make(map[int]struct{})
	for _, rule := range rules {
		nc := rule.NoncurrentVersionExpiration
		if !isLifecycleRuleEnabled(rule) || nc == nil || nc.NoncurrentDays <= 0 {
			continue
		}

		seenMatchingNoncurrent := 0
		for idx, obj := range versions {
			if obj.IsLatest || obj.IsDeleteMarker {
				continue
			}
			if !lifecycleRuleMatchesObject(rule, key, obj) {
				continue
			}
			seenMatchingNoncurrent++
			if nc.NewerNoncurrentVersions > 0 &&
				seenMatchingNoncurrent <= nc.NewerNoncurrentVersions {
				continue
			}
			if lifecycleNoncurrentExpirationDue(
				nc,
				obj.LastModified,
				now,
				dayDuration,
			) {
				toDelete[idx] = struct{}{}
			}
		}
	}

	if len(toDelete) == 0 {
		return versions
	}

	next := make([]*Object, 0, len(versions)-len(toDelete))
	for idx, obj := range versions {
		if _, ok := toDelete[idx]; ok {
			continue
		}
		next = append(next, obj)
	}
	return next
}

func isLifecycleRuleEnabled(rule LifecycleRule) bool {
	return rule.Status == LifecycleStatusEnabled
}

// LifecycleDeadline returns the first UTC midnight after the configured
// number of days. Accelerated test clocks use continuous simulated days.
func LifecycleDeadline(base time.Time, days int, dayDuration time.Duration) time.Time {
	if dayDuration == 24*time.Hour {
		return base.UTC().Truncate(24*time.Hour).AddDate(0, 0, days+1)
	}
	return base.Add(time.Duration(days) * dayDuration)
}

// LifecycleRuleMatchesObject is shared by execution and S3 response headers.
func LifecycleRuleMatchesObject(rule LifecycleRule, key string, obj *Object) bool {
	return lifecycleRuleMatchesObject(rule, key, obj)
}

func lifecycleRuleMatchesObject(rule LifecycleRule, key string, obj *Object) bool {
	if obj == nil {
		return false
	}
	if rule.Prefix != "" && !strings.HasPrefix(key, rule.Prefix) {
		return false
	}
	if rule.Filter == nil {
		return true
	}

	filter := rule.Filter
	if filter.Prefix != "" && !strings.HasPrefix(key, filter.Prefix) {
		return false
	}
	if filter.GreaterThanSet && obj.Size == 0 || !lifecycleObjectSizeMatch(
		obj.Size,
		filter.ObjectSizeGreaterThan,
		filter.ObjectSizeLessThan,
	) {
		return false
	}
	if filter.Tag != nil && !objectHasTag(obj, *filter.Tag) {
		return false
	}

	if filter.And != nil {
		if filter.And.Prefix != "" && !strings.HasPrefix(key, filter.And.Prefix) {
			return false
		}
		if filter.And.GreaterThanSet && obj.Size == 0 || !lifecycleObjectSizeMatch(
			obj.Size,
			filter.And.ObjectSizeGreaterThan,
			filter.And.ObjectSizeLessThan,
		) {
			return false
		}
		for _, tag := range filter.And.Tags {
			if !objectHasTag(obj, tag) {
				return false
			}
		}
	}
	return true
}

func lifecycleObjectSizeMatch(size int64, greaterThan, lessThan int64) bool {
	if greaterThan > 0 && size <= greaterThan {
		return false
	}
	if lessThan > 0 && size >= lessThan {
		return false
	}
	return true
}

func objectHasTag(obj *Object, tag Tag) bool {
	if obj == nil || obj.Tags == nil || tag.Key == "" {
		return false
	}
	value, ok := obj.Tags[tag.Key]
	return ok && value == tag.Value
}

func lifecycleExpirationDue(
	expiration *LifecycleExpiration,
	lastModified, now time.Time,
	dayDuration time.Duration,
) bool {
	if expiration == nil {
		return false
	}
	if expiration.Days > 0 {
		return !LifecycleDeadline(lastModified, expiration.Days, dayDuration).After(now)
	}
	if expiration.Date != "" {
		date, err := parseLifecycleDate(expiration.Date)
		if err != nil {
			return false
		}
		return !date.After(now)
	}
	return false
}

func lifecycleNoncurrentExpirationDue(
	expiration *NoncurrentVersionExpiration,
	lastModified, now time.Time,
	dayDuration time.Duration,
) bool {
	if expiration == nil || expiration.NoncurrentDays <= 0 {
		return false
	}
	return !LifecycleDeadline(lastModified, expiration.NoncurrentDays, dayDuration).After(now)
}

func shouldDeleteExpiredObjectDeleteMarker(
	key string,
	versions []*Object,
	rules []LifecycleRule,
	now time.Time,
	dayDuration time.Duration,
) bool {
	if len(versions) == 0 || !versions[0].IsDeleteMarker {
		return false
	}
	if hasNonDeleteVersion(versions) {
		return false
	}

	currentDeleteMarker := versions[0]
	for _, rule := range rules {
		if !isLifecycleRuleEnabled(rule) || rule.Expiration == nil {
			continue
		}
		if !lifecycleRuleMatchesObject(rule, key, currentDeleteMarker) {
			continue
		}

		expiration := rule.Expiration
		if expiration.ExpiredObjectDeleteMarker {
			return true
		}
		if expiration.Days > 0 {
			if !LifecycleDeadline(
				currentDeleteMarker.LastModified,
				expiration.Days,
				dayDuration,
			).After(now) {
				return true
			}
			continue
		}
		if expiration.Date != "" {
			expiryDate, err := parseLifecycleDate(expiration.Date)
			if err == nil && !expiryDate.After(now) {
				return true
			}
		}
	}
	return false
}

func hasNonDeleteVersion(versions []*Object) bool {
	for _, version := range versions {
		if !version.IsDeleteMarker {
			return true
		}
	}
	return false
}

func (b *Backend) applyMultipartLifecycle(now time.Time, dayDuration time.Duration) {
	for uploadID, upload := range b.uploads {
		if upload == nil {
			continue
		}
		bucket, ok := b.buckets[upload.Bucket]
		if !ok || bucket.LifecycleConfiguration == nil {
			continue
		}
		_, deadline := bucket.LifecycleConfiguration.UploadAbort(upload, dayDuration)
		if !deadline.IsZero() && !deadline.After(now) {
			delete(b.uploads, uploadID)
		}
	}
}

// UploadAbort returns the first scheduled abort and its rule ID.
func (c *LifecycleConfiguration) UploadAbort(
	upload *MultipartUpload,
	dayDuration time.Duration,
) (string, time.Time) {
	if c == nil || upload == nil {
		return "", time.Time{}
	}
	initiated, err := time.Parse(time.RFC3339, upload.Initiated)
	if err != nil {
		return "", time.Time{}
	}
	var best time.Time
	var id string
	for _, r := range c.Rules {
		a := r.AbortIncompleteMultipartUpload
		if !isLifecycleRuleEnabled(r) || a == nil || a.DaysAfterInitiation <= 0 ||
			!lifecycleRuleMatchesUpload(r, upload) {
			continue
		}
		deadline := LifecycleDeadline(initiated, a.DaysAfterInitiation, dayDuration)
		if best.IsZero() || deadline.Before(best) {
			id, best = r.ID, deadline
		}
	}
	return id, best
}

func lifecycleRuleMatchesUpload(rule LifecycleRule, upload *MultipartUpload) bool {
	if upload == nil {
		return false
	}
	key := upload.Key
	if rule.Prefix != "" && !strings.HasPrefix(key, rule.Prefix) {
		return false
	}
	if rule.Filter == nil {
		return true
	}
	if rule.Filter.Prefix != "" && !strings.HasPrefix(key, rule.Filter.Prefix) {
		return false
	}
	if rule.Filter.Tag != nil && !uploadHasTag(upload, *rule.Filter.Tag) {
		return false
	}
	if rule.Filter.And != nil {
		if rule.Filter.And.Prefix != "" && !strings.HasPrefix(key, rule.Filter.And.Prefix) {
			return false
		}
		for _, tag := range rule.Filter.And.Tags {
			if !uploadHasTag(upload, tag) {
				return false
			}
		}
	}
	return true
}

func uploadHasTag(upload *MultipartUpload, tag Tag) bool {
	if upload == nil || upload.Tags == nil || tag.Key == "" {
		return false
	}
	value, ok := upload.Tags[tag.Key]
	return ok && value == tag.Value
}

func parseLifecycleDate(value string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339, value); err == nil {
		return t.UTC(), nil
	}
	if t, err := time.Parse("2006-01-02", value); err == nil {
		return t.UTC(), nil
	}
	return time.Time{}, fmt.Errorf("invalid lifecycle date: %q", value)
}

// Explicit size filters override the default threshold for a transition.
func transitionSizeAllowed(bucket *Bucket, rule LifecycleRule, obj *Object, class string) bool {
	if obj.Size >= 128*1024 || bucket == nil || bucket.LifecycleConfiguration == nil {
		return true
	}
	if f := rule.Filter; f != nil {
		if f.GreaterThanSet || f.ObjectSizeGreaterThan != 0 || f.ObjectSizeLessThan != 0 {
			return true
		}
		if a := f.And; a != nil &&
			(a.GreaterThanSet || a.ObjectSizeGreaterThan != 0 || a.ObjectSizeLessThan != 0) {
			return true
		}
	}
	switch bucket.LifecycleConfiguration.TransitionDefaultMinimumObjectSize {
	case "all_storage_classes_128K":
		return false
	case "varies_by_storage_class":
		return class == "GLACIER" || class == "DEEP_ARCHIVE"
	}
	return true
}
