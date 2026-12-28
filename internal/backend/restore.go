package backend

import (
	"errors"
	"os"
	"strconv"
	"strings"
	"time"
)

// RestoreObjectResult contains the result of a RestoreObject operation.
type RestoreObjectResult struct {
	StatusCode int // 200 for already-restored, 202 for new restore
}

var (
	ErrRestoreDeleteMarker = errors.New("cannot restore a delete marker")
	ErrRestoreTier         = errors.New("unsupported retrieval tier")
	ErrRestoreDays         = errors.New("restoration days should be at least 1")
	ErrRestoreRequest      = errors.New("invalid restore request")
)

// RestoreObject is the immediate restore path for local cloud read-through.
func (b *Backend) RestoreObject(
	bucketName, key, versionID string,
	days int,
) (*RestoreObjectResult, error) {
	return b.restore(bucketName, key, versionID, RestoreRequest{Days: &days}, true)
}

// StartRestore models S3 archive retrieval with shortened local delays. A job
// belongs to a version, so overwrites and deletes need no timer cancellation.
func (b *Backend) StartRestore(
	bucketName, key, versionID string,
	req RestoreRequest,
) (*RestoreObjectResult, error) {
	return b.restore(bucketName, key, versionID, req, false)
}

func retrievalDelay(tier string) time.Duration {
	switch tier {
	case "Expedited":
		return 2 * time.Second
	case "Standard":
		return 5 * time.Second
	case "Bulk":
		return 10 * time.Second
	}
	return 0
}

func (b *Backend) restore(
	bucketName, key, versionID string,
	req RestoreRequest,
	immediate bool,
) (*RestoreObjectResult, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	obj, err := b.objectVersionLocked(bucketName, key, versionID)
	if err != nil {
		return nil, err
	}
	if obj.IsDeleteMarker {
		if versionID != "" && !immediate {
			return nil, ErrRestoreDeleteMarker
		}
		return nil, ErrObjectNotFound
	}
	if !IsArchivedStorageClass(obj.StorageClass) {
		return nil, ErrInvalidObjectState
	}
	now := time.Now().UTC()
	tier := "Standard"
	if req.GlacierJobParameters != nil {
		tier = req.GlacierJobParameters.Tier
	}
	delay := retrievalDelay(tier)
	day := restoreDayDuration()
	if req.Days == nil {
		return nil, ErrRestoreRequest
	}
	days := *req.Days
	if !immediate {
		if days <= 0 {
			return nil, ErrRestoreDays
		}
		if day <= 0 || int64(days) > int64((1<<63-1)/day) || delay == 0 ||
			len(req.Unknown) > 0 {
			return nil, ErrRestoreRequest
		}
		if obj.StorageClass == "DEEP_ARCHIVE" && tier == "Expedited" {
			return nil, ErrRestoreTier
		}
		if obj.RestoreReadyAt.After(now) &&
			(obj.RestoreDays != days || delay >= retrievalDelay(obj.RestoreTier)) {
			return nil, ErrRestoreAlreadyInProgress
		}
	}
	hydrateArchivedObjectDataLocked(b, bucketName, key, obj)
	status := 202
	if !obj.RestoreReadyAt.After(now) && obj.RestoreExpiryDate != nil &&
		obj.RestoreExpiryDate.After(now) {
		status = 200
	}
	obj.RestoreReadyAt = time.Time{}
	obj.RestoreTier = ""
	obj.RestoreDays = 0
	obj.RestoreOngoing = false
	ready := now
	if !immediate && status == 202 {
		ready = now.Add(delay)
		obj.RestoreReadyAt = ready
		obj.RestoreTier = tier
		obj.RestoreDays = days
	}
	expiry := ready.Add(time.Duration(days) * day)
	if days <= 0 {
		obj.StorageClass = "STANDARD"
		obj.CloudTransitionedAt = nil
		expiry = now.AddDate(100, 0, 0)
	} else if day == 24*time.Hour && !immediate {
		expiry = expiry.Truncate(day).Add(day)
	}
	obj.RestoreExpiryDate = &expiry
	return &RestoreObjectResult{StatusCode: status}, nil
}

func restoreDayDuration() time.Duration {
	restoreSeconds := 0
	if raw := strings.TrimSpace(os.Getenv("MINIS3_RESTORE_DEBUG_INTERVAL_SECONDS")); raw != "" {
		if seconds, err := strconv.Atoi(raw); err == nil && seconds > 0 {
			restoreSeconds = seconds
		}
	}
	lifecycleSeconds := 0
	if raw := strings.TrimSpace(os.Getenv("MINIS3_LC_DEBUG_INTERVAL_SECONDS")); raw != "" {
		if seconds, err := strconv.Atoi(raw); err == nil && seconds > 0 {
			lifecycleSeconds = seconds
		}
	}
	if restoreSeconds == 0 {
		restoreSeconds = lifecycleSeconds
	}
	if restoreSeconds > 0 && lifecycleSeconds > 0 {
		return time.Duration(restoreSeconds+lifecycleSeconds) * time.Second
	}
	if restoreSeconds > 0 {
		return time.Duration(restoreSeconds) * time.Second
	}
	return 24 * time.Hour
}

func cloudReadThroughRestoreDays() int {
	if raw := strings.TrimSpace(os.Getenv("MINIS3_CLOUD_READ_THROUGH_RESTORE_DAYS")); raw != "" {
		if value, err := strconv.Atoi(raw); err == nil && value > 0 {
			return value
		}
	}
	return 1
}

func cloudAllowReadThrough() bool {
	enabled, _ := strconv.ParseBool(strings.TrimSpace(os.Getenv("MINIS3_CLOUD_ALLOW_READ_THROUGH")))
	return enabled
}

func CloudReadThroughRestoreDays() int {
	return cloudReadThroughRestoreDays()
}

func CloudAllowReadThrough() bool {
	return cloudAllowReadThrough()
}

func hydrateArchivedObjectDataLocked(b *Backend, sourceBucketName, sourceKey string, obj *Object) {
	if obj == nil || obj.Body().Size() > 0 || !IsArchivedStorageClass(obj.StorageClass) {
		return
	}
	targetBucketName := cloudTargetBucketName(obj.StorageClass)
	targetBucket, ok := b.buckets[targetBucketName]
	if !ok {
		return
	}
	cloudKey := cloudObjectKey(sourceBucketName, sourceKey, obj.VersionId)
	versions, ok := targetBucket.Objects[cloudKey]
	if !ok || versions == nil || len(versions.Versions) == 0 || versions.Versions[0] == nil {
		return
	}
	cloudObj := versions.Versions[0]
	obj.Data, obj.segments = cloudObj.Data, cloudObj.segments
	obj.Size = cloudObj.Body().Size()
}
