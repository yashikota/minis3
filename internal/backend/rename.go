package backend

import (
	"errors"
	"time"
)

var ErrTokenMismatch = errors.New("inconsistent idempotency token parameters")

type RenameRequest struct {
	Source, Destination                     string
	SourceConditions, DestinationConditions [4]string
}
type renameRecord struct {
	request RenameRequest
	expires time.Time
}

// RenameObject commits a directory-bucket move and its idempotency record
// together. Retrying a successful move must work even after the source is gone.
func (b *Backend) RenameObject(
	bucket, token string,
	req RenameRequest,
	check func(*Object, [4]string) string,
) (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	target := b.buckets[bucket]
	if target == nil {
		return "", ErrBucketNotFound
	}
	if target.DirectoryZone == "" {
		return "", ErrInvalidRequest
	}
	records := b.renames[bucket]
	now := time.Now()
	if token != "" {
		if rec, ok := records[token]; ok && rec.expires.After(now) {
			if rec.request != req {
				return "", ErrTokenMismatch
			}
			return "", nil
		}
	}
	src := target.Objects[req.Source]
	if src == nil || len(src.Versions) == 0 || src.Versions[0].IsDeleteMarker {
		return "", ErrObjectNotFound
	}
	if condition := check(snapshot(src.Versions[0]), req.SourceConditions); condition != "" {
		return condition, ErrPreconditionFailed
	}
	var dst *Object
	if versions := target.Objects[req.Destination]; versions != nil && len(versions.Versions) > 0 {
		dst = snapshot(versions.Versions[0])
	}
	if condition := check(dst, req.DestinationConditions); condition != "" {
		return condition, ErrPreconditionFailed
	}
	delete(target.Objects, req.Source)
	src.Versions[0].Key = req.Destination
	target.Objects[req.Destination] = src
	if token != "" {
		if records == nil {
			if b.renames == nil {
				b.renames = make(map[string]map[string]renameRecord)
			}
			records = make(map[string]renameRecord)
			b.renames[bucket] = records
		}
		records[token] = renameRecord{req, now.Add(24 * time.Hour)}
	}
	return "", nil
}
