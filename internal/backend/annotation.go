package backend

import (
	"errors"
	"strings"
	"time"
)

const MaxAnnotations = 1000

// Annotation belongs to exactly one object version. Its immutable payload lets
// snapshots and copies share the bytes without sharing the map of names.
type Annotation struct {
	Payload      string
	ETag         string
	LastModified time.Time
	Algorithm    string
	Checksum     string
}

var (
	ErrAnnotationLimit        = errors.New("annotation limit exceeded")
	ErrAnnotationSSEC         = errors.New("cannot annotate an SSE-C object")
	ErrAnnotationPrecondition = errors.New("annotation parent etag mismatch")
	ErrAnnotationMarker       = errors.New("cannot annotate a delete marker")
)

// SetAnnotation checks the version, retention and parent ETag under the same
// lock as the mutation. A nil value means idempotent deletion.
func (b *Backend) SetAnnotation(
	bucket, key, version, name, match string,
	value *Annotation,
) (string, string, error) {
	var result error
	var id, encryption string
	err := b.UpdateObject(bucket, key, version, func(obj *Object) {
		id, encryption = obj.VersionId, obj.ServerSideEncryption
		switch {
		case obj.IsDeleteMarker:
			result = ErrAnnotationMarker
		case match != "" && strings.Trim(match, "\"") != strings.Trim(obj.ETag, "\""):
			result = ErrAnnotationPrecondition
		case isObjectLocked(obj, false):
			result = ErrObjectLocked
		case value == nil:
			delete(obj.Annotations, name)
		case obj.SSECustomerAlgorithm != "":
			result = ErrAnnotationSSEC
		default:
			if _, exists := obj.Annotations[name]; !exists &&
				len(obj.Annotations) >= MaxAnnotations {
				result = ErrAnnotationLimit
				return
			}
			if obj.Annotations == nil {
				obj.Annotations = make(map[string]Annotation)
			}
			obj.Annotations[name] = *value
		}
	})
	if err != nil {
		return "", "", err
	}
	return id, encryption, result
}
