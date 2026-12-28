package backend

import (
	"encoding/xml"
	"errors"
	"log"
	"net/http"
)

var (
	ErrNoSuchConfiguration   = errors.New("the specified configuration does not exist")
	ErrTooManyConfigurations = errors.New("too many configurations")
)

// SetConfiguration atomically replaces one document, or deletes it for an empty value.
func (b *Backend) SetConfiguration(name, kind, id, document string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	bucket, ok := b.buckets[name]
	if !ok {
		return ErrBucketNotFound
	}
	configs := bucket.Configurations[kind]
	if document == "" {
		if _, ok := configs[id]; !ok {
			return ErrNoSuchConfiguration
		}
		delete(configs, id)
		return nil
	}
	if _, ok := configs[id]; !ok && len(configs) >= 1000 {
		return ErrTooManyConfigurations
	}
	if bucket.Configurations == nil {
		bucket.Configurations = make(map[string]map[string]string)
	}
	if configs == nil {
		configs = make(map[string]string)
		bucket.Configurations[kind] = configs
	}
	configs[id] = document
	return nil
}

var ErrABACTagging = errors.New("This S3 general purpose bucket has attribute-based access control (ABAC) enabled. To add tags to this bucket, initiate a TagResource request. To delete tags from this bucket, initiate an UntagResource request.")

func (b *Bucket) storageClass(requested string) string {
	if requested != "" {
		return requested
	}
	if b.DefaultStorageClass != "" {
		return b.DefaultStorageClass
	}
	return "STANDARD"
}

func (b *Backend) SetDefaultStorageClass(name, value string) error {
	return b.UpdateBucket(name, func(bucket *Bucket) { bucket.DefaultStorageClass = value })
}

func (b *Backend) SetBucketABAC(name string, enabled bool) error {
	return b.UpdateBucket(name, func(bucket *Bucket) { bucket.ABACEnabled = enabled })
}

// WriteConfigurationError includes API-specific argument details in S3 error responses.
func WriteConfigurationError(w http.ResponseWriter, resp ErrorResponse) {
	writeErrorResponse(w, http.StatusBadRequest, resp, xml.Marshal, log.Fatalf)
}
