package backend

import "errors"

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
