package backend

import (
	"fmt"
	"time"
)

// PublishStack checks every resource before publishing any. Updates retain
// the existing versions and require the original creation timestamp.
func (b *Backend) PublishStack(
	owner string,
	drafts map[string]*Bucket,
	existing map[string]time.Time,
) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	for name, draft := range drafts {
		current := b.buckets[name]
		created, update := existing[name]
		if draft == nil || draft.Name != name || draft.OwnerAccessKey != owner {
			return ErrInvalidRequest
		}
		if update {
			if current == nil || current.OwnerAccessKey != owner ||
				!current.CreationDate.Equal(created) {
				return fmt.Errorf("%s: resource no longer belongs to stack", name)
			}
			if current.ObjectLockEnabled && draft.VersioningStatus != VersioningEnabled {
				return ErrInvalidRequest
			}
		} else if current != nil {
			return fmt.Errorf("%s: %w", name, ErrBucketAlreadyOwnedByYou)
		}
	}
	for name, draft := range drafts {
		next := snapshotBucket(draft)
		if current := b.buckets[name]; current != nil {
			current.VersioningStatus = next.VersioningStatus
			current.Policy = next.Policy
			current.Tags = next.Tags
			current.PublicAccessBlock = next.PublicAccessBlock
			current.EncryptionConfiguration = next.EncryptionConfiguration
			current.LifecycleConfiguration = next.LifecycleConfiguration
			current.WebsiteConfiguration = next.WebsiteConfiguration
			current.Configurations = next.Configurations
			current.ObjectOwnership = next.ObjectOwnership
		} else {
			next.Objects = map[string]*ObjectVersions{}
			b.buckets[name] = next
		}
	}
	return nil
}
