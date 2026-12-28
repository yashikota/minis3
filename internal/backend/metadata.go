package backend

import (
	"errors"
	"time"
)

type BucketMetadata struct {
	TableBucketARN, Namespace string
	Journal                   MetadataTable
	Inventory                 MetadataTable
	Annotation                MetadataTable
	CreatedAt                 time.Time
}

type MetadataTable struct {
	ARN, Failure string
	Expiration   string
	Days         int32
	Enabled      bool
	Role         string
	Algorithm    string
	KmsKeyARN    string
}

var (
	ErrMetadataExists  = errors.New("metadata configuration already exists")
	ErrMetadataMissing = errors.New("metadata configuration not found")
	ErrMetadataPending = errors.New("metadata journal is being created")
)

// JournalReady models the asynchronous creation of a journal before updates are accepted.
func (m BucketMetadata) JournalReady(now time.Time) bool {
	return !now.Before(m.CreatedAt.Add(time.Second))
}

func (b *Backend) CreateMetadata(name string, m BucketMetadata) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	bucket, ok := b.buckets[name]
	if !ok {
		return ErrBucketNotFound
	}
	if bucket.Metadata != nil {
		return ErrMetadataExists
	}
	m.CreatedAt = time.Now().UTC()
	bucket.Metadata = &m
	b.provisionMetadataLocked(bucket, "journal", &m.Journal)
	if m.Journal.Failure == "" {
		b.provisionMetadataLocked(bucket, "inventory", &m.Inventory)
		b.provisionMetadataLocked(bucket, "annotation", &m.Annotation)
	}
	return nil
}

func (b *Backend) UpdateMetadata(name, table string, value MetadataTable) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	bucket, ok := b.buckets[name]
	if !ok {
		return ErrBucketNotFound
	}
	m := bucket.Metadata
	if m == nil {
		return ErrMetadataMissing
	}
	if !m.JournalReady(time.Now()) || m.Journal.Failure != "" {
		return ErrMetadataPending
	}
	switch table {
	case "journal":
		m.Journal.Expiration, m.Journal.Days = value.Expiration, value.Days
	case "inventory", "annotation":
		target := &m.Inventory
		if table == "annotation" {
			target = &m.Annotation
		}
		if target.Enabled && value.Enabled && target.ARN != "" {
			if table == "annotation" && !b.annotationRoleAllowedLocked(bucket, value.Role) {
				value.Failure = "InsufficientAnnotationRolePermissions"
			}
			value.ARN = target.ARN
			value.Algorithm = target.Algorithm
			value.KmsKeyARN = target.KmsKeyARN
		} else {
			b.provisionMetadataLocked(bucket, table, &value)
		}
		*target = value
	default:
		return ErrMetadataMissing
	}
	return nil
}

func (b *Backend) DeleteMetadata(name string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	bucket, ok := b.buckets[name]
	if !ok {
		return ErrBucketNotFound
	}
	if bucket.Metadata == nil {
		return ErrMetadataMissing
	}
	bucket.Metadata = nil
	return nil
}
