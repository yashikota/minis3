package backend

import (
	"errors"
	"time"
)

type BucketMetadata struct {
	Journal    MetadataTable
	Inventory  MetadataTable
	Annotation MetadataTable
	CreatedAt  time.Time
}

type MetadataTable struct {
	Expiration string
	Days       int32
	Enabled    bool
	Role       string
	Algorithm  string
	KmsKeyARN  string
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
	m.CreatedAt = time.Now()
	bucket.Metadata = &m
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
	if !m.JournalReady(time.Now()) {
		return ErrMetadataPending
	}
	switch table {
	case "journal":
		m.Journal.Expiration, m.Journal.Days = value.Expiration, value.Days
	case "inventory":
		m.Inventory = value
	case "annotation":
		m.Annotation = value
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
