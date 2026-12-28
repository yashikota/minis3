package backend

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"hash/crc32"
	"time"
)

// NullVersionId is the version ID used for objects in unversioned or suspended buckets.
const NullVersionId = "null"

// S3 version identifiers use dots and underscores in place of + and /.
var versionIDEncoding = base64.NewEncoding(
	"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._",
).WithPadding(base64.NoPadding)

// GenerateVersionId generates a unique version ID in AWS S3 format.
// Format: custom base64 encoded string of timestamp (8 bytes), randomness (12 bytes) and a CRC (4 bytes).
func GenerateVersionId() string {
	buf := make([]byte, 24)

	// First 8 bytes: timestamp in nanoseconds (provides ordering)
	binary.BigEndian.PutUint64(buf[:8], uint64(time.Now().UnixNano()))

	// Next 12 bytes: random data (provides uniqueness)
	_, _ = rand.Read(buf[8:20])
	binary.BigEndian.PutUint32(buf[20:], crc32.ChecksumIEEE(buf[:20]))

	return versionIDEncoding.EncodeToString(buf)
}

// ValidVersionID distinguishes malformed IDs from deleted versions without
// retaining a permanent index of deleted objects. This is a format check only.
func ValidVersionID(id string) bool {
	if id == "" || id == NullVersionId {
		return true
	}
	_, ok := versionTimestamp(id)
	return ok
}

func versionTimestamp(id string) (time.Time, bool) {
	if len(id) != 32 {
		return time.Time{}, false
	}
	data, err := versionIDEncoding.DecodeString(id)
	if err != nil || len(data) != 24 ||
		binary.BigEndian.Uint32(data[20:]) != crc32.ChecksumIEEE(data[:20]) {
		return time.Time{}, false
	}
	return time.Unix(0, int64(binary.BigEndian.Uint64(data[:8]))), true
}

// VersioningStatus represents the versioning state of a bucket.
type VersioningStatus int

const (
	// VersioningUnset indicates versioning has never been enabled (default).
	VersioningUnset VersioningStatus = iota
	// VersioningEnabled indicates versioning is enabled.
	VersioningEnabled
	// VersioningSuspended indicates versioning is suspended.
	VersioningSuspended
)

// String returns the AWS API string representation.
func (v VersioningStatus) String() string {
	switch v {
	case VersioningEnabled:
		return "Enabled"
	case VersioningSuspended:
		return "Suspended"
	default:
		return ""
	}
}

// ParseVersioningStatus parses a string to VersioningStatus.
func ParseVersioningStatus(s string) VersioningStatus {
	switch s {
	case "Enabled":
		return VersioningEnabled
	case "Suspended":
		return VersioningSuspended
	default:
		return VersioningUnset
	}
}

// IsVersioningEnabled returns true if versioning is enabled.
func (v VersioningStatus) IsVersioningEnabled() bool {
	return v == VersioningEnabled
}

// MFADeleteStatus represents MFA Delete configuration.
type MFADeleteStatus int

const (
	// MFADeleteDisabled indicates MFA Delete is disabled (default).
	MFADeleteDisabled MFADeleteStatus = iota
	// MFADeleteEnabled indicates MFA Delete is enabled.
	MFADeleteEnabled
	// MFADeleteExplicitlyDisabled distinguishes an explicit Disabled element from omission.
	MFADeleteExplicitlyDisabled
)

// String returns the AWS API string representation.
func (m MFADeleteStatus) String() string {
	if m == MFADeleteEnabled {
		return "Enabled"
	}
	return "Disabled"
}

// ParseMFADeleteStatus parses a string to MFADeleteStatus.
func ParseMFADeleteStatus(s string) MFADeleteStatus {
	if s == "Enabled" {
		return MFADeleteEnabled
	}
	return MFADeleteDisabled
}
