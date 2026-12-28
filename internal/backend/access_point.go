package backend

import (
	"errors"
	"strings"
	"time"
)

var (
	ErrAccessDenied         = errors.New("access denied")
	ErrAccessPointsAttached = errors.New("bucket has access points attached")
)

type AccessPoint struct {
	Tags                                                                []Tag `xml:"-"`
	Name, Bucket, Alias, AccessPointArn, BucketAccountId, NetworkOrigin string
	CreationDate                                                        time.Time
}

func (b *Backend) CreateAccessPoint(
	name, bucket, owner, region, account string,
	tags []Tag,
) (AccessPoint, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	target := b.buckets[bucket]
	if target == nil {
		return AccessPoint{}, ErrBucketNotFound
	}
	if target.OwnerAccessKey != owner {
		return AccessPoint{}, ErrAccessDenied
	}
	if len(name) < 3 || len(name) > 63 || strings.Contains(name, ".") ||
		!bucketNameRegex.MatchString(name) ||
		strings.HasPrefix(name, "xn--") ||
		strings.HasSuffix(name, "-s3alias") {
		return AccessPoint{}, ErrInvalidRequest
	}
	if target.DirectoryZone == "" && (len(name) > 50 || strings.HasSuffix(name, "--xa-s3")) {
		return AccessPoint{}, ErrInvalidRequest
	}
	service, suffix := "s3", "-s3alias"
	if target.DirectoryZone != "" {
		service, suffix = "s3express", "--xa-s3"
		if !strings.HasSuffix(name, "--"+target.DirectoryZone+suffix) {
			return AccessPoint{}, ErrInvalidRequest
		}
	}
	arn := "arn:aws:" + service + ":" + region + ":" + account + ":accesspoint/" + name
	if b.accessPoints == nil {
		b.accessPoints = map[string]AccessPoint{}
	}
	if _, ok := b.accessPoints[arn]; ok {
		return AccessPoint{}, ErrBucketAlreadyOwnedByYou
	}
	alias := generateRandomID(16) + suffix
	if service == "s3" {
		// The alias lives in the bucket DNS namespace. Keep the full
		// metadata token even when a long name needs shortening.
		alias = name[:min(len(name), 63-len(alias)-1)] + "-" + alias
	}
	p := AccessPoint{
		Tags:            snapshot(tags),
		Name:            name,
		Bucket:          bucket,
		Alias:           alias,
		AccessPointArn:  arn,
		BucketAccountId: account,
		NetworkOrigin:   "Internet",
		CreationDate:    time.Now().UTC(),
	}
	b.accessPoints[arn] = p
	return snapshot(p), nil
}

func (b *Backend) AccessPoint(name string) (AccessPoint, bool) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if p, ok := b.accessPoints[name]; ok {
		return snapshot(p), true
	}
	for _, p := range b.accessPoints {
		if p.Alias == name {
			return snapshot(p), true
		}
	}
	return AccessPoint{}, false
}

func (b *Backend) DeleteAccessPoint(arn string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.accessPoints, arn)
}
