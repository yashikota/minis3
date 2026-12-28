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
	p := AccessPoint{
		Tags:            snapshot(tags),
		Name:            name,
		Bucket:          bucket,
		Alias:           strings.ToLower(generateRandomID(16)) + suffix,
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
		if p.Alias == name || p.Name+"-"+p.BucketAccountId == name {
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
