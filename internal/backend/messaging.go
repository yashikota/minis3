package backend

import (
	"crypto/md5"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

type Notification struct {
	ID, Destination, Prefix, Suffix string
	Events                          []string
}

type Message struct {
	MessageId, ReceiptHandle, Body, MD5OfBody string
	visible                                   time.Time
}

type destination struct {
	attrs, tags map[string]string
	messages    []Message
	ready       chan struct{}
}

func (b *Backend) CreateDestination(arn string, attrs, tags map[string]string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.destinations == nil {
		b.destinations = map[string]*destination{}
	}
	if b.destinations[arn] == nil {
		d := &destination{
			attrs: map[string]string{},
			tags:  map[string]string{},
			ready: make(chan struct{}),
		}
		maps.Copy(d.attrs, attrs)
		maps.Copy(d.tags, tags)
		b.destinations[arn] = d
		return true
	}
	return false
}

func (b *Backend) DeleteDestination(arn string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if d := b.destinations[arn]; d != nil {
		close(d.ready)
		delete(b.destinations, arn)
		return true
	}
	return false
}

func (b *Backend) DestinationAttributes(
	arn string,
	attrs, tags map[string]string,
) map[string]string {
	b.mu.Lock()
	defer b.mu.Unlock()
	d := b.destinations[arn]
	if d == nil {
		return nil
	}
	maps.Copy(d.attrs, attrs)
	maps.Copy(d.tags, tags)
	out := maps.Clone(d.attrs)
	if strings.HasPrefix(arn, "arn:aws:sqs:") {
		now := time.Now()
		visible := 0
		for _, m := range d.messages {
			if !m.visible.After(now) {
				visible++
			}
		}
		out["ApproximateNumberOfMessages"] = strconv.Itoa(visible)
		out["ApproximateNumberOfMessagesNotVisible"] = strconv.Itoa(len(d.messages) - visible)
		out["ApproximateNumberOfMessagesDelayed"] = "0"
	}
	return out
}

func (b *Backend) ReceiveMessages(
	arn string,
	limit int,
	visibility time.Duration,
) ([]Message, <-chan struct{}) {
	b.mu.Lock()
	defer b.mu.Unlock()
	d := b.destinations[arn]
	if d == nil {
		return nil, nil
	}
	now := time.Now()
	var batch []Message
	for i := range d.messages {
		m := &d.messages[i]
		if now.Before(m.visible) {
			continue
		}
		m.visible = now.Add(visibility)
		m.ReceiptHandle = rand.Text()
		batch = append(batch, *m)
		if len(batch) >= limit {
			break
		}
	}
	return batch, d.ready
}

func (b *Backend) DeleteMessage(arn, handle string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if d := b.destinations[arn]; d != nil && handle != "" {
		d.messages = slices.DeleteFunc(
			d.messages,
			func(m Message) bool { return m.ReceiptHandle == handle },
		)
	}
}

func (d *destination) send(body any) {
	raw, err := json.Marshal(body)
	if err != nil {
		return
	}
	d.messages = append(
		d.messages,
		Message{
			MessageId: rand.Text(),
			Body:      string(raw),
			MD5OfBody: fmt.Sprintf("%x", md5.Sum(raw)),
		},
	)
	close(d.ready)
	d.ready = make(chan struct{})
}

func (b *Backend) canPublishLocked(bucket *Bucket, arn string) bool {
	d := b.destinations[arn]
	if d == nil {
		return false
	}
	action := "sqs:SendMessage"
	if strings.HasPrefix(arn, "arn:aws:lambda:") {
		region := bucket.Location
		if region == "" {
			region = "us-east-1"
		}
		if !strings.HasPrefix(arn, "arn:aws:lambda:"+region+":") {
			return false
		}
		action = "lambda:InvokeFunction"
	} else if strings.HasPrefix(arn, "arn:aws:sns:") {
		action = "sns:Publish"
	}
	account := PrincipalForAccessKey(bucket.OwnerAccessKey).AccountID
	if account == "" {
		account = DefaultAccountID
	}
	ctx := PolicyEvalContext{
		Action:    action,
		Resource:  arn,
		Principal: &PolicyPrincipal{Service: "s3.amazonaws.com"},
		ConditionKeys: map[string][]string{
			"aws:sourcearn":     {"arn:aws:s3:::" + bucket.Name},
			"aws:sourceaccount": {account},
		},
	}
	return EvaluateBucketPolicyAccess(d.attrs["Policy"], ctx) == PolicyEffectAllow
}

const eventTimeLayout = "2006-01-02T15:04:05.000Z"

// Validate every destination before publishing any test messages or replacing
// the rules. A failed PUT leaves the previous configuration intact.
func (b *Backend) SetNotifications(
	name, document string,
	rules []Notification,
	skip bool,
) (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	bucket := b.buckets[name]
	if bucket == nil {
		return "", ErrBucketNotFound
	}
	if !skip {
		for _, r := range rules {
			if !b.canPublishLocked(bucket, r.Destination) {
				return r.Destination, ErrInvalidRequest
			}
		}
		for _, r := range rules {
			if strings.HasPrefix(r.Destination, "arn:aws:sqs:") {
				b.destinations[r.Destination].send(
					map[string]string{
						"Service":   "Amazon S3",
						"Event":     "s3:TestEvent",
						"Bucket":    name,
						"Time":      time.Now().UTC().Format(eventTimeLayout),
						"RequestId": rand.Text(),
						"HostId":    rand.Text(),
					},
				)
			}
		}
	}
	bucket.Notifications = snapshot(rules)
	bucket.NotificationDocument = document
	return "", nil
}

func (b *Backend) notifyLocked(bucket *Bucket, obj *Object, event string) {
	if obj == nil {
		return
	}
	for _, rule := range bucket.Notifications {
		// Lambda records stay in the local destination inbox. No code is run.
		if (!strings.HasPrefix(rule.Destination, "arn:aws:sqs:") && !strings.HasPrefix(rule.Destination, "arn:aws:lambda:")) ||
			!strings.HasPrefix(obj.Key, rule.Prefix) ||
			!strings.HasSuffix(obj.Key, rule.Suffix) {
			continue
		}
		match := slices.ContainsFunc(rule.Events, func(e string) bool {
			return e == "s3:"+event ||
				strings.HasSuffix(e, "*") &&
					strings.HasPrefix("s3:"+event, strings.TrimSuffix(e, "*"))
		})
		if !match || !b.canPublishLocked(bucket, rule.Destination) {
			continue
		}
		region := bucket.Location
		if region == "" {
			region = "us-east-1"
		}
		b.sequence++
		object := map[string]any{
			"key":       strings.ReplaceAll(url.QueryEscape(obj.Key), "%2F", "/"),
			"sequencer": fmt.Sprintf("%016X", b.sequence),
		}
		if obj.VersionId != "" {
			object["versionId"] = obj.VersionId
		}
		if strings.HasPrefix(event, "ObjectCreated:") {
			object["size"] = obj.Size
			object["eTag"] = strings.Trim(obj.ETag, "\"")
		}
		s3 := map[string]any{
			"s3SchemaVersion": "1.0",
			"configurationId": rule.ID,
			"bucket": map[string]any{
				"name": bucket.Name,
				"arn":  "arn:aws:s3:::" + bucket.Name,
				"ownerIdentity": map[string]string{
					"principalId": OwnerForAccessKey(bucket.OwnerAccessKey).ID,
				},
			},
			"object": object,
		}
		record := map[string]any{
			"eventVersion": "2.1",
			"eventSource":  "aws:s3",
			"awsRegion":    region,
			"eventTime":    time.Now().UTC().Format(eventTimeLayout),
			"eventName":    event,
			"s3":           s3,
		}
		b.destinations[rule.Destination].send(map[string]any{"Records": []any{record}})
	}
}

func (b *Backend) recordRemovalLocked(
	bucket *Bucket,
	obj *Object,
	result *DeleteObjectVersionResult,
) {
	if result.IsDeleteMarker {
		b.replicateLocked(bucket, result.DeletedObject)
		b.notifyLocked(bucket, result.DeletedObject, "ObjectRemoved:DeleteMarkerCreated")
	} else {
		b.notifyLocked(bucket, obj, "ObjectRemoved:Delete")
	}
}
