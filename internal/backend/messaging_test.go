package backend

import (
	"strings"
	"testing"
	"time"
)

func TestNotificationDeliveryAndPolicyChanges(t *testing.T) {
	t.Parallel()
	b := New()
	const name = "event-source"
	const arn = "arn:aws:sqs:us-east-1:000000000000:events"
	if err := b.CreateGeneralBucket(name, CreateBucketOptions{Owner: "test"}); err != nil {
		t.Fatal(err)
	}
	const policy = `{"Statement":[{"Effect":"Allow","Principal":{"Service":"s3.amazonaws.com"},"Resource":"*","Action":"sqs:SendMessage","Condition":{"ArnEquals":{"aws:SourceArn":"arn:aws:s3:::event-source"}}}]}`
	rules := []Notification{
		{
			Destination: arn,
			ID:          "upload",
			Prefix:      "in/",
			Suffix:      ".csv",
			Events:      []string{"s3:ObjectCreated:*", "s3:ObjectRemoved:*"},
		},
	}
	b.CreateDestination(arn, nil, nil)
	if failed, err := b.SetNotifications(
		name,
		"bad",
		rules,
		false,
	); err != ErrInvalidRequest ||
		failed != arn {
		t.Fatalf("invalid destination: %s %v", failed, err)
	}
	b.DestinationAttributes(arn, map[string]string{"Policy": policy}, nil)
	if _, err := b.SetNotifications(name, "valid", rules, false); err != nil {
		t.Fatal(err)
	}
	rules[0].Events[0] = "changed"
	receive := func(want string) {
		t.Helper()
		batch, _ := b.ReceiveMessages(arn, 10, time.Minute)
		if len(batch) != 1 || !strings.Contains(batch[0].Body, want) {
			t.Fatalf("expected %q, received %+v", want, batch)
		}
		if msgs, _ := b.ReceiveMessages(arn, 10, time.Minute); len(msgs) != 0 {
			t.Fatalf("in-flight message redelivered: %v", msgs)
		}
		b.DeleteMessage(arn, batch[0].ReceiptHandle)
	}
	receive("s3:TestEvent")
	put := func(key string) {
		t.Helper()
		if _, err := b.PutObject(name, key, []byte("a"), PutObjectOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	put("out/no.csv")
	put("in/a + b.csv")
	receive("in/a+%2B+b.csv")
	if _, err := b.DeleteObject(name, "in/a + b.csv", false); err != nil {
		t.Fatal(err)
	}
	receive("ObjectRemoved:Delete")
	b.DestinationAttributes(arn, map[string]string{"Policy": ""}, nil)
	put("in/blocked.csv")
	if msgs, _ := b.ReceiveMessages(arn, 10, time.Minute); len(msgs) != 0 {
		t.Fatalf("delivered after permission revoked: %v", msgs)
	}
}
