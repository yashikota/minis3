package backend

import (
	"errors"
	"testing"
)

func TestConditionalCreateHasOneWinner(t *testing.T) {
	t.Parallel()
	b := New()
	if err := b.CreateBucket("conditional"); err != nil {
		t.Fatal(err)
	}
	const writers = 16
	results := make(chan error, writers)
	start := make(chan struct{})
	for range writers {
		go func() {
			<-start
			_, err := b.PutObject(
				"conditional",
				"key",
				[]byte("value"),
				PutObjectOptions{IfNoneMatch: "*"},
			)
			results <- err
		}()
	}
	close(start)
	wins := 0
	for range writers {
		switch err := <-results; {
		case err == nil:
			wins++
		case !errors.Is(err, ErrPreconditionFailed):
			t.Fatal(err)
		}
	}
	if wins != 1 {
		t.Fatalf("conditional creates succeeded %d times", wins)
	}
}

func TestAppendAtOffset(t *testing.T) {
	t.Parallel()
	b := New()
	const name = "append--zone--x-s3"
	if err := b.CreateDirectoryBucket(name, "zone", "us-east-1", "owner", nil); err != nil {
		t.Fatal(err)
	}
	put := func(offset int64, data, enc string) error {
		_, err := b.PutObject(
			name,
			"key",
			[]byte(data),
			PutObjectOptions{WriteOffset: &offset, ServerSideEncryption: enc},
		)
		return err
	}
	if err := put(1, "gap", ""); !errors.Is(err, ErrInvalidWriteOffset) {
		t.Fatal(err)
	}
	if err := put(0, "one", ""); err != nil {
		t.Fatal(err)
	}
	if err := put(3, "two", "aws:kms"); !errors.Is(err, ErrEncryptionMismatch) {
		t.Fatal(err)
	}
	c := make(chan error, 2)
	for range 2 {
		go func() { c <- put(3, "two", "") }()
	}
	a, d := <-c, <-c
	if a != nil {
		a, d = d, a
	}
	if a != nil || !errors.Is(d, ErrInvalidWriteOffset) {
		t.Fatalf("concurrent appends: %v, %v", a, d)
	}
	obj, err := b.GetObject(name, "key")
	if err != nil || string(obj.Data) != "onetwo" || obj.Size != 6 || obj.AppendParts != 2 {
		t.Fatalf("append: %+v, %v", obj, err)
	}

	if err := b.UpdateObject(
		name,
		"key",
		"",
		func(o *Object) { o.AppendParts = 10000 },
	); err != nil {
		t.Fatal(err)
	}
	if err := put(6, "more", ""); !errors.Is(err, ErrTooManyParts) {
		t.Fatal(err)
	}
}
