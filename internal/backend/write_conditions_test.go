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
