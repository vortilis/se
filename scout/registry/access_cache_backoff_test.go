// access_cache_backoff_test.go pins the access credential watch's pace: the
// pause doubles from the retry delay to the ceiling over a run of failures,
// starts over once the watch answered, is spread by the jitter, and stays
// fixed (unjittered) without a ceiling.
package registry

import (
	"context"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"vortilis.com/vorpilot/internal/enterprise/tunnelwire"
)

func TestAccessWatchBackoff_GrowsToTheCeilingAndStartsOver(t *testing.T) {
	backoff := accessWatchBackoff{base: time.Second, ceiling: 15 * time.Second}
	for i, want := range []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 15 * time.Second, 15 * time.Second} {
		if got := backoff.next(); got != want {
			t.Fatalf("attempt %d: pause %v, want %v", i+1, got, want)
		}
	}
	backoff.reset()
	if got := backoff.next(); got != time.Second {
		t.Fatalf("after reset: pause %v, want the base", got)
	}
}

func TestAccessWatchBackoff_WithoutACeilingStaysFixed(t *testing.T) {
	cache := &AccessCredentialCache{retryDelay: time.Second}
	backoff := cache.newAccessWatchBackoff()
	for range 3 {
		if got := backoff.next(); got != time.Second {
			t.Fatalf("pause %v, want the fixed retry delay", got)
		}
	}
}

func TestAccessWatchBackoff_LivedLong(t *testing.T) {
	backoff := accessWatchBackoff{base: time.Millisecond, ceiling: time.Minute}
	if backoff.livedLong(time.Now()) {
		t.Fatal("a stream that just opened lived long")
	}
	if !backoff.livedLong(time.Now().Add(-time.Minute)) {
		t.Fatal("a stream open for the ceiling did not live long")
	}
}

func TestJittered_StaysWithinTheSpread(t *testing.T) {
	for range 200 {
		got := jittered(10 * time.Second)
		if got < 8*time.Second || got > 12*time.Second {
			t.Fatalf("jittered(10s) = %v, outside ±20%%", got)
		}
	}
}

// The watch of an expired credential waits longer after each failure, back to
// the base once a stream answered, and what Resolve answers stays "expired".
func TestAccessCredentialCache_ExpiredWatchBacksOffAndStartsOverAfterAnAnswer(t *testing.T) {
	credential := accessCacheCredential("rc-backoff", 3, time.Now().Add(time.Hour))
	source := newAccessCacheFakeSource(credential)
	expired := tunnelwire.Error(codes.FailedPrecondition, tunnelwire.ReasonAccessCredentialExpired, "access credential is expired")
	for i := range 4 {
		stream := newAccessCacheFakeStream()
		if i == 2 {
			stream.send(accessCacheUpsert("uid-backoff", "41", credential))
		}
		stream.fail(expired)
		source.streams <- stream
	}
	cache, err := NewAccessCredentialCache(context.Background(), source, 4, time.Second, nil,
		WithAccessWatchRetryMaxDelay(8*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cache.Close)
	var mu sync.Mutex
	var pauses []time.Duration
	done := make(chan struct{})
	cache.waitRetry = func(_ context.Context, delay time.Duration) bool {
		mu.Lock()
		defer mu.Unlock()
		pauses = append(pauses, delay)
		if len(pauses) == 4 {
			close(done)
			return false
		}
		return true
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go func() { _, _ = cache.Resolve(ctx, "rc-backoff") }()
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("the watch did not retry four times")
	}

	mu.Lock()
	defer mu.Unlock()
	for i, want := range []time.Duration{time.Second, 2 * time.Second, time.Second, 2 * time.Second} {
		if low, high := want*8/10, want*12/10; pauses[i] < low || pauses[i] > high {
			t.Fatalf("pause %d = %v, want %v ±20%% (all: %v)", i+1, pauses[i], want, pauses)
		}
	}
}
