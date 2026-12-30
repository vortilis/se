// streams_test.go verifies the stream registry on its own: the deadline timer
// cancels a request whose re-check refuses, a re-check that allows moves the
// deadline (a renewed lease keeps a long stream past the old one), a
// cancelled request is not re-checked after release, and the per-user and
// per-replica limits.
package kubeaccess

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func TestRegistry_DeadlineCancelsWhenTheRecheckRefuses(t *testing.T) {
	registry := newStreamRegistry(func(streamInfo) (bool, time.Time) { return false, time.Time{} },
		RegistryLimits{RequestsPerUser: 4, StreamsPerUser: 4, Streams: 4})
	ctx, cancel := context.WithCancel(context.Background())
	release, err := registry.admit(streamInfo{TokenID: "t", User: "alice"}, true, time.Now().Add(50*time.Millisecond), cancel)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	select {
	case <-ctx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the deadline did not cancel the request")
	}
}

func TestRegistry_AnAllowingRecheckMovesTheDeadline(t *testing.T) {
	var allow atomic.Bool
	allow.Store(true)
	registry := newStreamRegistry(func(streamInfo) (bool, time.Time) {
		if allow.Load() {
			return true, time.Now().Add(time.Hour) // renewed: the lease ends later
		}
		return false, time.Time{}
	}, RegistryLimits{RequestsPerUser: 4, StreamsPerUser: 4, Streams: 4})
	ctx, cancel := context.WithCancel(context.Background())
	release, err := registry.admit(streamInfo{TokenID: "t", User: "alice"}, true, time.Now().Add(50*time.Millisecond), cancel)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	time.Sleep(300 * time.Millisecond)
	if ctx.Err() != nil {
		t.Fatal("a stream with a renewed lease was closed at the old deadline")
	}
	allow.Store(false)
	registry.recheckAll()
	if ctx.Err() == nil {
		t.Fatal("a refusing recheck did not cancel the stream")
	}
}

func TestRegistry_LimitsAndRelease(t *testing.T) {
	registry := newStreamRegistry(func(streamInfo) (bool, time.Time) { return true, time.Time{} },
		RegistryLimits{RequestsPerUser: 2, StreamsPerUser: 1, Streams: 2})
	noop := func() {}
	releaseStream, err := registry.admit(streamInfo{User: "alice"}, true, time.Time{}, noop)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := registry.admit(streamInfo{User: "alice"}, true, time.Time{}, noop); !errors.Is(err, errLimit) {
		t.Fatalf("second stream of a user: %v", err)
	}
	releaseShort, err := registry.admit(streamInfo{User: "alice"}, false, time.Time{}, noop)
	if err != nil {
		t.Fatalf("a short request next to a stream: %v", err)
	}
	if _, err := registry.admit(streamInfo{User: "alice"}, false, time.Time{}, noop); !errors.Is(err, errLimit) {
		t.Fatalf("third request of a user: %v", err)
	}
	if _, err := registry.admit(streamInfo{User: "bob"}, true, time.Time{}, noop); err != nil {
		t.Fatalf("another user's stream: %v", err)
	}
	if _, err := registry.admit(streamInfo{User: "carol"}, true, time.Time{}, noop); !errors.Is(err, errLimit) {
		t.Fatalf("the replica's stream limit: %v", err)
	}
	releaseStream()
	releaseStream() // idempotent
	releaseShort()
	if registry.size() != 1 {
		t.Fatalf("registered = %d, want bob's stream only", registry.size())
	}
	if _, err := registry.admit(streamInfo{User: "alice"}, true, time.Time{}, noop); err != nil {
		t.Fatalf("a released slot was not freed: %v", err)
	}
}
