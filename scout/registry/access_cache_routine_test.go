// access_cache_routine_test.go covers the routine predecessor chain:
// a client built before a routine renewal is admitted with the
// current token, and every other transition refuses it at once.
package registry

import (
	"context"
	"errors"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
)

// routineFixture is one cluster whose watch the test drives.
type routineFixture struct {
	cache         *AccessCredentialCache
	stream        *accessCacheFakeStream
	invalidations chan AccessCredentialInvalidation
	first         CachedAccessCredential
}

func newRoutineFixture(t *testing.T, capacity int) *routineFixture {
	t.Helper()
	one := accessCacheCredential("rc-one", 1, time.Now().Add(time.Hour))
	source := newAccessCacheFakeSource(one)
	stream := newAccessCacheFakeStream()
	source.streams <- stream
	// Spare streams for the watches a test starts later (a 401 replacement, a
	// second cluster); the fake source blocks without one.
	for range 3 {
		source.streams <- newAccessCacheFakeStream()
	}
	invalidations := make(chan AccessCredentialInvalidation, 16)
	cache := newTestAccessCache(t, source, capacity, func(event AccessCredentialInvalidation) { invalidations <- event })
	result := resolveAccessCredentialAsync(cache, "rc-one")
	_ = receiveWatchRequest(t, source.watchRequests)
	stream.send(accessCacheUpsert("uid-one", "41", one))
	first := receiveResolveResult(t, result)
	if first.err != nil {
		t.Fatal(first.err)
	}
	return &routineFixture{cache: cache, stream: stream, invalidations: invalidations, first: first.snapshot}
}

// renew publishes revision with a new token and a later expiry and waits for
// its invalidation of the previous version.
func (f *routineFixture) renew(t *testing.T, revision uint64, resourceVersion string, mutate func(*controlv1.AgentAccessCredential)) AccessCredentialInvalidation {
	t.Helper()
	next := accessCacheCredential("rc-one", revision, time.Now().Add(time.Duration(revision)*time.Hour))
	if mutate != nil {
		mutate(next)
	}
	f.stream.send(accessCacheUpsert("uid-one", resourceVersion, next))
	return receiveInvalidation(t, f.invalidations)
}

func (f *routineFixture) current(t *testing.T) CachedAccessCredential {
	t.Helper()
	snapshot, err := f.cache.Resolve(context.Background(), "rc-one")
	if err != nil {
		t.Fatal(err)
	}
	return snapshot
}

func TestRoutineChain_PredecessorGetsTheCurrentToken(t *testing.T) {
	f := newRoutineFixture(t, 2)
	if event := f.renew(t, 2, "42", nil); !event.RoutineRenewal {
		t.Fatalf("expected a routine renewal, got %#v", event)
	}
	f.renew(t, 3, "43", nil)
	current := f.current(t)

	grant, err := f.cache.BeginRequest("rc-one", f.first.Version(), f.first.AuthorizationGeneration)
	if err != nil {
		t.Fatalf("a client two routine renewals old was refused: %v", err)
	}
	defer grant.Finish()
	if grant.Token != current.Credential.GetBearerToken() || grant.Version != current.Version() || grant.Generation != current.AuthorizationGeneration {
		t.Fatalf("grant = %q %v %d, want the current %q %v %d", grant.Token, grant.Version, grant.Generation,
			current.Credential.GetBearerToken(), current.Version(), current.AuthorizationGeneration)
	}
	version, generation, err := f.cache.AuthorizeTunnel("rc-one", f.first.Version(), f.first.AuthorizationGeneration)
	if err != nil || version != current.Version() || generation != current.AuthorizationGeneration {
		t.Fatalf("AuthorizeTunnel = %v %d %v, want the current version", version, generation, err)
	}
}

func TestRoutineChain_NonRoutineReplacementRefusesOldClients(t *testing.T) {
	f := newRoutineFixture(t, 2)
	f.renew(t, 2, "42", nil)
	if event := f.renew(t, 3, "43", func(next *controlv1.AgentAccessCredential) { next.IdentityRevision++ }); event.RoutineRenewal {
		t.Fatalf("an identity change counted as routine: %#v", event)
	}
	if _, err := f.cache.BeginRequest("rc-one", f.first.Version(), f.first.AuthorizationGeneration); !errors.Is(err, ErrAccessCredentialUnavailable) {
		t.Fatalf("an old client passed an identity change: %v", err)
	}
	if _, _, err := f.cache.AuthorizeTunnel("rc-one", f.first.Version(), f.first.AuthorizationGeneration); !errors.Is(err, ErrAccessCredentialUnavailable) {
		t.Fatalf("an old tunnel passed an identity change: %v", err)
	}
}

func TestRoutineChain_ClearedByTombstoneAnd401(t *testing.T) {
	t.Run("tombstone", func(t *testing.T) {
		f := newRoutineFixture(t, 2)
		f.renew(t, 2, "42", nil)
		f.stream.send(&controlv1.WatchAccessCredentialResponse{
			ResourceVersion: "43", RegistrationUid: "uid-one", ClusterId: "rc-one",
			Type: controlv1.AccessCredentialChangeType_ACCESS_CREDENTIAL_CHANGE_TYPE_TOMBSTONE,
		})
		receiveInvalidation(t, f.invalidations)
		if _, err := f.cache.BeginRequest("rc-one", f.first.Version(), f.first.AuthorizationGeneration); !errors.Is(err, ErrAccessCredentialUnavailable) {
			t.Fatalf("a predecessor passed a revocation: %v", err)
		}
	})
	t.Run("401", func(t *testing.T) {
		f := newRoutineFixture(t, 2)
		f.renew(t, 2, "42", nil)
		current := f.current(t)
		if !f.cache.Refresh("rc-one", current.Version()) {
			t.Fatal("401 on the current version was ignored")
		}
		if _, err := f.cache.BeginRequest("rc-one", f.first.Version(), f.first.AuthorizationGeneration); !errors.Is(err, ErrAccessCredentialUnavailable) {
			t.Fatalf("a predecessor passed a 401: %v", err)
		}
	})
}

// Every other path out of the current snapshot clears the chain too.
func TestRoutineChain_ClearedByEveryOtherTransition(t *testing.T) {
	for _, tc := range []struct {
		name string
		cut  func(t *testing.T, f *routineFixture)
	}{
		{"registration deleted", func(t *testing.T, f *routineFixture) {
			f.stream.send(&controlv1.WatchAccessCredentialResponse{
				ResourceVersion: "43", RegistrationUid: "uid-one", ClusterId: "rc-one",
				Type: controlv1.AccessCredentialChangeType_ACCESS_CREDENTIAL_CHANGE_TYPE_DELETED,
			})
			receiveInvalidation(t, f.invalidations)
		}},
		{"registration replaced", func(t *testing.T, f *routineFixture) {
			f.stream.send(accessCacheUpsert("uid-two", "43", accessCacheCredential("rc-one", 3, time.Now().Add(3*time.Hour))))
			receiveInvalidation(t, f.invalidations)
		}},
		{"current snapshot expired", func(t *testing.T, f *routineFixture) {
			current := f.current(t)
			f.cache.mu.Lock()
			entry := f.cache.entries["rc-one"]
			f.cache.mu.Unlock()
			f.cache.expire(entry, current.Version())
			receiveInvalidation(t, f.invalidations)
		}},
		{"evicted for capacity", func(t *testing.T, f *routineFixture) {
			_ = resolveAccessCredentialAsync(f.cache, "rc-two")
			if event := receiveInvalidation(t, f.invalidations); event.Reason != "capacity-evicted" {
				t.Fatalf("unexpected invalidation %#v", event)
			}
		}},
		{"cache closed", func(_ *testing.T, f *routineFixture) { f.cache.Close() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newRoutineFixture(t, 1)
			f.renew(t, 2, "42", nil)
			grant, err := f.cache.BeginRequest("rc-one", f.first.Version(), f.first.AuthorizationGeneration)
			if err != nil {
				t.Fatalf("before the cut the predecessor was refused: %v", err)
			}
			grant.Finish() // a lease in flight pins the entry against eviction
			tc.cut(t, f)
			if _, err := f.cache.BeginRequest("rc-one", f.first.Version(), f.first.AuthorizationGeneration); err == nil {
				t.Fatal("a predecessor was admitted after the cut")
			}
			if _, _, err := f.cache.AuthorizeTunnel("rc-one", f.first.Version(), f.first.AuthorizationGeneration); err == nil {
				t.Fatal("a predecessor's tunnel was admitted after the cut")
			}
		})
	}
}

func TestRoutineChain_AuthorizeTunnelTakesNoLease(t *testing.T) {
	f := newRoutineFixture(t, 1)
	if _, _, err := f.cache.AuthorizeTunnel("rc-one", f.first.Version(), f.first.AuthorizationGeneration); err != nil {
		t.Fatal(err)
	}
	// With no request in flight the only slot can be evicted: tunnels alone
	// never pin an entry against capacity.
	other := resolveAccessCredentialAsync(f.cache, "rc-two")
	select {
	case result := <-other:
		if errors.Is(result.err, ErrAccessCredentialCacheCapacity) {
			t.Fatal("AuthorizeTunnel pinned the entry against eviction")
		}
	case event := <-f.invalidations:
		if event.Reason != "capacity-evicted" {
			t.Fatalf("unexpected invalidation %#v", event)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no eviction")
	}
}

func TestRoutineChain_AuthorizeTunnelIsAPureRead(t *testing.T) {
	f := newRoutineFixture(t, 1)
	f.cache.mu.Lock()
	entry := f.cache.entries["rc-one"]
	expired := cloneCachedAccessCredential(entry.snapshot)
	expired.Credential = proto.Clone(expired.Credential).(*controlv1.AgentAccessCredential)
	expired.Credential.ExpiresAt = nil // past every deadline; its timer has not fired
	entry.snapshot = &expired
	f.cache.mu.Unlock()

	if _, _, err := f.cache.AuthorizeTunnel("rc-one", f.first.Version(), f.first.AuthorizationGeneration); !errors.Is(err, ErrAccessCredentialUnavailable) {
		t.Fatalf("an expired snapshot authorized a tunnel: %v", err)
	}
	if _, _, err := f.cache.AuthorizeTunnel("rc-unknown", AccessCredentialVersion{}, 1); !errors.Is(err, ErrAccessCredentialUnavailable) {
		t.Fatalf("an unknown cluster: %v", err)
	}
	f.cache.mu.Lock()
	defer f.cache.mu.Unlock()
	if f.cache.entries["rc-one"].snapshot == nil || len(f.cache.entries) != 1 {
		t.Fatal("AuthorizeTunnel changed the cache")
	}
	select {
	case event := <-f.invalidations:
		t.Fatalf("AuthorizeTunnel sent %#v", event)
	default:
	}
}

func TestRoutineChain_ExpiryAndLimit(t *testing.T) {
	now := time.Now()
	credential := func(revision uint64, expiresAt time.Time) CachedAccessCredential {
		return CachedAccessCredential{RegistrationUID: "uid-one", AuthorizationGeneration: revision, Credential: accessCacheCredential("rc-one", revision, expiresAt)}
	}
	entry := &accessCredentialCacheEntry{}
	first := credential(1, now.Add(time.Minute))
	second := credential(2, now.Add(2*time.Minute))
	third := credential(3, now.Add(3*time.Minute))
	entry.recordRoutineLocked(first, second, 1, now)
	entry.recordRoutineLocked(second, third, 1, now)
	entry.snapshot = &third
	if entry.admitsLocked(first.Version(), first.AuthorizationGeneration, now) {
		t.Fatal("the limit kept the oldest predecessor")
	}
	if !entry.admitsLocked(second.Version(), second.AuthorizationGeneration, now) {
		t.Fatal("the newest predecessor was dropped")
	}
	if entry.admitsLocked(second.Version(), second.AuthorizationGeneration, now.Add(3*time.Minute)) {
		t.Fatal("a predecessor past its own expiry was admitted")
	}
	entry.recordRoutineLocked(CachedAccessCredential{}, third, 1, now)
	if entry.routine != nil {
		t.Fatal("a replacement without a previous snapshot kept the chain")
	}
}
