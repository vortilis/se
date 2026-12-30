// access_cache_grace_test.go pins the grace of a credential watch that
// breaks on its transport (its gateway replica went away): the last snapshot
// stays usable and nothing is invalidated while the watch resumes within the
// grace; a revocation in the resumed snapshot, a registry answer, or a grace
// that runs out fail closed as before.
package registry

import (
	"context"
	"errors"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
)

func newGraceAccessCache(t *testing.T, source AccessCredentialSource, retry, grace time.Duration, invalidations chan AccessCredentialInvalidation) *AccessCredentialCache {
	t.Helper()
	cache, err := NewAccessCredentialCache(context.Background(), source, 4, retry,
		func(event AccessCredentialInvalidation) { invalidations <- event }, WithAccessWatchGrace(grace))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cache.Close)
	return cache
}

// establishGraceWatch resolves the cluster once over first, so the watch holds
// a snapshot and a resume cursor.
func establishGraceWatch(t *testing.T, cache *AccessCredentialCache, source *accessCacheFakeSource, first *accessCacheFakeStream, credential *controlv1.AgentAccessCredential) {
	t.Helper()
	resolved := resolveAccessCredentialAsync(cache, credential.GetClusterId())
	_ = receiveWatchRequest(t, source.watchRequests)
	first.send(accessCacheUpsert("uid-grace", "41", credential))
	if result := receiveResolveResult(t, resolved); result.err != nil {
		t.Fatal(result.err)
	}
}

var replicaGone = status.Error(codes.Unavailable, "error reading from server: EOF")

func TestAccessCredentialCache_TransportBreakKeepsSnapshotWhileResuming(t *testing.T) {
	credential := accessCacheCredential("rc-grace", 3, time.Now().Add(time.Hour))
	source := newAccessCacheFakeSource(credential)
	first, second := newAccessCacheFakeStream(), newAccessCacheFakeStream()
	source.streams <- first
	source.streams <- second
	invalidations := make(chan AccessCredentialInvalidation, 4)
	cache := newGraceAccessCache(t, source, time.Millisecond, time.Minute, invalidations)
	establishGraceWatch(t, cache, source, first, credential)

	first.fail(replicaGone)
	request := receiveWatchRequest(t, source.watchRequests)
	if request.GetAfterResourceVersion() != "41" || request.GetAfterRegistrationUid() != "uid-grace" {
		t.Fatalf("resume cursor = %#v", request)
	}
	assertNoInvalidation(t, invalidations)
	if snapshot, err := cache.Resolve(context.Background(), "rc-grace"); err != nil || snapshot.Credential.GetAccessRevision() != 3 {
		t.Fatalf("Resolve during the grace = %#v, %v", snapshot.Version(), err)
	}
	// The registry resyncs a resumed watch with the unchanged credential.
	second.send(accessCacheUpsert("uid-grace", "41", credential))
	assertNoInvalidation(t, invalidations)
	if !cache.HasCurrent("rc-grace") {
		t.Fatal("the credential is not current after the watch resumed")
	}
}

func TestAccessCredentialCache_RevocationInTheResumedSnapshotFailsClosed(t *testing.T) {
	credential := accessCacheCredential("rc-grace-revoked", 3, time.Now().Add(time.Hour))
	source := newAccessCacheFakeSource(credential)
	first, second := newAccessCacheFakeStream(), newAccessCacheFakeStream()
	source.streams <- first
	source.streams <- second
	invalidations := make(chan AccessCredentialInvalidation, 4)
	cache := newGraceAccessCache(t, source, time.Millisecond, time.Minute, invalidations)
	establishGraceWatch(t, cache, source, first, credential)

	first.fail(replicaGone)
	_ = receiveWatchRequest(t, source.watchRequests)
	second.send(&controlv1.WatchAccessCredentialResponse{
		ResourceVersion: "42", RegistrationUid: "uid-grace",
		Type: controlv1.AccessCredentialChangeType_ACCESS_CREDENTIAL_CHANGE_TYPE_TOMBSTONE,
	})
	if revoked := receiveInvalidation(t, invalidations); revoked.Reason != "credential-tombstone" || revoked.Previous.AccessRevision != 3 {
		t.Fatalf("invalidation = %#v", revoked)
	}
	if _, err := cache.Resolve(context.Background(), "rc-grace-revoked"); !errors.Is(err, ErrAccessCredentialRevoked) {
		t.Fatalf("Resolve after the revocation = %v", err)
	}
}

func TestAccessCredentialCache_GraceThatRunsOutFailsClosed(t *testing.T) {
	credential := accessCacheCredential("rc-grace-out", 3, time.Now().Add(time.Hour))
	source := newAccessCacheFakeSource(credential)
	first := newAccessCacheFakeStream()
	source.streams <- first
	invalidations := make(chan AccessCredentialInvalidation, 4)
	cache := newGraceAccessCache(t, source, 10*time.Millisecond, 50*time.Millisecond, invalidations)
	establishGraceWatch(t, cache, source, first, credential)

	broken := time.Now()
	first.fail(replicaGone)
	// Every replica the resume reaches is going away too.
	go func() {
		for range 7 {
			stream := newAccessCacheFakeStream()
			stream.fail(replicaGone)
			source.streams <- stream
		}
	}()
	failed := receiveInvalidation(t, invalidations)
	if failed.Reason != "watch-unavailable" || failed.Previous.AccessRevision != 3 {
		t.Fatalf("invalidation = %#v", failed)
	}
	if waited := time.Since(broken); waited < 50*time.Millisecond {
		t.Fatalf("published after %s, inside the grace", waited)
	}
	if _, err := cache.Resolve(context.Background(), "rc-grace-out"); !errors.Is(err, ErrAccessCredentialUnavailable) {
		t.Fatalf("Resolve after the grace = %v", err)
	}
}

func TestAccessCredentialCache_RegistryAnswerIsNotATransportBreak(t *testing.T) {
	credential := accessCacheCredential("rc-grace-denied", 3, time.Now().Add(time.Hour))
	source := newAccessCacheFakeSource(credential)
	first := newAccessCacheFakeStream()
	source.streams <- first
	invalidations := make(chan AccessCredentialInvalidation, 4)
	cache := newGraceAccessCache(t, source, time.Millisecond, time.Minute, invalidations)
	establishGraceWatch(t, cache, source, first, credential)

	first.fail(status.Error(codes.PermissionDenied, "registry client is not allowed"))
	if failed := receiveInvalidation(t, invalidations); failed.Reason != "watch-unavailable" {
		t.Fatalf("invalidation = %#v", failed)
	}
}

// A watch that came back starts a fresh grace on its next break: a gateway
// rollout ends the watch on every replica in turn.
func TestAccessCredentialCache_EveryOutageGetsItsOwnGrace(t *testing.T) {
	credential := accessCacheCredential("rc-grace-rollout", 3, time.Now().Add(time.Hour))
	source := newAccessCacheFakeSource(credential)
	first, second, third := newAccessCacheFakeStream(), newAccessCacheFakeStream(), newAccessCacheFakeStream()
	source.streams <- first
	source.streams <- second
	source.streams <- third
	invalidations := make(chan AccessCredentialInvalidation, 4)
	grace := time.Second
	cache := newGraceAccessCache(t, source, time.Millisecond, grace, invalidations)
	establishGraceWatch(t, cache, source, first, credential)

	first.fail(replicaGone)
	_ = receiveWatchRequest(t, source.watchRequests)
	second.send(accessCacheUpsert("uid-grace", "41", credential))
	time.Sleep(grace + 100*time.Millisecond) // on a healthy watch
	second.fail(replicaGone)
	_ = receiveWatchRequest(t, source.watchRequests)
	assertNoInvalidation(t, invalidations)
	third.send(accessCacheUpsert("uid-grace", "41", credential))
	assertNoInvalidation(t, invalidations)
}

func TestIsWatchTransportBreak(t *testing.T) {
	for _, err := range []error{replicaGone, status.Error(codes.Canceled, "x"), status.Error(codes.Aborted, "x")} {
		if !isWatchTransportBreak(err) {
			t.Errorf("%v is a transport break", err)
		}
	}
	for _, err := range []error{status.Error(codes.PermissionDenied, "x"), status.Error(codes.NotFound, "x"), status.Error(codes.Internal, "x"), errors.New("decode")} {
		if isWatchTransportBreak(err) {
			t.Errorf("%v is an answer, not a transport break", err)
		}
	}
}

func TestWithAccessWatchGraceRejectsNegative(t *testing.T) {
	if _, err := NewAccessCredentialCache(context.Background(), newAccessCacheFakeSource(nil), 1, time.Millisecond, nil, WithAccessWatchGrace(-time.Second)); err == nil {
		t.Fatal("a negative grace was accepted")
	}
}
