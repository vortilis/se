// agent_sessions_watch_test.go verifies that the coordinator's own watch ends
// the sessions of agents another gateway replica, or an administrator through
// it, has revoked or removed: a revocation is written once, every replica
// closes what it holds.
package registry

import (
	"context"
	"errors"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
)

// watchedSessionStore hands out the test's watches one after another and
// reports the version each was asked from.
type watchedSessionStore struct {
	agentSessionStore
	watches  chan watch.Interface
	versions chan string
}

func (s *watchedSessionStore) Watch(ctx context.Context, resourceVersion string) (watch.Interface, error) {
	select {
	case next := <-s.watches:
		s.versions <- resourceVersion
		return next, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// registrationObject is a watched object that carries its decoded registration.
type registrationObject struct {
	*metav1.PartialObjectMetadata
	registration Registration
}

func (s *watchedSessionStore) Decode(object runtime.Object) (Registration, error) {
	return object.(*registrationObject).registration, nil
}

func watchedRegistration(principal AgentPrincipal, resourceVersion string, phase RegistrationPhase) *registrationObject {
	return &registrationObject{
		PartialObjectMetadata: &metav1.PartialObjectMetadata{ObjectMeta: metav1.ObjectMeta{Name: principal.ClusterID, ResourceVersion: resourceVersion}},
		registration:          testAgentRegistration(principal, phase),
	}
}

func TestAgentSessionCoordinator_FollowsWhatOtherReplicasWrote(t *testing.T) {
	revoked, removed := testAgentPrincipal("cluster-revoked", 1, 1), testAgentPrincipal("cluster-removed", 1, 1)
	missed, kept := testAgentPrincipal("cluster-missed", 1, 1), testAgentPrincipal("cluster-kept", 1, 1)
	store := &watchedSessionStore{
		// The list after the lost watch has the kept cluster only.
		agentSessionStore: agentSessionStore{snapshots: []Snapshot{
			{ResourceVersion: "1"},
			{ResourceVersion: "9", Registrations: []Registration{testAgentRegistration(kept, RegistrationPhaseActive)}},
		}},
		watches: make(chan watch.Interface, 2), versions: make(chan string, 2),
	}
	coordinator, err := NewAgentSessionCoordinator(store, time.Millisecond, 10, 8, 2)
	if err != nil {
		t.Fatal(err)
	}
	if err := coordinator.Initialize(context.Background()); err != nil {
		t.Fatal(err)
	}
	coordinator.ApplyAgentCAKeyHash("ca-key")
	sessions := map[string]*AgentSession{}
	for _, principal := range []AgentPrincipal{revoked, removed, missed, kept} {
		sessions[principal.ClusterID] = admitTunnel(t, coordinator, principal, "instance-a")
	}

	first, second := watch.NewFake(), watch.NewFake()
	store.watches <- first
	store.watches <- second
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- coordinator.Run(ctx) }()

	first.Modify(watchedRegistration(revoked, "2", RegistrationPhaseRevoked))
	assertAgentSessionCause(t, sessions[revoked.ClusterID], ErrAgentSessionLifecycle)
	first.Delete(watchedRegistration(removed, "3", RegistrationPhaseRevoked))
	assertAgentSessionCause(t, sessions[removed.ClusterID], ErrAgentSessionLifecycle)
	assertAgentSessionOpen(t, sessions[missed.ClusterID])

	// The watch breaks, and the removal of the next one happens meanwhile: the
	// list that follows does not have it.
	first.Stop()
	assertAgentSessionCause(t, sessions[missed.ClusterID], ErrAgentSessionLifecycle)
	assertAgentSessionOpen(t, sessions[kept.ClusterID])

	second.Modify(watchedRegistration(kept, "10", RegistrationPhaseRevoked))
	assertAgentSessionCause(t, sessions[kept.ClusterID], ErrAgentSessionLifecycle)
	if from, again := <-store.versions, <-store.versions; from != "1" || again != "9" {
		t.Fatalf("watched from %q and %q, want the versions of the lists, 1 and 9", from, again)
	}

	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not end with its context")
	}
}
