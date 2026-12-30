// consumer_test.go verifies scout-pf's side of the policy feed: which sessions
// a revocation closes and which it leaves, that the disconnect grace runs out
// on time whatever else is stuck, that a reconnect revives nothing overdue,
// and that a controller without its dependencies is not built.
package pfauthority

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"vortilis.com/vorpilot/internal/core/session"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
	"vortilis.com/vorpilot/internal/enterprise/remotepf"
)

type testReconcileObserver struct{}

func (testReconcileObserver) ApplyPortForwardReconcile(*controlv1.ReconcilePortForwardsResponse) error {
	return nil
}

func TestConsumer_DelayedGenerationRevokePreservesNewerSessionButBlockDoesNot(t *testing.T) {
	now := time.Unix(7000, 0)
	cache := NewCache(time.Minute, time.Minute)
	cache.now = func() time.Time { return now }
	active := []controlv1.ActivePortForward{{SessionId: "new", NormalizedOwner: "alice@example.com", OwnerGeneration: 3}}
	var finalized []string
	consumer, err := NewConsumer("pf", &FakeAuthorityClient{}, cache,
		&FakeActiveSessionSnapshot{SnapshotFunc: func() []controlv1.ActivePortForward { return append([]controlv1.ActivePortForward(nil), active...) }},
		&FakeSessionFinalizer{FinalizeFunc: func(id string, _ session.FinalizeReason) session.FinalizeResult {
			finalized = append(finalized, id)
			return session.FinalizeResult{}
		}, ShutdownFunc: func(context.Context) error { return nil }}, testReconcileObserver{}, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _, _ = cache.Observe(policySnapshot("epoch", 1, true), now)
	_ = cache.CompleteReconcile(&controlv1.ReconcilePortForwardsResponse{AuthorityEpoch: "epoch", SnapshotSequence: 1, DeploymentAllowed: true}, now)
	delayed := &controlv1.WatchPortForwardPolicyResponse{AuthorityEpoch: "epoch", Sequence: 2, EventType: &controlv1.WatchPortForwardPolicyResponse_Update{Update: &controlv1.PortForwardPolicyUpdate{
		Type: controlv1.PortForwardPolicyUpdateType_PORT_FORWARD_POLICY_UPDATE_TYPE_OWNER_REVOKE, NormalizedOwner: "alice@example.com", OwnerGeneration: 2, Reason: controlv1.PortForwardPolicyReason_PORT_FORWARD_POLICY_REASON_OWNER_GENERATION,
	}}}
	if err := consumer.consumeEvent(context.Background(), delayed); err != nil {
		t.Fatal(err)
	}
	if len(finalized) != 0 {
		t.Fatalf("delayed generation revoke finalized newer session: %v", finalized)
	}
	blocked := &controlv1.WatchPortForwardPolicyResponse{AuthorityEpoch: "epoch", Sequence: 3, EventType: &controlv1.WatchPortForwardPolicyResponse_Update{Update: &controlv1.PortForwardPolicyUpdate{
		Type: controlv1.PortForwardPolicyUpdateType_PORT_FORWARD_POLICY_UPDATE_TYPE_OWNER_REVOKE, NormalizedOwner: "alice@example.com", OwnerGeneration: 2, Reason: controlv1.PortForwardPolicyReason_PORT_FORWARD_POLICY_REASON_USER_BLOCKED,
	}}}
	if err := consumer.consumeEvent(context.Background(), blocked); err != nil {
		t.Fatal(err)
	}
	if len(finalized) == 0 || finalized[0] != "new" {
		t.Fatalf("explicit block did not finalize newer session: %v", finalized)
	}
}

func TestConsumer_GraceDeadlineRunsWhileReconcileIsBlocked(t *testing.T) {
	events := make(chan *controlv1.WatchPortForwardPolicyResponse, 1)
	reconcileStarted := make(chan struct{})
	releaseReconcile := make(chan struct{})
	client := &FakeAuthorityClient{
		SubscribeFunc: func(context.Context, *controlv1.WatchPortForwardPolicyRequest) (PolicySubscription, error) {
			return &FakePolicySubscription{EventChannel: events}, nil
		},
		ReconcileFunc: func(ctx context.Context, _ *controlv1.ReconcilePortForwardsRequest) (*controlv1.ReconcilePortForwardsResponse, error) {
			close(reconcileStarted)
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-releaseReconcile:
				return &controlv1.ReconcilePortForwardsResponse{AuthorityEpoch: "epoch", SnapshotSequence: 1, DeploymentAllowed: true}, nil
			}
		},
	}
	cache := NewCache(time.Minute, 30*time.Millisecond)
	var mu sync.Mutex
	active := []controlv1.ActivePortForward{{SessionId: "session", NormalizedOwner: "alice@example.com", OwnerGeneration: 1}}
	finalized := make(chan struct{}, 1)
	sessions := &FakeActiveSessionSnapshot{SnapshotFunc: func() []controlv1.ActivePortForward {
		mu.Lock()
		defer mu.Unlock()
		return append([]controlv1.ActivePortForward(nil), active...)
	}}
	finalizer := &FakeSessionFinalizer{FinalizeFunc: func(string, session.FinalizeReason) session.FinalizeResult {
		mu.Lock()
		active = nil
		mu.Unlock()
		select {
		case finalized <- struct{}{}:
		default:
		}
		return session.FinalizeResult{}
	}, ShutdownFunc: func(context.Context) error { return nil }}
	consumer, err := NewConsumer("pf", client, cache, sessions, finalizer, testReconcileObserver{}, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { consumer.Run(ctx); close(done) }()
	events <- policySnapshot("epoch", 1, true)
	<-reconcileStarted
	select {
	case <-finalized:
	case <-time.After(time.Second):
		t.Fatal("stalled reconcile prevented disconnect-grace enforcement")
	}
	close(releaseReconcile)
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("consumer watchdog did not stop with Run")
	}
}

func TestConsumer_CompletedReconcileCannotClearOverdueGraceBeforeFinalization(t *testing.T) {
	start := time.Unix(10000, 0)
	now := start
	cache := NewCache(time.Minute, 10*time.Second)
	cache.now = func() time.Time { return now }
	_, _, _ = cache.Observe(policySnapshot("epoch", 1, true), start)
	active := []controlv1.ActivePortForward{{SessionId: "overdue", NormalizedOwner: "alice@example.com", OwnerGeneration: 1}}
	finalized := false
	consumer, err := NewConsumer("pf", &FakeAuthorityClient{ReconcileFunc: func(context.Context, *controlv1.ReconcilePortForwardsRequest) (*controlv1.ReconcilePortForwardsResponse, error) {
		return &controlv1.ReconcilePortForwardsResponse{AuthorityEpoch: "epoch", SnapshotSequence: 1, DeploymentAllowed: true}, nil
	}}, cache, &FakeActiveSessionSnapshot{SnapshotFunc: func() []controlv1.ActivePortForward {
		return append([]controlv1.ActivePortForward(nil), active...)
	}}, &FakeSessionFinalizer{FinalizeFunc: func(string, session.FinalizeReason) session.FinalizeResult {
		finalized = true
		active = nil
		return session.FinalizeResult{}
	}, ShutdownFunc: func(context.Context) error { return nil }}, testReconcileObserver{}, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	now = start.Add(11 * time.Second)
	if err := consumer.reconcile(context.Background(), policySnapshot("epoch", 1, true), "epoch"); err != nil {
		t.Fatal(err)
	}
	if !finalized {
		t.Fatal("overdue session survived successful reconcile")
	}
	if !cache.Fresh(now) {
		t.Fatal("policy cache did not recover after overdue sessions were finalized")
	}
}

func TestConsumer_SameEpochReconnectCannotReviveExpiredMissedRevoke(t *testing.T) {
	policy := &fakePolicySource{deploymentAllowed: true, blocked: make(map[string]bool)}
	service := newTestService(t, policy, time.Minute)
	now := time.Unix(11000, 0)
	service.now = func() time.Time { return now }
	epochCtx := authorityContext("epoch")
	admitted, err := service.AdmitPortForward(epochCtx, admitRequest("pf", "request", "alice@example.com", "session"))
	if err != nil || admitted.GetDecision() != controlv1.PortForwardPolicyDecision_PORT_FORWARD_POLICY_DECISION_ALLOW {
		t.Fatalf("admission = %#v, %v", admitted, err)
	}
	cache := NewCache(time.Minute, 10*time.Minute)
	cache.now = func() time.Time { return now }
	_, _, _ = cache.Observe(policySnapshot("epoch", 1, true), now)
	_ = cache.CompleteReconcile(&controlv1.ReconcilePortForwardsResponse{AuthorityEpoch: "epoch", SnapshotSequence: 1, DeploymentAllowed: true}, now)

	// The PF misses this event while disconnected; its local session remains
	// active beyond the shorter authority lease but inside disconnect grace.
	policy.revoke("alice@example.com")
	now = now.Add(2 * time.Minute)
	active := []controlv1.ActivePortForward{{
		SessionId: "session", LeaseId: admitted.GetLease().GetLeaseId(),
		NormalizedOwner: "alice@example.com", OwnerGeneration: admitted.GetLease().GetOwnerGeneration(),
	}}
	observedEpoch := ""
	finalized := false
	client := &FakeAuthorityClient{ReconcileFunc: func(_ context.Context, request *controlv1.ReconcilePortForwardsRequest) (*controlv1.ReconcilePortForwardsResponse, error) {
		observedEpoch = request.GetObservedAuthorityEpoch()
		return service.ReconcilePortForwards(epochCtx, request)
	}}
	consumer, err := NewConsumer("pf", client, cache,
		&FakeActiveSessionSnapshot{SnapshotFunc: func() []controlv1.ActivePortForward { return append([]controlv1.ActivePortForward(nil), active...) }},
		&FakeSessionFinalizer{FinalizeFunc: func(string, session.FinalizeReason) session.FinalizeResult {
			finalized = true
			active = nil
			return session.FinalizeResult{}
		}, ShutdownFunc: func(context.Context) error { return nil }}, testReconcileObserver{}, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := consumer.consumeEvent(context.Background(), policySnapshot("epoch", 2, true)); err != nil {
		t.Fatal(err)
	}
	if observedEpoch != "epoch" {
		t.Fatalf("same-epoch reconnect provenance = %q, want epoch", observedEpoch)
	}
	if !finalized {
		t.Fatal("expired same-epoch lease revived after missed revoke")
	}
}

func TestConsumer_DisconnectWatchdogRunsDuringStalledPublicationValidation(t *testing.T) {
	for _, grace := range []time.Duration{0, 25 * time.Millisecond} {
		t.Run(grace.String(), func(t *testing.T) {
			cache := NewCache(time.Minute, grace)
			now := time.Now()
			_, _, _ = cache.Observe(policySnapshot("epoch", 1, true), now)
			if err := cache.CompleteReconcile(&controlv1.ReconcilePortForwardsResponse{
				AuthorityEpoch: "epoch", SnapshotSequence: 1, DeploymentAllowed: true,
			}, now); err != nil {
				t.Fatal(err)
			}
			active := []controlv1.ActivePortForward{{
				SessionId: "existing", NormalizedOwner: "existing@example.com", OwnerGeneration: 1,
			}}
			finalized := make(chan struct{})
			var finalizeOnce sync.Once
			consumer, err := NewConsumer("pf", &FakeAuthorityClient{}, cache,
				&FakeActiveSessionSnapshot{SnapshotFunc: func() []controlv1.ActivePortForward {
					return append([]controlv1.ActivePortForward(nil), active...)
				}},
				&FakeSessionFinalizer{FinalizeFunc: func(string, session.FinalizeReason) session.FinalizeResult {
					finalizeOnce.Do(func() { close(finalized) })
					return session.FinalizeResult{}
				}, ShutdownFunc: func(context.Context) error { return nil }},
				testReconcileObserver{}, time.Second)
			if err != nil {
				t.Fatal(err)
			}

			validationStarted := make(chan struct{})
			releaseValidation := make(chan struct{})
			validationDone := make(chan error, 1)
			go func() {
				validationDone <- cache.ValidateAndPublish(context.Background(), remotepf.NewOperationCheck{
					Operation: remotepf.NewOperationAdmittedCreate, NormalizedOwner: "pending@example.com",
					OwnerGeneration: 2, AuthorityEpoch: "epoch",
				}, func() error {
					close(validationStarted)
					<-releaseValidation
					return nil
				}, func() error { return nil })
			}()
			<-validationStarted

			watchdogCtx, cancelWatchdog := context.WithCancel(context.Background())
			watchdogDone := make(chan struct{})
			go func() {
				consumer.enforceDisconnectDeadline(watchdogCtx)
				close(watchdogDone)
			}()
			cache.MarkDisconnected(time.Now())
			select {
			case <-finalized:
			case <-time.After(time.Second):
				t.Fatal("disconnect watchdog was blocked by publication validation")
			}
			close(releaseValidation)
			if err := <-validationDone; !errors.Is(err, remotepf.ErrAuthorityStale) {
				t.Fatalf("publication after disconnect = %v, want stale", err)
			}
			cancelWatchdog()
			<-watchdogDone
		})
	}
}

func TestConsumer_DuplicateRevokeHasNoSideEffects(t *testing.T) {
	now := time.Unix(4000, 0)
	cache := NewCache(time.Minute, time.Minute)
	cache.now = func() time.Time { return now }
	active := []controlv1.ActivePortForward{{SessionId: "old", NormalizedOwner: "alice@example.com", OwnerGeneration: 0}}
	var finalized []string
	sessions := &FakeActiveSessionSnapshot{SnapshotFunc: func() []controlv1.ActivePortForward { return append([]controlv1.ActivePortForward(nil), active...) }}
	finalizer := &FakeSessionFinalizer{
		FinalizeFunc: func(sessionID string, _ session.FinalizeReason) session.FinalizeResult {
			finalized = append(finalized, sessionID)
			return session.FinalizeResult{}
		},
		ShutdownFunc: func(context.Context) error { return nil },
	}
	client := &FakeAuthorityClient{}
	consumer, err := NewConsumer("pf", client, cache, sessions, finalizer, testReconcileObserver{}, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _, _ = cache.Observe(policySnapshot("epoch", 1, true), now)
	_ = cache.CompleteReconcile(&controlv1.ReconcilePortForwardsResponse{AuthorityEpoch: "epoch", SnapshotSequence: 1, DeploymentAllowed: true}, now)
	revoke := &controlv1.WatchPortForwardPolicyResponse{AuthorityEpoch: "epoch", Sequence: 2, EventType: &controlv1.WatchPortForwardPolicyResponse_Update{Update: &controlv1.PortForwardPolicyUpdate{Type: controlv1.PortForwardPolicyUpdateType_PORT_FORWARD_POLICY_UPDATE_TYPE_OWNER_REVOKE, NormalizedOwner: "alice@example.com", OwnerGeneration: 1, Reason: controlv1.PortForwardPolicyReason_PORT_FORWARD_POLICY_REASON_OWNER_GENERATION}}}
	if err := consumer.consumeEvent(context.Background(), revoke); err != nil {
		t.Fatal(err)
	}
	allow := &controlv1.WatchPortForwardPolicyResponse{AuthorityEpoch: "epoch", Sequence: 3, EventType: &controlv1.WatchPortForwardPolicyResponse_Update{Update: &controlv1.PortForwardPolicyUpdate{Type: controlv1.PortForwardPolicyUpdateType_PORT_FORWARD_POLICY_UPDATE_TYPE_OWNER_ALLOW, NormalizedOwner: "alice@example.com", OwnerGeneration: 1}}}
	active = []controlv1.ActivePortForward{{SessionId: "new", NormalizedOwner: "alice@example.com", OwnerGeneration: 2}}
	if err := consumer.consumeEvent(context.Background(), allow); err != nil {
		t.Fatal(err)
	}
	beforeDuplicate := len(finalized)
	if err := consumer.consumeEvent(context.Background(), revoke); err != nil {
		t.Fatal(err)
	}
	if len(finalized) != beforeDuplicate {
		t.Fatalf("duplicate revoke finalized sessions %v", finalized)
	}
	for _, sessionID := range finalized {
		if sessionID != "old" {
			t.Fatalf("new session was finalized by old revoke: %v", finalized)
		}
	}
}

func TestNewConsumer_RequiresCompleteDependencies(t *testing.T) {
	if consumer, err := NewConsumer("", nil, nil, nil, nil, nil, time.Second); err == nil || consumer != nil {
		t.Fatalf("incomplete consumer = %#v, %v", consumer, err)
	}
	client := &FakeAuthorityClient{}
	cache := NewCache(time.Minute, time.Minute)
	sessions := &FakeActiveSessionSnapshot{}
	finalizer := &FakeSessionFinalizer{}
	if consumer, err := NewConsumer("pf-1", client, cache, sessions, finalizer, testReconcileObserver{}, 0); err == nil || consumer != nil {
		t.Fatalf("zero reconnect consumer = %#v, %v", consumer, err)
	}
	consumer, err := NewConsumer("pf-1", client, cache, sessions, finalizer, testReconcileObserver{}, time.Second)
	if err != nil || consumer == nil {
		t.Fatalf("valid consumer = %#v, %v", consumer, err)
	}
}
