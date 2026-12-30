// service_test.go verifies authority admission, lease, generation, and feed invariants.
package pfauthority

import (
	"context"
	"math"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
	"vortilis.com/vorpilot/internal/enterprise/oidc"
	"vortilis.com/vorpilot/internal/enterprise/oidcconfig"
	"vortilis.com/vorpilot/internal/enterprise/remotepf"
	"vortilis.com/vorpilot/internal/enterprise/visibility"
	"vortilis.com/vorpilot/internal/identity"
)

type fakePolicySource struct {
	mu                  sync.RWMutex
	deploymentAllowed   bool
	maxUsers            int
	activeUsers         []string
	blocked             map[string]bool
	deploymentCallbacks []func()
	ownerCallbacks      []func(string, bool)
	revokeCallbacks     []func(string)
	releaseCallbacks    []func(string)
}

// fakeAccess is a policy document that blocks users, as the registry reads it.
type fakeAccess struct {
	snapshot atomic.Pointer[visibility.Snapshot]
}

func (a *fakeAccess) Snapshot() *visibility.Snapshot { return a.snapshot.Load() }

func (a *fakeAccess) set(blocked ...string) {
	records := make([]string, 0, len(blocked))
	for _, user := range blocked {
		records = append(records, strconv.Quote(user)+":{}")
	}
	a.snapshot.Store(visibility.ParseSnapshot("1", []byte(`{"schemaVersion":1,"access":{"blocked":{`+strings.Join(records, ",")+`}}}`)))
}

// blockableRegistry is a session registry over a policy that blocks nobody yet.
func blockableRegistry(t *testing.T, cfg *oidcconfig.Config) (*oidc.SessionRegistry, *fakeAccess) {
	t.Helper()
	access := &fakeAccess{}
	access.set()
	registry := oidc.NewSessionRegistry(cfg, nil, nil)
	registry.SetAccessSource(access)
	t.Cleanup(registry.Stop)
	return registry, access
}

func (p *fakePolicySource) DeploymentAllowed() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.deploymentAllowed
}
func (p *fakePolicySource) MaxUsers() int { p.mu.RLock(); defer p.mu.RUnlock(); return p.maxUsers }
func (p *fakePolicySource) ActiveUsers() []string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return append([]string(nil), p.activeUsers...)
}
func (p *fakePolicySource) OwnerBlocked(owner string) bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.blocked[owner]
}
func (p *fakePolicySource) OnDeploymentChange(cb func()) {
	p.mu.Lock()
	p.deploymentCallbacks = append(p.deploymentCallbacks, cb)
	p.mu.Unlock()
}
func (p *fakePolicySource) OnOwnerChange(cb func(string, bool)) {
	p.mu.Lock()
	p.ownerCallbacks = append(p.ownerCallbacks, cb)
	p.mu.Unlock()
}
func (p *fakePolicySource) OnOwnerRevoke(cb func(string)) {
	p.mu.Lock()
	p.revokeCallbacks = append(p.revokeCallbacks, cb)
	p.mu.Unlock()
}

func (p *fakePolicySource) setDeployment(allowed bool) {
	p.mu.Lock()
	p.deploymentAllowed = allowed
	callbacks := append([]func(){}, p.deploymentCallbacks...)
	p.mu.Unlock()
	for _, cb := range callbacks {
		cb()
	}
}

func (p *fakePolicySource) setBlocked(owner string, blocked bool) {
	p.mu.Lock()
	p.blocked[owner] = blocked
	callbacks := append([]func(string, bool){}, p.ownerCallbacks...)
	p.mu.Unlock()
	for _, cb := range callbacks {
		cb(owner, blocked)
	}
}

func (p *fakePolicySource) OnSeatRelease(cb func(string)) {
	p.mu.Lock()
	p.releaseCallbacks = append(p.releaseCallbacks, cb)
	p.mu.Unlock()
}

func (p *fakePolicySource) freeSeat(owner string) {
	p.mu.RLock()
	callbacks := append([]func(string){}, p.releaseCallbacks...)
	p.mu.RUnlock()
	for _, cb := range callbacks {
		cb(owner)
	}
}

func (p *fakePolicySource) revoke(owner string) {
	p.mu.RLock()
	callbacks := append([]func(string){}, p.revokeCallbacks...)
	p.mu.RUnlock()
	for _, cb := range callbacks {
		cb(owner)
	}
}

type registrySeatPolicy struct {
	*RuntimePolicy
	maxUsers int
}

func (p *registrySeatPolicy) DeploymentAllowed() bool { return true }
func (p *registrySeatPolicy) MaxUsers() int           { return p.maxUsers }

type ownerReadBarrierPolicy struct {
	*registrySeatPolicy
	once        sync.Once
	readStarted chan struct{}
	releaseRead chan struct{}
}

func (p *ownerReadBarrierPolicy) OwnerBlocked(owner string) bool {
	blocked := p.registrySeatPolicy.OwnerBlocked(owner)
	p.once.Do(func() {
		close(p.readStarted)
		<-p.releaseRead
	})
	return blocked
}

func authorityContext(epoch string) context.Context {
	return authorityTenureContext(epoch, context.Background())
}

func authorityTenureContext(epoch string, leaderCtx context.Context) context.Context {
	return context.WithValue(context.Background(), epochContextKey{}, epochValue{id: epoch, ctx: leaderCtx})
}

func newTestService(t *testing.T, policy PolicySource, leaseDuration time.Duration) *Service {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	s := NewService(ctx, policy, leaseDuration, time.Hour, 2, 256)
	t.Cleanup(func() { cancel(); s.Close() })
	return s
}

func admitRequest(instance, request, owner, session string) *controlv1.AdmitPortForwardRequest {
	return &controlv1.AdmitPortForwardRequest{PfInstanceId: instance, CreateRequestId: request, NormalizedOwner: owner, ProposedSessionId: session}
}

func TestService_ConcurrentLastSeatAndDeniedRetry(t *testing.T) {
	policy := &fakePolicySource{deploymentAllowed: true, maxUsers: 1, blocked: make(map[string]bool)}
	s := newTestService(t, policy, time.Minute)
	ctx := authorityContext("epoch-1")

	responses := make(chan *controlv1.AdmitPortForwardResponse, 2)
	var wg sync.WaitGroup
	for i, owner := range []string{"alice@example.com", "bob@example.com"} {
		wg.Add(1)
		go func(i int, owner string) {
			defer wg.Done()
			response, _ := s.AdmitPortForward(ctx, admitRequest("pf", string(rune('a'+i)), owner, owner))
			responses <- response
		}(i, owner)
	}
	wg.Wait()
	close(responses)
	var allowed, denied *controlv1.AdmitPortForwardResponse
	for response := range responses {
		if response.GetDecision() == controlv1.PortForwardPolicyDecision_PORT_FORWARD_POLICY_DECISION_ALLOW {
			allowed = response
		} else {
			denied = response
		}
	}
	if allowed == nil || denied == nil || denied.GetReason() != controlv1.PortForwardPolicyReason_PORT_FORWARD_POLICY_REASON_SEAT_LIMIT {
		t.Fatalf("allowed=%v denied=%v", allowed, denied)
	}

	duplicate, err := s.AdmitPortForward(ctx, admitRequest("pf", map[string]string{"alice@example.com": "a", "bob@example.com": "b"}[allowed.GetLease().GetNormalizedOwner()], allowed.GetLease().GetNormalizedOwner(), allowed.GetLease().GetNormalizedOwner()))
	if err != nil || duplicate.GetLease().GetLeaseId() != allowed.GetLease().GetLeaseId() {
		t.Fatalf("idempotent admission = %#v, %v", duplicate, err)
	}
	_, err = s.ReleasePortForward(ctx, &controlv1.ReleasePortForwardRequest{PfInstanceId: "pf", AuthorityEpoch: "epoch-1", SessionId: allowed.GetLease().GetNormalizedOwner(), LeaseId: allowed.GetLease().GetLeaseId()})
	if err != nil {
		t.Fatal(err)
	}
	retryOwner := "alice@example.com"
	if allowed.GetLease().GetNormalizedOwner() == retryOwner {
		retryOwner = "bob@example.com"
	}
	retry, err := s.AdmitPortForward(ctx, admitRequest("pf", "retry", retryOwner, "retry-session"))
	if err != nil || retry.GetDecision() != controlv1.PortForwardPolicyDecision_PORT_FORWARD_POLICY_DECISION_ALLOW {
		t.Fatalf("denied retry = %#v, %v", retry, err)
	}
}

func TestService_IdempotencyKeyRejectsDifferentIdentity(t *testing.T) {
	policy := &fakePolicySource{deploymentAllowed: true, blocked: make(map[string]bool)}
	s := newTestService(t, policy, time.Minute)
	ctx := authorityContext("epoch-1")
	original, err := s.AdmitPortForward(ctx, admitRequest("pf", "request", "alice@example.com", "session-a"))
	if err != nil {
		t.Fatal(err)
	}
	for _, request := range []*controlv1.AdmitPortForwardRequest{
		admitRequest("pf", "request", "bob@example.com", "session-a"),
		admitRequest("pf", "request", "alice@example.com", "session-b"),
	} {
		response, err := s.AdmitPortForward(ctx, request)
		if status.Code(err) != codes.InvalidArgument || response != nil {
			t.Fatalf("collision response=%#v err=%v", response, err)
		}
	}
	retry, err := s.AdmitPortForward(ctx, admitRequest("pf", "request", "alice@example.com", "session-a"))
	if err != nil || retry.GetLease().GetLeaseId() != original.GetLease().GetLeaseId() {
		t.Fatalf("original idempotency binding changed: retry=%#v err=%v", retry, err)
	}
}

func TestService_ReconcileAndTouchRespectConfiguredBatchLimit(t *testing.T) {
	policy := &fakePolicySource{deploymentAllowed: true, blocked: make(map[string]bool)}
	ctx, cancel := context.WithCancel(context.Background())
	s := NewService(ctx, policy, time.Minute, time.Hour, 2, 1)
	t.Cleanup(func() { cancel(); s.Close() })
	epochCtx := authorityContext("epoch-1")
	_, err := s.ReconcilePortForwards(epochCtx, &controlv1.ReconcilePortForwardsRequest{PfInstanceId: "pf", ActiveSessions: []*controlv1.ActivePortForward{{SessionId: "one"}, {SessionId: "two"}}})
	if status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("reconcile error = %v", err)
	}
	_, err = s.TouchPortForwards(epochCtx, &controlv1.TouchPortForwardsRequest{PfInstanceId: "pf", AuthorityEpoch: "epoch-1", Leases: []*controlv1.PortForwardLeaseTouch{{SessionId: "one"}, {SessionId: "two"}}})
	if status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("touch error = %v", err)
	}
}

func TestService_TouchExpiryReleaseAndIdempotentReconcile(t *testing.T) {
	policy := &fakePolicySource{deploymentAllowed: true, maxUsers: 1, blocked: make(map[string]bool)}
	s := newTestService(t, policy, time.Minute)
	now := time.Unix(1000, 0)
	s.now = func() time.Time { return now }
	ctx := authorityContext("epoch-1")
	admitted, err := s.AdmitPortForward(ctx, admitRequest("pf", "req", "alice@example.com", "session"))
	if err != nil {
		t.Fatal(err)
	}
	oldLease := admitted.GetLease().GetLeaseId()

	generation := admitted.GetLease().GetOwnerGeneration()
	reconciled, err := s.ReconcilePortForwards(ctx, &controlv1.ReconcilePortForwardsRequest{PfInstanceId: "pf", ObservedAuthorityEpoch: "epoch-1", ActiveSessions: []*controlv1.ActivePortForward{{SessionId: "session", LeaseId: oldLease, NormalizedOwner: "alice@example.com", OwnerGeneration: generation}}})
	if err != nil {
		t.Fatal(err)
	}
	newLease := reconciled.GetSessions()[0].GetLeaseId()
	if newLease != oldLease {
		t.Fatalf("idempotent reconcile lease = %q, want %q", newLease, oldLease)
	}

	touched, err := s.TouchPortForwards(ctx, &controlv1.TouchPortForwardsRequest{PfInstanceId: "pf", AuthorityEpoch: "epoch-1", Leases: []*controlv1.PortForwardLeaseTouch{{SessionId: "session", LeaseId: newLease, OwnerGeneration: generation}}})
	if err != nil || touched.GetLeases()[0].GetDecision() != controlv1.PortForwardPolicyDecision_PORT_FORWARD_POLICY_DECISION_ALLOW {
		t.Fatalf("touch = %#v, %v", touched, err)
	}
	now = now.Add(2 * time.Minute)
	expired, err := s.TouchPortForwards(ctx, &controlv1.TouchPortForwardsRequest{PfInstanceId: "pf", AuthorityEpoch: "epoch-1", Leases: []*controlv1.PortForwardLeaseTouch{{SessionId: "session", LeaseId: newLease, OwnerGeneration: generation}}})
	if err != nil || expired.GetLeases()[0].GetReason() != controlv1.PortForwardPolicyReason_PORT_FORWARD_POLICY_REASON_LEASE_EXPIRED {
		t.Fatalf("expired touch = %#v, %v", expired, err)
	}

	released, err := s.ReleasePortForward(ctx, &controlv1.ReleasePortForwardRequest{PfInstanceId: "pf", AuthorityEpoch: "epoch-1", SessionId: "session", LeaseId: newLease})
	if err != nil || released.GetReleased() {
		t.Fatalf("expired release = %#v, %v", released, err)
	}
}

func TestService_ActiveBrowserOwnerAndRevokeReconcile(t *testing.T) {
	policy := &fakePolicySource{deploymentAllowed: true, maxUsers: 1, activeUsers: []string{"alice@example.com"}, blocked: make(map[string]bool)}
	s := newTestService(t, policy, time.Minute)
	ctx := authorityContext("epoch-1")
	admitted, err := s.AdmitPortForward(ctx, admitRequest("pf", "req", "alice@example.com", "session"))
	if err != nil || admitted.GetDecision() != controlv1.PortForwardPolicyDecision_PORT_FORWARD_POLICY_DECISION_ALLOW {
		t.Fatalf("same-owner admission = %#v, %v", admitted, err)
	}
	policy.setBlocked("alice@example.com", true)
	duplicate, err := s.AdmitPortForward(ctx, admitRequest("pf", "req", "alice@example.com", "session"))
	if err != nil || duplicate.GetDecision() != controlv1.PortForwardPolicyDecision_PORT_FORWARD_POLICY_DECISION_DENY {
		t.Fatalf("revoked idempotent retry = %#v, %v", duplicate, err)
	}
	reconciled, err := s.ReconcilePortForwards(ctx, &controlv1.ReconcilePortForwardsRequest{PfInstanceId: "pf", ActiveSessions: []*controlv1.ActivePortForward{{SessionId: "session", LeaseId: admitted.GetLease().GetLeaseId(), NormalizedOwner: "alice@example.com", OwnerGeneration: admitted.GetLease().GetOwnerGeneration()}}})
	if err != nil {
		t.Fatal(err)
	}
	decision := reconciled.GetSessions()[0]
	if decision.GetDecision() != controlv1.PortForwardPolicyDecision_PORT_FORWARD_POLICY_DECISION_DENY || decision.GetReason() != controlv1.PortForwardPolicyReason_PORT_FORWARD_POLICY_REASON_USER_BLOCKED {
		t.Fatalf("revoke reconcile = %#v", decision)
	}
}

func TestService_SharedBrowserAndPortForwardLastSeat(t *testing.T) {
	cfg := oidcconfig.Default()
	cfg.SessionTTL = 5 * time.Millisecond
	registry := oidc.NewSessionRegistry(cfg, nil, nil)
	t.Cleanup(registry.Stop)
	policy := &registrySeatPolicy{RuntimePolicy: NewRuntimePolicy(nil, registry, cfg.SessionTTL), maxUsers: 1}
	s := newTestService(t, policy, time.Minute)
	ctx := authorityContext("epoch-1")

	aliceCtx := identity.ContextWithIdentity(context.Background(), "alice@example.com", nil)
	if _, err := oidc.HandleGetSession(aliceCtx, cfg, registry, 1); err != nil {
		t.Fatal(err)
	}
	admitted, err := s.AdmitPortForward(ctx, admitRequest("pf", "request", "alice@example.com", "session"))
	if err != nil || admitted.GetDecision() != controlv1.PortForwardPolicyDecision_PORT_FORWARD_POLICY_DECISION_ALLOW {
		t.Fatalf("same-owner PF admission = %#v, %v", admitted, err)
	}
	time.Sleep(2 * cfg.SessionTTL)
	bobCtx := identity.ContextWithIdentity(context.Background(), "bob@example.com", nil)
	if _, err := oidc.HandleGetSession(bobCtx, cfg, registry, 1); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("browser admission with live PF occupant = %v", err)
	}
	users := registry.ListActiveUsers(cfg.SessionTTL)
	if len(users) != 1 || users[0] != "alice@example.com" {
		t.Fatalf("denied browser registration was not rolled back: %v", users)
	}
}

func TestService_ConcurrentBrowserAndPortForwardLastSeat(t *testing.T) {
	for iteration := 0; iteration < 50; iteration++ {
		cfg := oidcconfig.Default()
		registry := oidc.NewSessionRegistry(cfg, nil, nil)
		policy := &registrySeatPolicy{RuntimePolicy: NewRuntimePolicy(nil, registry, cfg.SessionTTL), maxUsers: 1}
		ctx, cancel := context.WithCancel(context.Background())
		s := NewService(ctx, policy, time.Minute, time.Hour, 2, 256)
		epochCtx := authorityContext("epoch-1")
		start := make(chan struct{})
		results := make(chan bool, 2)
		go func() {
			<-start
			response, err := oidc.HandleGetSession(identity.ContextWithIdentity(context.Background(), "browser@example.com", nil), cfg, registry, 1)
			results <- err == nil && response != nil
		}()
		go func() {
			<-start
			response, err := s.AdmitPortForward(epochCtx, admitRequest("pf", "request", "pf@example.com", "session"))
			results <- err == nil && response.GetDecision() == controlv1.PortForwardPolicyDecision_PORT_FORWARD_POLICY_DECISION_ALLOW
		}()
		close(start)
		wins := 0
		for i := 0; i < 2; i++ {
			if <-results {
				wins++
			}
		}
		if wins != 1 || registry.CountDistinctUsers(cfg.SessionTTL) != 1 {
			t.Fatalf("iteration %d: wins=%d occupants=%d", iteration, wins, registry.CountDistinctUsers(cfg.SessionTTL))
		}
		cancel()
		s.Close()
		registry.Stop()
	}
}

func TestService_CompletedProductionBlockInvalidatesStaleAdmissionRead(t *testing.T) {
	cfg := oidcconfig.Default()
	registry, access := blockableRegistry(t, cfg)
	policy := &ownerReadBarrierPolicy{
		registrySeatPolicy: &registrySeatPolicy{RuntimePolicy: NewRuntimePolicy(nil, registry, cfg.SessionTTL), maxUsers: 1},
		readStarted:        make(chan struct{}),
		releaseRead:        make(chan struct{}),
	}
	s := newTestService(t, policy, time.Minute)
	ctx := authorityContext("epoch-1")
	request := admitRequest("pf", "request", "alice@example.com", "session")
	admissionDone := make(chan *controlv1.AdmitPortForwardResponse, 1)
	admissionErr := make(chan error, 1)
	go func() {
		response, admitErr := s.AdmitPortForward(ctx, request)
		admissionDone <- response
		admissionErr <- admitErr
	}()
	<-policy.readStarted

	// OwnerBlocked has returned false to the admission goroutine. Complete the
	// production block callback while that stale value is paused, including the
	// normal inactive-owner prune, before allowing admission to continue.
	blockDone := make(chan struct{})
	go func() {
		access.set("alice@example.com")
		registry.NotifyBlockChange("alice@example.com", true)
		close(blockDone)
	}()
	select {
	case <-blockDone:
	case <-time.After(time.Second):
		t.Fatal("production block callback deadlocked with stable policy read")
	}
	s.mu.Lock()
	cutoff := s.nextGeneration
	retainedOwners := len(s.owners)
	s.mu.Unlock()
	if retainedOwners != 0 {
		t.Fatalf("inactive blocked owner tombstone retained: %d", retainedOwners)
	}
	close(policy.releaseRead)
	response := <-admissionDone
	if err := <-admissionErr; err != nil {
		t.Fatal(err)
	}
	if response.GetDecision() != controlv1.PortForwardPolicyDecision_PORT_FORWARD_POLICY_DECISION_DENY || response.GetReason() != controlv1.PortForwardPolicyReason_PORT_FORWARD_POLICY_REASON_USER_BLOCKED {
		t.Fatalf("admission after completed block = %#v", response)
	}
	s.mu.Lock()
	leaseCount, idempotencyCount := len(s.leases), len(s.idempotency)
	s.mu.Unlock()
	if leaseCount != 0 || idempotencyCount != 0 || registry.CountDistinctUsers(cfg.SessionTTL) != 0 {
		t.Fatalf("denied admission created state: leases=%d idempotency=%d occupants=%d", leaseCount, idempotencyCount, registry.CountDistinctUsers(cfg.SessionTTL))
	}
	touched, err := s.TouchPortForwards(ctx, &controlv1.TouchPortForwardsRequest{
		PfInstanceId: "pf", AuthorityEpoch: "epoch-1",
		Leases: []*controlv1.PortForwardLeaseTouch{{SessionId: "session", LeaseId: "missing", OwnerGeneration: cutoff}},
	})
	if err != nil || touched.GetLeases()[0].GetDecision() == controlv1.PortForwardPolicyDecision_PORT_FORWARD_POLICY_DECISION_ALLOW {
		t.Fatalf("Touch after denied stale admission = %#v, %v", touched, err)
	}

	access.set()
	registry.NotifyBlockChange("alice@example.com", false)
	allowed, err := s.AdmitPortForward(ctx, request)
	if err != nil || allowed.GetDecision() != controlv1.PortForwardPolicyDecision_PORT_FORWARD_POLICY_DECISION_ALLOW {
		t.Fatalf("admission after unblock = %#v, %v", allowed, err)
	}
	if allowed.GetLease().GetOwnerGeneration() <= cutoff {
		t.Fatalf("post-unblock generation=%d cutoff=%d", allowed.GetLease().GetOwnerGeneration(), cutoff)
	}
	if _, err := s.ReleasePortForward(ctx, &controlv1.ReleasePortForwardRequest{
		PfInstanceId: "pf", AuthorityEpoch: "epoch-1", SessionId: "session", LeaseId: allowed.GetLease().GetLeaseId(),
	}); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.owners) != 0 || len(s.leases) != 0 {
		t.Fatalf("owner state not bounded after unblock/release: owners=%d leases=%d", len(s.owners), len(s.leases))
	}
}

func TestService_InactiveTokenGenerationDeliveredAndReconciled(t *testing.T) {
	policy := &fakePolicySource{deploymentAllowed: true, blocked: make(map[string]bool)}
	s := newTestService(t, policy, time.Minute)
	ctx := authorityContext("epoch-1")
	admitted, err := s.AdmitPortForward(ctx, admitRequest("pf", "request", "alice@example.com", "session"))
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	sub := &policySubscriber{events: make(chan *controlv1.WatchPortForwardPolicyResponse, 1), invalidated: make(chan struct{})}
	s.subscribers[sub] = struct{}{}
	s.mu.Unlock()
	policy.revoke("alice@example.com")
	event := <-sub.events
	if update := event.GetUpdate(); update.GetType() != controlv1.PortForwardPolicyUpdateType_PORT_FORWARD_POLICY_UPDATE_TYPE_OWNER_REVOKE || update.GetReason() != controlv1.PortForwardPolicyReason_PORT_FORWARD_POLICY_REASON_OWNER_GENERATION || update.GetOwnerGeneration() <= admitted.GetLease().GetOwnerGeneration() {
		t.Fatalf("revocation event = %#v", event)
	}
	reconciled, err := s.ReconcilePortForwards(ctx, &controlv1.ReconcilePortForwardsRequest{PfInstanceId: "pf", ObservedAuthorityEpoch: "epoch-1", ActiveSessions: []*controlv1.ActivePortForward{{SessionId: "session", LeaseId: admitted.GetLease().GetLeaseId(), NormalizedOwner: "alice@example.com", OwnerGeneration: admitted.GetLease().GetOwnerGeneration()}}})
	if err != nil {
		t.Fatal(err)
	}
	decision := reconciled.GetSessions()[0]
	if decision.GetDecision() != controlv1.PortForwardPolicyDecision_PORT_FORWARD_POLICY_DECISION_DENY || decision.GetOwnerGeneration() <= admitted.GetLease().GetOwnerGeneration() {
		t.Fatalf("missed-event reconcile decision = %#v", decision)
	}
}

type observedEpochContext struct {
	context.Context
	observed chan struct{}
	once     sync.Once
}

func (c *observedEpochContext) Err() error {
	c.once.Do(func() { close(c.observed) })
	return c.Context.Err()
}

func TestService_DelayedOldEpochMutationsCannotResetNewEpoch(t *testing.T) {
	operations := []struct {
		name string
		call func(*Service, context.Context) error
	}{
		{name: "admit", call: func(s *Service, ctx context.Context) error {
			_, err := s.AdmitPortForward(ctx, admitRequest("pf", "request", "alice@example.com", "session"))
			return err
		}},
		{name: "reconcile", call: func(s *Service, ctx context.Context) error {
			_, err := s.ReconcilePortForwards(ctx, &controlv1.ReconcilePortForwardsRequest{PfInstanceId: "pf"})
			return err
		}},
		{name: "touch", call: func(s *Service, ctx context.Context) error {
			_, err := s.TouchPortForwards(ctx, &controlv1.TouchPortForwardsRequest{PfInstanceId: "pf", AuthorityEpoch: "old"})
			return err
		}},
		{name: "release", call: func(s *Service, ctx context.Context) error {
			_, err := s.ReleasePortForward(ctx, &controlv1.ReleasePortForwardRequest{PfInstanceId: "pf", AuthorityEpoch: "old", SessionId: "session", LeaseId: "lease"})
			return err
		}},
	}
	for _, operation := range operations {
		t.Run(operation.name, func(t *testing.T) {
			policy := &fakePolicySource{deploymentAllowed: true, blocked: make(map[string]bool)}
			s := newTestService(t, policy, time.Minute)
			base, cancel := context.WithCancel(context.Background())
			observed := &observedEpochContext{Context: base, observed: make(chan struct{})}
			ctx := context.WithValue(context.Background(), epochContextKey{}, epochValue{id: "old", ctx: observed})
			s.mu.Lock()
			done := make(chan error, 1)
			go func() { done <- operation.call(s, ctx) }()
			<-observed.observed
			cancel()
			s.epoch = "new"
			s.sequence = 9
			s.mu.Unlock()
			if err := <-done; status.Code(err) != codes.Unavailable {
				t.Fatalf("old epoch error = %v", err)
			}
			s.mu.Lock()
			defer s.mu.Unlock()
			if s.epoch != "new" || s.sequence != 9 {
				t.Fatalf("old request reset state to epoch=%q sequence=%d", s.epoch, s.sequence)
			}
		})
	}
}

func TestService_DelayedOldEpochWatchCannotResetNewEpoch(t *testing.T) {
	policy := &fakePolicySource{deploymentAllowed: true, blocked: make(map[string]bool)}
	s := newTestService(t, policy, time.Minute)
	base, cancel := context.WithCancel(context.Background())
	observed := &observedEpochContext{Context: base, observed: make(chan struct{})}
	streamCtx := context.WithValue(context.Background(), epochContextKey{}, epochValue{id: "old", ctx: observed})
	stream := &blockedPolicyStream{ctx: streamCtx, started: make(chan struct{}), unblock: make(chan struct{})}
	s.mu.Lock()
	done := make(chan error, 1)
	go func() {
		done <- s.WatchPortForwardPolicy(&controlv1.WatchPortForwardPolicyRequest{PfInstanceId: "pf"}, stream)
	}()
	<-observed.observed
	cancel()
	s.epoch = "new"
	s.sequence = 11
	s.mu.Unlock()
	if err := <-done; status.Code(err) != codes.Unavailable {
		t.Fatalf("old watch error = %v", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.epoch != "new" || s.sequence != 11 || len(s.subscribers) != 0 {
		t.Fatalf("old watch mutated epoch=%q sequence=%d subscribers=%d", s.epoch, s.sequence, len(s.subscribers))
	}
}

func TestService_OwnerHistoryBoundedByLiveLeases(t *testing.T) {
	policy := &fakePolicySource{deploymentAllowed: true, blocked: make(map[string]bool)}
	s := newTestService(t, policy, time.Minute)
	ctx := authorityContext("epoch-1")
	for i := 0; i < 1000; i++ {
		owner := "owner-" + strconv.Itoa(i) + "@example.com"
		policy.setBlocked(owner, true)
		policy.setBlocked(owner, false)
	}
	s.mu.Lock()
	if len(s.owners) != 0 {
		s.mu.Unlock()
		t.Fatalf("owner history retained %d inactive entries", len(s.owners))
	}
	s.mu.Unlock()
	admitted, err := s.AdmitPortForward(ctx, admitRequest("pf", "request", "alice@example.com", "session"))
	if err != nil {
		t.Fatal(err)
	}
	policy.revoke("alice@example.com")
	s.mu.Lock()
	state, retained := s.owners["alice@example.com"]
	snapshotOwners := len(s.snapshotLocked().GetOwners())
	s.mu.Unlock()
	if !retained || state.generation <= admitted.GetLease().GetOwnerGeneration() || snapshotOwners != 0 {
		t.Fatalf("retained=%v state=%#v snapshotOwners=%d", retained, state, snapshotOwners)
	}
	_, err = s.ReleasePortForward(ctx, &controlv1.ReleasePortForwardRequest{PfInstanceId: "pf", AuthorityEpoch: "epoch-1", SessionId: "session", LeaseId: admitted.GetLease().GetLeaseId()})
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.owners) != 0 {
		t.Fatalf("owner history retained after final lease release: %d", len(s.owners))
	}
}

func TestService_UnblockAllowsNewGenerationAndKeepsOldRevoked(t *testing.T) {
	cfg := oidcconfig.Default()
	registry, access := blockableRegistry(t, cfg)
	policy := &registrySeatPolicy{RuntimePolicy: NewRuntimePolicy(nil, registry, cfg.SessionTTL)}
	s := newTestService(t, policy, time.Minute)
	ctx := authorityContext("epoch-1")
	oldAdmission, err := s.AdmitPortForward(ctx, admitRequest("pf", "old-request", "alice@example.com", "old-session"))
	if err != nil {
		t.Fatal(err)
	}
	cache := NewCache(time.Minute, time.Minute)
	now := time.Now()
	cache.now = func() time.Time { return now }
	_, _, _ = cache.Observe(policySnapshot("epoch-1", 1, true), now)
	_ = cache.CompleteReconcile(&controlv1.ReconcilePortForwardsResponse{AuthorityEpoch: "epoch-1", SnapshotSequence: 1, DeploymentAllowed: true}, now)
	s.mu.Lock()
	sub := &policySubscriber{events: make(chan *controlv1.WatchPortForwardPolicyResponse, 4), invalidated: make(chan struct{})}
	s.subscribers[sub] = struct{}{}
	s.mu.Unlock()
	access.set("alice@example.com")
	registry.NotifyBlockChange("alice@example.com", true)
	revoke := <-sub.events
	if _, applied, observeErr := cache.Observe(revoke, now); observeErr != nil || !applied {
		t.Fatalf("observe revoke applied=%v err=%v", applied, observeErr)
	}
	if err := cache.CheckNew(context.Background(), remotepf.NewOperationCheck{Operation: remotepf.NewOperationCreate, NormalizedOwner: "alice@example.com"}); err != remotepf.ErrPolicyDenied {
		t.Fatalf("Create while blocked = %v", err)
	}
	access.set()
	registry.NotifyBlockChange("alice@example.com", false)
	allow := <-sub.events
	if _, applied, observeErr := cache.Observe(allow, now); observeErr != nil || !applied {
		t.Fatalf("observe allow applied=%v err=%v", applied, observeErr)
	}
	if err := cache.CheckNew(context.Background(), remotepf.NewOperationCheck{Operation: remotepf.NewOperationCreate, NormalizedOwner: "alice@example.com"}); err != nil {
		t.Fatalf("Create after the unblock = %v", err)
	}
	if cache.ExistingAllowed(now, "alice@example.com", oldAdmission.GetLease().GetOwnerGeneration()) {
		t.Fatal("old admitted generation became allowed after the unblock")
	}
	newAdmission, err := s.AdmitPortForward(ctx, admitRequest("pf", "new-request", "alice@example.com", "new-session"))
	if err != nil || newAdmission.GetDecision() != controlv1.PortForwardPolicyDecision_PORT_FORWARD_POLICY_DECISION_ALLOW || newAdmission.GetLease().GetOwnerGeneration() <= allow.GetUpdate().GetOwnerGeneration() {
		t.Fatalf("new generation admission = %#v, %v", newAdmission, err)
	}
}

func TestService_ExpiredSameEpochLeaseCannotReviveAfterGenerationPrune(t *testing.T) {
	policy := &fakePolicySource{deploymentAllowed: true, blocked: make(map[string]bool)}
	s := newTestService(t, policy, time.Minute)
	now := time.Unix(8000, 0)
	s.now = func() time.Time { return now }
	ctx := authorityContext("epoch-1")
	old, err := s.AdmitPortForward(ctx, admitRequest("pf", "old-request", "alice@example.com", "old-session"))
	if err != nil {
		t.Fatal(err)
	}
	policy.revoke("alice@example.com")
	s.mu.Lock()
	revokeThreshold := s.owners["alice@example.com"].generation
	s.mu.Unlock()
	if revokeThreshold <= old.GetLease().GetOwnerGeneration() {
		t.Fatalf("revoke threshold=%d old generation=%d", revokeThreshold, old.GetLease().GetOwnerGeneration())
	}

	now = now.Add(2 * time.Minute)
	newAdmission, err := s.AdmitPortForward(ctx, admitRequest("pf", "new-request", "alice@example.com", "new-session"))
	if err != nil || newAdmission.GetDecision() != controlv1.PortForwardPolicyDecision_PORT_FORWARD_POLICY_DECISION_ALLOW {
		t.Fatalf("new admission after expiry = %#v, %v", newAdmission, err)
	}
	if newAdmission.GetLease().GetOwnerGeneration() <= revokeThreshold {
		t.Fatalf("new generation=%d did not advance past revoke threshold=%d", newAdmission.GetLease().GetOwnerGeneration(), revokeThreshold)
	}

	reconciled, err := s.ReconcilePortForwards(ctx, &controlv1.ReconcilePortForwardsRequest{
		PfInstanceId: "pf", ObservedAuthorityEpoch: "epoch-1",
		ActiveSessions: []*controlv1.ActivePortForward{{
			SessionId: "old-session", LeaseId: old.GetLease().GetLeaseId(),
			NormalizedOwner: "alice@example.com", OwnerGeneration: old.GetLease().GetOwnerGeneration(),
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	decision := reconciled.GetSessions()[0]
	if decision.GetDecision() != controlv1.PortForwardPolicyDecision_PORT_FORWARD_POLICY_DECISION_DENY || decision.GetReason() != controlv1.PortForwardPolicyReason_PORT_FORWARD_POLICY_REASON_LEASE_EXPIRED {
		t.Fatalf("expired same-epoch reconcile = %#v", decision)
	}

	cache := NewCache(time.Minute, 10*time.Minute)
	cache.now = func() time.Time { return now }
	_, _, _ = cache.Observe(policySnapshot("epoch-1", 1, true), now)
	_ = cache.CompleteReconcile(&controlv1.ReconcilePortForwardsResponse{AuthorityEpoch: "epoch-1", SnapshotSequence: 1, DeploymentAllowed: true}, now)
	_, _, _ = cache.Observe(&controlv1.WatchPortForwardPolicyResponse{
		AuthorityEpoch: "epoch-1", Sequence: 2,
		EventType: &controlv1.WatchPortForwardPolicyResponse_Update{Update: &controlv1.PortForwardPolicyUpdate{
			Type: controlv1.PortForwardPolicyUpdateType_PORT_FORWARD_POLICY_UPDATE_TYPE_OWNER_REVOKE, NormalizedOwner: "alice@example.com", OwnerGeneration: revokeThreshold,
		}},
	}, now)
	if err := cache.CheckNew(context.Background(), remotepf.NewOperationCheck{
		Operation: remotepf.NewOperationAdmittedCreate, NormalizedOwner: "alice@example.com",
		OwnerGeneration: newAdmission.GetLease().GetOwnerGeneration(), AuthorityEpoch: "epoch-1",
	}); err != nil {
		t.Fatalf("new admission disagreed with retained cache threshold: %v", err)
	}
}

func TestService_FreshLeaderAdvancesGenerationPastMigratedLease(t *testing.T) {
	for _, test := range []struct {
		name       string
		revoke     func(*fakePolicySource, string)
		wantReason controlv1.PortForwardPolicyReason
		unblock    bool
	}{
		{
			name: "inactive token revoke",
			revoke: func(policy *fakePolicySource, owner string) {
				policy.revoke(owner)
			},
			wantReason: controlv1.PortForwardPolicyReason_PORT_FORWARD_POLICY_REASON_OWNER_GENERATION,
		},
		{
			name: "explicit block",
			revoke: func(policy *fakePolicySource, owner string) {
				policy.setBlocked(owner, true)
			},
			wantReason: controlv1.PortForwardPolicyReason_PORT_FORWARD_POLICY_REASON_USER_BLOCKED,
			unblock:    true,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			const migratedGeneration = uint64(100)
			const owner = "alice@example.com"
			policy := &fakePolicySource{deploymentAllowed: true, blocked: make(map[string]bool)}
			s := newTestService(t, policy, time.Minute)
			ctx := authorityContext("new-epoch")
			migrated, err := s.ReconcilePortForwards(ctx, &controlv1.ReconcilePortForwardsRequest{
				PfInstanceId: "pf", ObservedAuthorityEpoch: "old-epoch",
				ActiveSessions: []*controlv1.ActivePortForward{{
					SessionId: "migrated", LeaseId: "old-lease", NormalizedOwner: owner, OwnerGeneration: migratedGeneration,
				}},
			})
			if err != nil || migrated.GetSessions()[0].GetDecision() != controlv1.PortForwardPolicyDecision_PORT_FORWARD_POLICY_DECISION_ALLOW {
				t.Fatalf("migration = %#v, %v", migrated, err)
			}
			s.mu.Lock()
			floor := s.nextGeneration
			s.mu.Unlock()
			if floor != migratedGeneration {
				t.Fatalf("fresh leader generation floor=%d want=%d", floor, migratedGeneration)
			}

			test.revoke(policy, owner)
			s.mu.Lock()
			cutoff := s.owners[owner].generation
			s.mu.Unlock()
			if cutoff <= migratedGeneration {
				t.Fatalf("revoke cutoff=%d did not exceed migrated generation=%d", cutoff, migratedGeneration)
			}
			decisionResponse, err := s.ReconcilePortForwards(ctx, &controlv1.ReconcilePortForwardsRequest{
				PfInstanceId: "pf", ObservedAuthorityEpoch: "new-epoch",
				ActiveSessions: []*controlv1.ActivePortForward{{
					SessionId: "migrated", LeaseId: migrated.GetSessions()[0].GetLeaseId(), NormalizedOwner: owner, OwnerGeneration: migratedGeneration,
				}},
			})
			if err != nil {
				t.Fatal(err)
			}
			decision := decisionResponse.GetSessions()[0]
			if decision.GetDecision() != controlv1.PortForwardPolicyDecision_PORT_FORWARD_POLICY_DECISION_DENY || decision.GetReason() != test.wantReason {
				t.Fatalf("post-revoke migrated decision = %#v", decision)
			}
			if test.unblock {
				policy.setBlocked(owner, false)
			}
			admitted, err := s.AdmitPortForward(ctx, admitRequest("pf", "new-request", owner, "new-session"))
			if err != nil || admitted.GetDecision() != controlv1.PortForwardPolicyDecision_PORT_FORWARD_POLICY_DECISION_ALLOW {
				t.Fatalf("subsequent admission = %#v, %v", admitted, err)
			}
			if admitted.GetLease().GetOwnerGeneration() <= cutoff {
				t.Fatalf("subsequent generation=%d cutoff=%d", admitted.GetLease().GetOwnerGeneration(), cutoff)
			}
		})
	}
}

func TestService_GenerationExhaustionFailsClosedWithoutWrap(t *testing.T) {
	policy := &fakePolicySource{deploymentAllowed: true, blocked: make(map[string]bool)}
	s := newTestService(t, policy, time.Minute)
	ctx := authorityContext("new-epoch")
	reconciled, err := s.ReconcilePortForwards(ctx, &controlv1.ReconcilePortForwardsRequest{
		PfInstanceId: "pf", ObservedAuthorityEpoch: "old-epoch",
		ActiveSessions: []*controlv1.ActivePortForward{{SessionId: "max", LeaseId: "old", NormalizedOwner: "alice@example.com", OwnerGeneration: math.MaxUint64}},
	})
	if err != nil {
		t.Fatal(err)
	}
	decision := reconciled.GetSessions()[0]
	if decision.GetDecision() != controlv1.PortForwardPolicyDecision_PORT_FORWARD_POLICY_DECISION_DENY || decision.GetReason() != controlv1.PortForwardPolicyReason_PORT_FORWARD_POLICY_REASON_OWNER_GENERATION {
		t.Fatalf("MaxUint64 migration = %#v", decision)
	}
	s.mu.Lock()
	s.nextGeneration = math.MaxUint64 - 1
	s.mu.Unlock()
	admitted, err := s.AdmitPortForward(ctx, admitRequest("pf", "request", "bob@example.com", "session"))
	if err != nil || admitted.GetDecision() != controlv1.PortForwardPolicyDecision_PORT_FORWARD_POLICY_DECISION_DENY || admitted.GetReason() != controlv1.PortForwardPolicyReason_PORT_FORWARD_POLICY_REASON_OWNER_GENERATION {
		t.Fatalf("exhausted admission = %#v, %v", admitted, err)
	}
	policy.revoke("bob@example.com")
	policy.revoke("bob@example.com")
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.nextGeneration != math.MaxUint64 {
		t.Fatalf("generation wrapped after terminal cutoff: %d", s.nextGeneration)
	}
}

func TestService_EpochMigrationFenceRejectsLateBatchesAndKeepsExactRetries(t *testing.T) {
	for _, test := range []struct {
		name     string
		security func(*fakePolicySource)
	}{
		{name: "owner revoke", security: func(policy *fakePolicySource) { policy.revoke("alice@example.com") }},
		{name: "deployment deny", security: func(policy *fakePolicySource) {
			policy.setDeployment(false)
			policy.setDeployment(true)
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			policy := &fakePolicySource{deploymentAllowed: true, blocked: make(map[string]bool)}
			s := newTestService(t, policy, time.Minute)
			currentCtx := authorityContext("new-epoch")
			first := &controlv1.ActivePortForward{SessionId: "first", LeaseId: "old-first", NormalizedOwner: "bob@example.com", OwnerGeneration: 1}
			firstResponse, err := s.ReconcilePortForwards(currentCtx, &controlv1.ReconcilePortForwardsRequest{
				PfInstanceId: "pf", ObservedAuthorityEpoch: "old-epoch", ActiveSessions: []*controlv1.ActivePortForward{first},
			})
			if err != nil || firstResponse.GetSessions()[0].GetDecision() != controlv1.PortForwardPolicyDecision_PORT_FORWARD_POLICY_DECISION_ALLOW {
				t.Fatalf("first migration batch = %#v, %v", firstResponse, err)
			}
			firstLease := firstResponse.GetSessions()[0].GetLeaseId()
			test.security(policy)

			late := &controlv1.ActivePortForward{SessionId: "late", LeaseId: "old-late", NormalizedOwner: "alice@example.com", OwnerGeneration: 100}
			lateResponse, err := s.ReconcilePortForwards(currentCtx, &controlv1.ReconcilePortForwardsRequest{
				PfInstanceId: "pf", ObservedAuthorityEpoch: "old-epoch", ActiveSessions: []*controlv1.ActivePortForward{late},
			})
			if err != nil {
				t.Fatal(err)
			}
			lateDecision := lateResponse.GetSessions()[0]
			if lateDecision.GetDecision() != controlv1.PortForwardPolicyDecision_PORT_FORWARD_POLICY_DECISION_DENY || lateDecision.GetReason() != controlv1.PortForwardPolicyReason_PORT_FORWARD_POLICY_REASON_AUTHORITY_EPOCH {
				t.Fatalf("late old-epoch batch = %#v", lateDecision)
			}

			retryResponse, err := s.ReconcilePortForwards(currentCtx, &controlv1.ReconcilePortForwardsRequest{
				PfInstanceId: "pf", ObservedAuthorityEpoch: "old-epoch", ActiveSessions: []*controlv1.ActivePortForward{first},
			})
			if err != nil {
				t.Fatal(err)
			}
			retry := retryResponse.GetSessions()[0]
			if retry.GetDecision() != controlv1.PortForwardPolicyDecision_PORT_FORWARD_POLICY_DECISION_ALLOW || retry.GetLeaseId() != firstLease {
				t.Fatalf("exact partial retry = %#v want lease %q", retry, firstLease)
			}

			nextResponse, err := s.ReconcilePortForwards(authorityContext("next-epoch"), &controlv1.ReconcilePortForwardsRequest{
				PfInstanceId: "pf", ObservedAuthorityEpoch: "new-epoch", ActiveSessions: []*controlv1.ActivePortForward{late},
			})
			if err != nil || nextResponse.GetSessions()[0].GetDecision() != controlv1.PortForwardPolicyDecision_PORT_FORWARD_POLICY_DECISION_ALLOW {
				t.Fatalf("next-epoch fence reset = %#v, %v", nextResponse, err)
			}
		})
	}
}

func TestService_PreEpochSecurityFenceRejectsInitialMigration(t *testing.T) {
	for _, test := range []struct {
		name             string
		initiallyAllowed bool
		security         func(*fakePolicySource)
	}{
		{
			name:             "owner revoke",
			initiallyAllowed: true,
			security:         func(policy *fakePolicySource) { policy.revoke("alice@example.com") },
		},
		{
			name:             "deployment deny then allow",
			initiallyAllowed: true,
			security: func(policy *fakePolicySource) {
				policy.setDeployment(false)
				policy.setDeployment(true)
			},
		},
		{
			name:             "initial deployment deny then allow",
			initiallyAllowed: false,
			security:         func(policy *fakePolicySource) { policy.setDeployment(true) },
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			policy := &fakePolicySource{deploymentAllowed: test.initiallyAllowed, blocked: make(map[string]bool)}
			s := newTestService(t, policy, time.Minute)
			test.security(policy)

			response, err := s.ReconcilePortForwards(authorityContext("first-epoch"), &controlv1.ReconcilePortForwardsRequest{
				PfInstanceId: "pf", ObservedAuthorityEpoch: "old-epoch",
				ActiveSessions: []*controlv1.ActivePortForward{{
					SessionId: "old-session", LeaseId: "old-lease",
					NormalizedOwner: "alice@example.com", OwnerGeneration: 100,
				}},
			})
			if err != nil {
				t.Fatal(err)
			}
			decision := response.GetSessions()[0]
			if decision.GetDecision() != controlv1.PortForwardPolicyDecision_PORT_FORWARD_POLICY_DECISION_DENY || decision.GetReason() != controlv1.PortForwardPolicyReason_PORT_FORWARD_POLICY_REASON_AUTHORITY_EPOCH {
				t.Fatalf("initial migration after pre-epoch security event = %#v", decision)
			}
		})
	}

	t.Run("clean initial migration remains allowed", func(t *testing.T) {
		policy := &fakePolicySource{deploymentAllowed: true, blocked: make(map[string]bool)}
		s := newTestService(t, policy, time.Minute)
		response, err := s.ReconcilePortForwards(authorityContext("first-epoch"), &controlv1.ReconcilePortForwardsRequest{
			PfInstanceId: "pf", ObservedAuthorityEpoch: "old-epoch",
			ActiveSessions: []*controlv1.ActivePortForward{{
				SessionId: "old-session", LeaseId: "old-lease",
				NormalizedOwner: "alice@example.com", OwnerGeneration: 100,
			}},
		})
		if err != nil || response.GetSessions()[0].GetDecision() != controlv1.PortForwardPolicyDecision_PORT_FORWARD_POLICY_DECISION_ALLOW {
			t.Fatalf("clean initial migration = %#v, %v", response, err)
		}
	})
}

func TestService_ReacquiredTenurePreservesPreRPCSecurityFence(t *testing.T) {
	for _, test := range []struct {
		name     string
		security func(*fakePolicySource)
	}{
		{name: "owner revoke", security: func(policy *fakePolicySource) { policy.revoke("alice@example.com") }},
		{name: "deployment deny then allow", security: func(policy *fakePolicySource) {
			policy.setDeployment(false)
			policy.setDeployment(true)
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			policy := &fakePolicySource{deploymentAllowed: true, blocked: make(map[string]bool)}
			s := newTestService(t, policy, time.Minute)
			epochOneCtx, loseEpochOne := context.WithCancel(context.Background())
			if _, err := s.ReconcilePortForwards(authorityTenureContext("epoch-one", epochOneCtx), &controlv1.ReconcilePortForwardsRequest{
				PfInstanceId: "pf", ObservedAuthorityEpoch: "epoch-one",
			}); err != nil {
				t.Fatal(err)
			}

			loseEpochOne()
			test.security(policy)
			epochThreeCtx, loseEpochThree := context.WithCancel(context.Background())
			defer loseEpochThree()
			response, err := s.ReconcilePortForwards(authorityTenureContext("epoch-three", epochThreeCtx), &controlv1.ReconcilePortForwardsRequest{
				PfInstanceId: "pf", ObservedAuthorityEpoch: "epoch-two",
				ActiveSessions: []*controlv1.ActivePortForward{{
					SessionId: "old-session", LeaseId: "old-lease",
					NormalizedOwner: "alice@example.com", OwnerGeneration: 100,
				}},
			})
			if err != nil {
				t.Fatal(err)
			}
			decision := response.GetSessions()[0]
			if decision.GetDecision() != controlv1.PortForwardPolicyDecision_PORT_FORWARD_POLICY_DECISION_DENY || decision.GetReason() != controlv1.PortForwardPolicyReason_PORT_FORWARD_POLICY_REASON_AUTHORITY_EPOCH {
				t.Fatalf("reacquired-tenure migration after pre-RPC security event = %#v", decision)
			}
		})
	}
}

// A block or a freed seat is in the policy document, so the next leader checks
// it for itself: the running port-forwards of everybody else go on over a change
// of the leader, whenever in the old one's tenure it came.
func TestService_ABlockOrAFreedSeatLeavesTheOthersOverALeaderChange(t *testing.T) {
	for name, act := range map[string]func(*fakePolicySource){
		"a block":      func(p *fakePolicySource) { p.setBlocked("alice@example.com", true) },
		"a freed seat": func(p *fakePolicySource) { p.freeSeat("alice@example.com") },
		"a block lifted meanwhile": func(p *fakePolicySource) {
			p.setBlocked("alice@example.com", true)
			p.setBlocked("alice@example.com", false)
		},
		"a block known at admission": func(p *fakePolicySource) { p.mu.Lock(); p.blocked["alice@example.com"] = true; p.mu.Unlock() },
	} {
		for _, when := range []string{"before the first tenure", "during the tenure", "after losing it"} {
			t.Run(name+", "+when, func(t *testing.T) {
				policy := &fakePolicySource{deploymentAllowed: true, blocked: make(map[string]bool)}
				s := newTestService(t, policy, time.Minute)
				firstCtx, loseFirst := context.WithCancel(context.Background())
				defer loseFirst()
				if when == "before the first tenure" {
					act(policy)
				} else {
					first := authorityTenureContext("first", firstCtx)
					if _, err := s.ReconcilePortForwards(first, &controlv1.ReconcilePortForwardsRequest{PfInstanceId: "pf", ObservedAuthorityEpoch: "first"}); err != nil {
						t.Fatal(err)
					}
					if when == "after losing it" {
						loseFirst()
					}
					act(policy)
					if when == "during the tenure" {
						if _, err := s.AdmitPortForward(first, admitRequest("pf", "request", "alice@example.com", "refused")); err != nil {
							t.Fatal(err)
						}
						loseFirst()
					}
				}
				response, err := s.ReconcilePortForwards(authorityContext("second"), &controlv1.ReconcilePortForwardsRequest{
					PfInstanceId: "pf", ObservedAuthorityEpoch: "first",
					ActiveSessions: []*controlv1.ActivePortForward{
						{SessionId: "alices", LeaseId: "old-1", NormalizedOwner: "alice@example.com", OwnerGeneration: 100},
						{SessionId: "bobs", LeaseId: "old-2", NormalizedOwner: "bob@example.com", OwnerGeneration: 101},
					},
				})
				if err != nil {
					t.Fatal(err)
				}
				alice, bob := response.GetSessions()[0], response.GetSessions()[1]
				if bob.GetDecision() != controlv1.PortForwardPolicyDecision_PORT_FORWARD_POLICY_DECISION_ALLOW {
					t.Errorf("bob's port-forward was cut: %v", bob)
				}
				if policy.OwnerBlocked("alice@example.com") && alice.GetReason() != controlv1.PortForwardPolicyReason_PORT_FORWARD_POLICY_REASON_USER_BLOCKED {
					t.Errorf("alice, blocked: %v", alice)
				}
			})
		}
	}
}

// A block and its unblock may collapse into one signal, so that no callback
// comes: what an admission read of the block must not outlive it.
func TestService_ABlockSeenOnlyByAnAdmissionEndsWithIt(t *testing.T) {
	policy := &fakePolicySource{deploymentAllowed: true, blocked: make(map[string]bool)}
	s := newTestService(t, policy, time.Minute)
	ctx := authorityContext("epoch-1")
	admit := func(session string) controlv1.PortForwardPolicyDecision {
		t.Helper()
		response, err := s.AdmitPortForward(ctx, admitRequest("pf", "request-"+session, "alice@example.com", session))
		if err != nil {
			t.Fatal(err)
		}
		return response.GetDecision()
	}
	quietly := func(blocked bool) {
		policy.mu.Lock()
		policy.blocked["alice@example.com"] = blocked
		policy.mu.Unlock()
	}
	allow, deny := controlv1.PortForwardPolicyDecision_PORT_FORWARD_POLICY_DECISION_ALLOW, controlv1.PortForwardPolicyDecision_PORT_FORWARD_POLICY_DECISION_DENY
	if got := admit("first"); got != allow { // its lease keeps her state here
		t.Fatal(got)
	}
	quietly(true)
	if got := admit("while-blocked"); got != deny {
		t.Fatal(got)
	}
	quietly(false)
	if got := admit("after"); got != allow {
		t.Fatalf("after the unblock: %v", got)
	}
}

func TestService_AFreedSeatEndsTheOwnersLeases(t *testing.T) {
	policy := &fakePolicySource{deploymentAllowed: true, blocked: make(map[string]bool)}
	s := newTestService(t, policy, time.Minute)
	ctx := authorityContext("epoch-1")
	touch := func(owner string) *controlv1.PortForwardLeaseStatus {
		admitted, err := s.AdmitPortForward(ctx, admitRequest("pf", "request-"+owner, owner, "session-"+owner))
		if err != nil {
			t.Fatal(err)
		}
		policy.freeSeat("alice@example.com")
		touched, err := s.TouchPortForwards(ctx, &controlv1.TouchPortForwardsRequest{
			PfInstanceId: "pf", AuthorityEpoch: "epoch-1",
			Leases: []*controlv1.PortForwardLeaseTouch{{
				SessionId: "session-" + owner, LeaseId: admitted.GetLease().GetLeaseId(), OwnerGeneration: admitted.GetLease().GetOwnerGeneration(),
			}},
		})
		if err != nil {
			t.Fatal(err)
		}
		return touched.GetLeases()[0]
	}
	if got := touch("alice@example.com"); got.GetReason() != controlv1.PortForwardPolicyReason_PORT_FORWARD_POLICY_REASON_OWNER_GENERATION {
		t.Errorf("alice's lease after her seat was freed: %v", got)
	}
	if got := touch("bob@example.com"); got.GetDecision() != controlv1.PortForwardPolicyDecision_PORT_FORWARD_POLICY_DECISION_ALLOW {
		t.Errorf("bob's lease: %v", got)
	}
}

func TestService_BlockedDeploymentPublishesOrderedBoundedFeed(t *testing.T) {
	policy := &fakePolicySource{deploymentAllowed: true, blocked: make(map[string]bool)}
	s := newTestService(t, policy, time.Minute)
	s.mu.Lock()
	s.syncEpochLocked(epochValue{id: "epoch-1", ctx: context.Background()})
	sub := &policySubscriber{events: make(chan *controlv1.WatchPortForwardPolicyResponse, 1), invalidated: make(chan struct{})}
	s.subscribers[sub] = struct{}{}
	s.mu.Unlock()
	policy.setDeployment(false)
	event := <-sub.events
	if event.GetSequence() != 2 || event.GetUpdate().GetType() != controlv1.PortForwardPolicyUpdateType_PORT_FORWARD_POLICY_UPDATE_TYPE_DEPLOYMENT_DENY {
		t.Fatalf("deployment event = %#v", event)
	}
	policy.setDeployment(true)
	policy.setDeployment(false)
	s.mu.Lock()
	_, stillSubscribed := s.subscribers[sub]
	s.mu.Unlock()
	if stillSubscribed {
		t.Fatal("bounded subscriber must be evicted after queue overflow")
	}
}

type blockedPolicyStream struct {
	ctx       context.Context
	started   chan struct{}
	unblock   chan struct{}
	startOnce sync.Once
}

func (s *blockedPolicyStream) Send(*controlv1.WatchPortForwardPolicyResponse) error {
	s.startOnce.Do(func() { close(s.started) })
	<-s.unblock
	return nil
}

func (s *blockedPolicyStream) SetHeader(metadata.MD) error  { return nil }
func (s *blockedPolicyStream) SendHeader(metadata.MD) error { return nil }
func (s *blockedPolicyStream) SetTrailer(metadata.MD)       {}
func (s *blockedPolicyStream) Context() context.Context     { return s.ctx }
func (s *blockedPolicyStream) SendMsg(any) error            { return nil }
func (s *blockedPolicyStream) RecvMsg(any) error            { return nil }

func TestService_BlockedFeedSendReturnsOnQueueOverflow(t *testing.T) {
	policy := &fakePolicySource{deploymentAllowed: true, blocked: make(map[string]bool)}
	s := newTestService(t, policy, time.Minute)
	s.queueCapacity = 1
	stream := &blockedPolicyStream{ctx: authorityContext("epoch-1"), started: make(chan struct{}), unblock: make(chan struct{})}
	done := make(chan error, 1)
	go func() {
		done <- s.WatchPortForwardPolicy(&controlv1.WatchPortForwardPolicyRequest{PfInstanceId: "pf"}, stream)
	}()
	select {
	case <-stream.started:
	case <-time.After(time.Second):
		t.Fatal("snapshot send did not start")
	}
	policy.setDeployment(false)
	policy.setDeployment(true)
	select {
	case err := <-done:
		if status.Code(err) != codes.Unavailable {
			t.Fatalf("feed error = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("blocked Send kept feed handler alive after overflow")
	}
	close(stream.unblock)
}
