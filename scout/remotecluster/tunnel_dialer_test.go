// tunnel_dialer_test.go pins how the gateway dialer resolver admits tunnels:
// only through the bound access-credential cache (an unbound dialer refuses),
// atomically with the tunnel's registration, a refusal kept recognizable as
// ErrTunnelCredentialInvalidated, capacity bounded and released, and a routine
// renewal keeping a cluster's tunnels while any other invalidation closes them
// all. Which versions the cache admits is tested in
// registry (access_cache_routine_test.go, access_cache_test.go).
package remotecluster

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"vortilis.com/vorpilot/internal/enterprise/agentconfig"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
	"vortilis.com/vorpilot/internal/enterprise/registry"
	"vortilis.com/vorpilot/internal/kubernetes"
)

func testGatewayDialerResolver(t *testing.T, maximum int) *GatewayDialerResolver {
	t.Helper()
	cfg := *agentconfig.DefaultAgentEnrollmentConfig()
	cfg.TunnelEnabled = true
	cfg.TunnelAddress = "gateway.test:50055"
	cfg.TunnelServerName = "gateway.test"
	cfg.TunnelMaxConnections = maximum
	resolver, err := NewGatewayDialerResolver(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = resolver.Close() })
	// Tests of dialing itself admit every tunnel; admission has its own tests.
	resolver.Bind(allowAllTunnelAuthorizer{})
	return resolver
}

type allowAllTunnelAuthorizer struct{}

func (allowAllTunnelAuthorizer) AuthorizeTunnel(_ string, version registry.AccessCredentialVersion, generation uint64) (registry.AccessCredentialVersion, uint64, error) {
	return version, generation, nil
}

func testAccessSnapshot(revision uint64) registry.CachedAccessCredential {
	return registry.CachedAccessCredential{
		RegistrationUID: "uid-1", AuthorizationGeneration: revision,
		Credential: &controlv1.AgentAccessCredential{
			ClusterId: "rc-one", RouteHost: "route.test", ApiHost: "kubernetes.default.svc", ApiPort: 6443,
			AccessRevision: revision, IdentityRevision: 2, LifecycleGeneration: 3,
		},
	}
}

// fakeTunnelAuthorizer admits the listed (cluster, generation) pairs and
// records whether the dialer's lock was held during each call.
type fakeTunnelAuthorizer struct {
	mu          sync.Mutex
	allowed     map[string]uint64
	resolver    *GatewayDialerResolver
	calls       int
	unlockedSaw bool
}

func (a *fakeTunnelAuthorizer) allow(clusterID string, generation uint64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.allowed[clusterID] = generation
}

func (a *fakeTunnelAuthorizer) AuthorizeTunnel(clusterID string, version registry.AccessCredentialVersion, generation uint64) (registry.AccessCredentialVersion, uint64, error) {
	if a.resolver.mu.TryLock() {
		a.resolver.mu.Unlock()
		a.unlockedSaw = true
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.calls++
	if allowed, ok := a.allowed[clusterID]; ok && allowed == generation {
		return version, generation, nil
	}
	return registry.AccessCredentialVersion{}, 0, registry.ErrAccessCredentialUnavailable
}

func boundGatewayDialerResolver(t *testing.T, maximum int) (*GatewayDialerResolver, *fakeTunnelAuthorizer) {
	t.Helper()
	resolver := testGatewayDialerResolver(t, maximum)
	authorizer := &fakeTunnelAuthorizer{allowed: make(map[string]uint64), resolver: resolver}
	resolver.Bind(authorizer)
	return resolver, authorizer
}

func TestGatewayDialerResolver_UnboundRefusesAndTargetIsChecked(t *testing.T) {
	resolver := testGatewayDialerResolver(t, 2)
	resolver.Bind(nil)
	snapshot := testAccessSnapshot(4)
	dialer, err := resolver.ResolveDialer(context.Background(), snapshot, kubernetes.RemoteRestConfigProfileRequest)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = resolver.beginAuthorization("rc-one", snapshot.Version(), snapshot.AuthorizationGeneration); !errors.Is(err, ErrTunnelCredentialInvalidated) {
		t.Fatalf("an unbound dialer admitted a tunnel: %v", err)
	}
	if _, err = dialer.DialContext(context.Background(), "udp", "route.test:6443"); err == nil {
		t.Fatal("mismatched network was accepted")
	}
	if _, err = dialer.DialContext(context.Background(), "tcp", "kubernetes.default.svc:6443"); err == nil {
		t.Fatal("unrouted Kubernetes API host was accepted as the tunnel target")
	}
	unauthorized := snapshot
	unauthorized.AuthorizationGeneration = 0
	if _, err = resolver.ResolveDialer(context.Background(), unauthorized, kubernetes.RemoteRestConfigProfileRequest); !errors.Is(err, ErrTunnelCredentialInvalidated) {
		t.Fatalf("a snapshot without a local authorization: %v", err)
	}
	if _, err = resolver.ResolveDialer(context.Background(), snapshot, kubernetes.RemoteRestConfigProfile(99)); err == nil {
		t.Fatal("an unknown profile was accepted")
	}
}

func TestGatewayDialerResolver_AdmissionIsTheCacheUnderTheDialerLock(t *testing.T) {
	resolver, authorizer := boundGatewayDialerResolver(t, 2)
	snapshot := testAccessSnapshot(4)
	if _, _, err := resolver.beginAuthorization("rc-one", snapshot.Version(), snapshot.AuthorizationGeneration); !errors.Is(err, ErrTunnelCredentialInvalidated) || !errors.Is(err, registry.ErrAccessCredentialUnavailable) {
		t.Fatalf("a refusal must stay ErrTunnelCredentialInvalidated and keep its cause: %v", err)
	}
	authorizer.allow("rc-one", snapshot.AuthorizationGeneration)
	ctx, finish, err := resolver.beginAuthorization("rc-one", snapshot.Version(), snapshot.AuthorizationGeneration)
	if err != nil {
		t.Fatal(err)
	}
	defer finish()
	if authorizer.unlockedSaw || authorizer.calls != 2 {
		t.Fatalf("the cache was asked outside the dialer lock (unlocked=%v, calls=%d)", authorizer.unlockedSaw, authorizer.calls)
	}
	// Registered in the same critical section: a revocation right after the
	// admission finds the tunnel and closes it.
	resolver.Invalidate(registry.AccessCredentialInvalidation{ClusterID: "rc-one", Reason: "credential-tombstone"})
	select {
	case <-ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("a tunnel admitted before a revocation survived it")
	}
}

func TestGatewayDialerResolver_CapacityIsBoundedAndReleased(t *testing.T) {
	resolver, authorizer := boundGatewayDialerResolver(t, 1)
	authorizer.allow("rc-one", 4)
	authorizer.allow("rc-two", 1)
	first := testAccessSnapshot(4)
	_, finish, err := resolver.beginAuthorization("rc-one", first.Version(), 4)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = resolver.beginAuthorization("rc-two", first.Version(), 1); !errors.Is(err, ErrTunnelConnectionLimit) {
		t.Fatalf("capacity error = %v", err)
	}
	finish()
	_, nextFinish, err := resolver.beginAuthorization("rc-two", first.Version(), 1)
	if err != nil {
		t.Fatalf("capacity not released: %v", err)
	}
	nextFinish()
}

func TestGatewayDialerResolver_RoutineRenewalKeepsTunnelsAnyOtherInvalidationClosesTheCluster(t *testing.T) {
	resolver, authorizer := boundGatewayDialerResolver(t, 3)
	authorizer.allow("rc-one", 4)
	authorizer.allow("rc-two", 7)
	first := testAccessSnapshot(4)
	oldCtx, finishOld, err := resolver.beginAuthorization("rc-one", first.Version(), 4)
	if err != nil {
		t.Fatal(err)
	}
	defer finishOld()
	otherCtx, finishOther, err := resolver.beginAuthorization("rc-two", first.Version(), 7)
	if err != nil {
		t.Fatal(err)
	}
	defer finishOther()

	resolver.Invalidate(registry.AccessCredentialInvalidation{
		ClusterID: "rc-one", Previous: first.Version(), AuthorizationGeneration: 4, Reason: "credential-updated", RoutineRenewal: true,
	})
	if oldCtx.Err() != nil {
		t.Fatalf("routine renewal canceled an established tunnel: %v", oldCtx.Err())
	}
	newCtx, finishNew, err := resolver.beginAuthorization("rc-one", first.Version(), 4)
	if err != nil {
		t.Fatalf("a client of the routine predecessor could not dial: %v", err)
	}
	defer finishNew()

	resolver.Invalidate(registry.AccessCredentialInvalidation{
		ClusterID: "rc-one", Previous: first.Version(), AuthorizationGeneration: 4, Reason: "api-unauthorized",
	})
	if oldCtx.Err() == nil || newCtx.Err() == nil {
		t.Fatalf("a hard cut must close every tunnel of the cluster: old=%v new=%v", oldCtx.Err(), newCtx.Err())
	}
	if otherCtx.Err() != nil {
		t.Fatal("a hard cut of one cluster closed another cluster's tunnel")
	}
}
