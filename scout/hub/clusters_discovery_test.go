// clusters_discovery_test.go covers clusterHooks as the core's DiscoveryHook:
// the restrictions (unknown key, non-admin rc-*, rc-* before readiness, not
// running), kubeconfig members handed back to the core's cache path, and the
// agent stream following the member's phase — PENDING→ACTIVE snapshot in the
// same stream, ACTIVE→REVOKED empty snapshot with the stream alive, REMOVED →
// NotFound, end of the epoch → Unavailable — plus a -race test of concurrent
// streams against a revocation, and the visibility policy: not loaded →
// Unavailable, hidden context → NotFound, and open streams of both providers
// closed with that answer when a policy change hides their cluster.
package hub

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/clusteraccess"
	"vortilis.com/vorpilot/internal/enterprise/catalog"
	"vortilis.com/vorpilot/internal/enterprise/oidc"
	"vortilis.com/vorpilot/internal/identity"
	"vortilis.com/vorpilot/internal/service"
)

const (
	phaseActive  = pbv1.ClusterPhase_CLUSTER_PHASE_ACTIVE
	phasePending = pbv1.ClusterPhase_CLUSTER_PHASE_PENDING
	phaseRevoked = pbv1.ClusterPhase_CLUSTER_PHASE_REVOKED
	phaseError   = pbv1.ClusterPhase_CLUSTER_PHASE_ERROR
)

func TestDiscoveryHook_Restrictions(t *testing.T) {
	h := newDiscoveryHarness(t, discoveryHarnessOptions{agentPhase: phaseActive})
	tests := []struct {
		name   string
		ctx    context.Context
		id     string
		member bool // a catalog member: the populator fills it regardless of the viewer
	}{
		{"unknown kubeconfig-like id", adminContext(context.Background()), "ctx-unknown", false},
		{"unknown rc-* after readiness", adminContext(context.Background()), catalogTestAgentKey2, false},
		{"agent member for a non-admin", context.Background(), catalogTestAgentKey, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			run := startDiscoveryWatch(t, h.svc, tc.ctx, tc.id)
			assert.Equal(t, codes.NotFound, status.Code(run.awaitEnd(t)))
			if !tc.member {
				assert.False(t, h.caches.has(tc.id), "an unknown id never gets a cache")
			}
		})
	}

	run := startDiscoveryWatch(t, h.svc, context.Background(), "ctx-a")
	assert.Equal(t, "ctx-a", run.nextData(t).GetClusterId(), "a kubeconfig member keeps the core's cache path")
}

func TestDiscoveryHook_NotRunningOrNotReadyIsUnavailable(t *testing.T) {
	notRunning := newDiscoveryHarness(t, discoveryHarnessOptions{agentPhase: phaseActive, skipRun: true})
	run := startDiscoveryWatch(t, notRunning.svc, adminContext(context.Background()), catalogTestAgentKey)
	assert.Equal(t, codes.Unavailable, status.Code(run.awaitEnd(t)))

	notReady := newDiscoveryHarness(t, discoveryHarnessOptions{
		agentPhase: phaseActive, agentHoldReady: true, readyTimeout: 20 * time.Millisecond,
	})
	run = startDiscoveryWatch(t, notReady.svc, adminContext(context.Background()), catalogTestAgentKey)
	assert.Equal(t, codes.Unavailable, status.Code(run.awaitEnd(t)), "rc-* before the registry snapshot")
	run = startDiscoveryWatch(t, notReady.svc, context.Background(), catalogTestAgentKey)
	assert.Equal(t, codes.NotFound, status.Code(run.awaitEnd(t)), "a non-admin never depends on the registry")
}

// TestDiscoveryHook_PolicyNotLoadedAndHiddenContext: until the
// visibility policy loads, a non-admin's discovery watch of a kubeconfig
// context is Unavailable (an admin is served); once it loads, a context the
// policy hides is NotFound like an unknown key, and shown ones keep the cache.
func TestDiscoveryHook_PolicyNotLoadedAndHiddenContext(t *testing.T) {
	h := newDiscoveryHarness(t, discoveryHarnessOptions{agentPhase: phaseActive, readyTimeout: 20 * time.Millisecond})
	h.usePolicy(nil)
	dev, ops := catalogIdentityContext("dev"), catalogIdentityContext("ops")

	run := startDiscoveryWatch(t, h.svc, dev, "ctx-a")
	assert.Equal(t, codes.Unavailable, status.Code(run.awaitEnd(t)), "not loaded: direct key")
	run = startDiscoveryWatch(t, h.svc, dev, catalogTestAgentKey)
	assert.Equal(t, codes.Unavailable, status.Code(run.awaitEnd(t)), "not loaded: agent key")
	run = startDiscoveryWatch(t, h.svc, catalogIdentityContext("scout-admins"), "ctx-a")
	assert.Equal(t, "ctx-a", run.nextData(t).GetClusterId(), "an admin does not wait for the policy")

	h.catalog.SetPolicy(catalogPolicySnapshot(t, catalogGroupsEntry("ctx-a", "direct", "ops")))
	run = startDiscoveryWatch(t, h.svc, dev, "ctx-a")
	assert.Equal(t, codes.NotFound, status.Code(run.awaitEnd(t)), "a hidden context answers like an unknown key")
	run = startDiscoveryWatch(t, h.svc, ops, "ctx-a")
	assert.Equal(t, "ctx-a", run.nextData(t).GetClusterId())
}

// TestDiscoveryHook_PendingStreamGetsSnapshotAfterActivation: a stream opened
// in PENDING gets an empty snapshot and heartbeats without any fill or cache,
// then the real snapshot in the SAME stream after PENDING→ACTIVE.
func TestDiscoveryHook_PendingStreamGetsSnapshotAfterActivation(t *testing.T) {
	h := newDiscoveryHarness(t, discoveryHarnessOptions{agentPhase: phasePending})
	run := startDiscoveryWatch(t, h.svc, adminContext(context.Background()), catalogTestAgentKey)

	empty := run.nextData(t)
	assert.Equal(t, catalogTestAgentKey, empty.GetClusterId())
	assert.Empty(t, empty.GetResources())
	run.expectHeartbeats(t, 3)
	assert.Zero(t, h.caches.fetchCount(catalogTestAgentKey), "no fill for a PENDING member")
	assert.False(t, h.caches.has(catalogTestAgentKey), "no cache for a PENDING member")

	h.setAgentPhase(t, phaseActive)
	snapshot := run.nextWithResources(t, true)
	assert.Equal(t, int32(2), snapshot.GetResourceCount())

	info, err := h.catalog.Get(adminContext(context.Background()), catalogTestVisibility(adminContext(context.Background())), catalogTestAgentKey)
	require.NoError(t, err)
	assert.Equal(t, pbv1.ClusterStatus_CLUSTER_STATUS_UNKNOWN, info.GetStatus(), "discovery does not change the status")
}

// TestDiscoveryHook_ActiveToRevokedKeepsStreamAlive: the open stream gets an
// empty snapshot, stays open with heartbeats, and the cache is removed.
func TestDiscoveryHook_ActiveToRevokedKeepsStreamAlive(t *testing.T) {
	for _, phase := range []pbv1.ClusterPhase{phaseRevoked, phaseError} {
		t.Run(phase.String(), func(t *testing.T) {
			h := newDiscoveryHarness(t, discoveryHarnessOptions{agentPhase: phaseActive})
			run := startDiscoveryWatch(t, h.svc, adminContext(context.Background()), catalogTestAgentKey)
			run.nextWithResources(t, true)

			h.setAgentPhase(t, phase)
			run.nextWithResources(t, false)
			run.expectHeartbeats(t, 3)
			require.Eventually(t, func() bool { return !h.caches.has(catalogTestAgentKey) }, catalogTestWait, time.Millisecond)
			run.expectHeartbeats(t, 2)
		})
	}
}

func TestDiscoveryHook_RemovedEndsWithNotFound(t *testing.T) {
	h := newDiscoveryHarness(t, discoveryHarnessOptions{agentPhase: phaseActive})
	run := startDiscoveryWatch(t, h.svc, adminContext(context.Background()), catalogTestAgentKey)
	run.nextWithResources(t, true)

	h.agentSink.Remove(catalogTestAgentKey)
	err := run.awaitEnd(t)
	require.Error(t, err, "REMOVED must not end the stream OK")
	assert.Equal(t, codes.NotFound, status.Code(err))
	require.Eventually(t, func() bool { return !h.caches.has(catalogTestAgentKey) }, catalogTestWait, time.Millisecond)
}

func TestDiscoveryHook_EpochEndIsUnavailable(t *testing.T) {
	h := newDiscoveryHarness(t, discoveryHarnessOptions{agentPhase: phaseActive})
	run := startDiscoveryWatch(t, h.svc, adminContext(context.Background()), catalogTestAgentKey)
	run.nextWithResources(t, true)

	h.stop()
	err := run.awaitEnd(t)
	require.Error(t, err, "a closed notifier or an ended epoch never ends the stream OK")
	assert.Equal(t, codes.Unavailable, status.Code(err))
	assert.False(t, h.caches.has(catalogTestAgentKey), "the former leader drops agent caches")
}

// TestDiscoveryHook_ConcurrentWatchAndRevocation races several
// WatchKubernetesApiDiscovery(rc-*) calls against ACTIVE→REVOKED (run with
// -race). Whatever the interleaving, afterwards the member has no cache and
// every stream is alive with an empty snapshot as its last data message.
func TestDiscoveryHook_ConcurrentWatchAndRevocation(t *testing.T) {
	for iteration := 0; iteration < 20; iteration++ {
		t.Run(fmt.Sprint(iteration), func(t *testing.T) {
			h := newDiscoveryHarness(t, discoveryHarnessOptions{agentPhase: phaseActive})
			ctx := adminContext(context.Background())
			start := make(chan struct{})
			runs := make([]*runningDiscovery, 3)
			var revokeErr error
			var wg sync.WaitGroup
			for i := range runs {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					<-start
					runs[i] = startDiscoveryWatch(t, h.svc, ctx, catalogTestAgentKey)
				}(i)
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				revokeErr = h.agentSink.Upsert(agentTestEntry(t, catalogTestAgentKey, "homelab", phaseRevoked),
					pbv1.ClusterUpdate_CHANGE_TYPE_UNSPECIFIED)
			}()
			close(start)
			wg.Wait()
			require.NoError(t, revokeErr)

			for _, run := range runs {
				run.nextWithResources(t, false)
			}
			require.Eventually(t, func() bool { return !h.caches.has(catalogTestAgentKey) }, catalogTestWait, time.Millisecond)
			for _, run := range runs {
				run.expectHeartbeats(t, 2)
			}
		})
	}
}

// --- closure of open discovery streams ---

// gatedDiscovery is one discovery stream tracked by a StreamGate.
type gatedDiscovery struct {
	stream *discoveryStream
	result chan error
	cancel context.CancelFunc
}

// silentServerStream is the grpc.ServerStream the gate interceptor wraps.
type silentServerStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s *silentServerStream) Context() context.Context { return s.ctx }

func openGatedDiscovery(t *testing.T, gate *oidc.StreamGate, svc *service.DiscoveryService, ctx context.Context, clusterID string) *gatedDiscovery {
	t.Helper()
	ctx, cancel := context.WithCancel(ctx)
	run := &gatedDiscovery{result: make(chan error, 1), cancel: cancel}
	started := make(chan struct{})
	interceptor := oidc.StreamGateStreamInterceptor(gate, nil, nil, nil, nil)
	go func() {
		run.result <- interceptor(nil, &silentServerStream{ctx: ctx}, &grpc.StreamServerInfo{FullMethod: "/scout.v1.Test/Stream"},
			func(_ interface{}, stream grpc.ServerStream) error {
				run.stream = &discoveryStream{ctx: stream.Context(), snapshots: make(chan *pbv1.ApiDiscoverySnapshot, 1024)}
				close(started)
				return svc.WatchKubernetesApiDiscovery(&pbv1.WatchApiDiscoveryRequest{ClusterId: clusterID}, run.stream)
			})
	}()
	<-started
	t.Cleanup(func() {
		cancel()
		select {
		case <-run.result:
		case <-time.After(catalogTestWait):
			t.Error("discovery stream did not end after cancel")
		}
	})
	return run
}

func (r *gatedDiscovery) firstData(t *testing.T) {
	t.Helper()
	deadline := time.After(catalogTestWait)
	for {
		select {
		case snapshot := <-r.stream.snapshots:
			if !snapshot.GetIsHeartbeat() {
				return
			}
		case err := <-r.result:
			t.Fatalf("stream ended (%v) before its first snapshot", err)
		case <-deadline:
			t.Fatal("no discovery snapshot")
		}
	}
}

func (r *gatedDiscovery) end(t *testing.T) error {
	t.Helper()
	deadline := time.After(catalogTestWait)
	for {
		select {
		case err := <-r.result:
			r.result <- err
			return err
		case <-r.stream.snapshots:
		case <-deadline:
			t.Fatal("discovery stream did not end")
			return nil
		}
	}
}

func (r *gatedDiscovery) alive(t *testing.T) bool {
	t.Helper()
	select {
	case err := <-r.result:
		r.result <- err
		return false
	case <-time.After(50 * time.Millisecond):
		return true
	}
}

// policyMatcher is the predicate a visibility dispatcher builds: the stream's
// identity no longer sees its cluster under the catalog's current policy.
func policyMatcher(visibilityOf catalog.Visibility) func(oidc.StreamScope) bool {
	return func(scope oidc.StreamScope) bool {
		provider := pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT
		if catalog.IsAgentKey(scope.ClusterID) {
			provider = pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE
		}
		viewer := visibilityOf(identity.ContextWithIdentity(context.Background(), scope.User, scope.Groups))
		return errors.Is(viewer.Check(catalog.Member{Key: scope.ClusterID, Provider: provider}), clusteraccess.ErrNotVisible)
	}
}

// TestDiscoveryHook_StreamsClosedWhenThePolicyHidesThem: open streams of both
// providers (the core's direct cache loop and the hook's agent watch) close
// with the answer a new request gets, and only the ones the new policy hides.
func TestDiscoveryHook_StreamsClosedWhenThePolicyHidesThem(t *testing.T) {
	h := newDiscoveryHarness(t, discoveryHarnessOptions{agentPhase: phaseActive})
	visibilityOf := h.usePolicy(catalogPolicySnapshot(t,
		catalogGroupsEntry("ctx-a", "direct", "ops", "dev"), catalogGroupsEntry(catalogTestAgentKey, "agent", "ops", "dev")))
	streams := oidc.NewStreamGate()
	streams.SetAdminResolver(catalogPolicyOIDC.IsAdmin)

	ops, dev, admin := catalogIdentityContext("ops"), catalogIdentityContext("dev"), catalogIdentityContext("scout-admins")
	opsDirect := openGatedDiscovery(t, streams, h.svc, ops, "ctx-a")
	opsAgent := openGatedDiscovery(t, streams, h.svc, ops, catalogTestAgentKey)
	devDirect := openGatedDiscovery(t, streams, h.svc, dev, "ctx-a")
	adminDirect := openGatedDiscovery(t, streams, h.svc, admin, "ctx-a")
	for _, run := range []*gatedDiscovery{opsDirect, opsAgent, devDirect, adminDirect} {
		run.firstData(t)
	}

	// The new policy keeps both clusters for "dev" only. As the dispatcher
	// does, the catalog gets it first, then the stream closure.
	h.catalog.SetPolicy(catalogPolicySnapshot(t,
		catalogGroupsEntry("ctx-a", "direct", "dev"), catalogGroupsEntry(catalogTestAgentKey, "agent", "dev")))
	assert.Equal(t, 2, streams.CancelWhere(policyMatcher(visibilityOf)))

	want := startDiscoveryWatch(t, h.svc, ops, "ctx-a").awaitEnd(t) // what a new request answers now
	require.Equal(t, codes.NotFound, status.Code(want))
	for name, run := range map[string]*gatedDiscovery{"direct": opsDirect, "agent": opsAgent} {
		got := run.end(t)
		assert.Equal(t, codes.NotFound, status.Code(got), name)
		assert.Equal(t, status.Convert(want).Message(), status.Convert(got).Message(), name)
	}
	assert.True(t, devDirect.alive(t), "a stream whose identity still sees the cluster stays open")
	assert.True(t, adminDirect.alive(t), "an admin's stream stays open")
}
