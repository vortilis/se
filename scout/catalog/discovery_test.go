// discovery_test.go covers the discovery seam of agent members:
// OpenDiscovery resolution per viewer and readiness, the DiscoveryWatch
// following the member's phase, the removal that waits for the attached
// streams to detach, the late stream that cannot resurrect a removed cache
// and the end of the epoch.
package catalog

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
)

func TestOpenDiscovery_ResolutionPerViewerAndReadiness(t *testing.T) {
	caches := newFakeCaches(t)
	d := startDiscoveryCatalog(t, discoveryOptions(t, caches, 2), agent(t, uuidA, "edge", pending))

	watch, err := d.OpenDiscovery(context.Background(), nonAdmin, "prod")
	require.NoError(t, err)
	assert.Nil(t, watch, "a direct member keeps the kubeconfig cache path")

	_, err = d.OpenDiscovery(context.Background(), admin, "unknown-context")
	assert.ErrorIs(t, err, ErrNotFound)
	_, err = d.OpenDiscovery(context.Background(), admin, uuidB)
	assert.ErrorIs(t, err, ErrNotFound, "an unknown rc-* key after readiness is NotFound")
	_, err = d.OpenDiscovery(context.Background(), nonAdmin, uuidA)
	assert.ErrorIs(t, err, ErrNotFound, "a non-admin never learns that an agent member exists")

	watch = d.open(t, admin, uuidA)
	assert.Equal(t, DiscoveryInactive, watch.Attach().State)

	d.stop(t)
	_, err = d.OpenDiscovery(context.Background(), admin, uuidA)
	assert.ErrorIs(t, err, ErrNotRunning)
	assert.Equal(t, DiscoveryEnded, watch.Attach().State)
}

func TestOpenDiscovery_AgentKeyBeforeAgentReadinessIsNotReady(t *testing.T) {
	opts := discoveryOptions(t, newFakeCaches(t), 1)
	opts.ReadyTimeout = 20 * time.Millisecond
	directSource := newFakeSource(pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT, false, []Entry{direct(t, "prod")})
	silentAgents := newFakeSource(pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE, true, nil) // never Replaces
	rc := startCatalog(t, opts, directSource, silentAgents)
	directSource.sink(t)

	_, err := rc.OpenDiscovery(context.Background(), admin, uuidA)
	assert.ErrorIs(t, err, ErrNotReady)
	assert.Equal(t, codes.Unavailable, status.Code(ToStatus(err)))
	_, err = rc.OpenDiscovery(context.Background(), nonAdmin, uuidA)
	assert.ErrorIs(t, err, ErrNotFound, "a non-admin does not depend on the registry")
	watch, err := rc.OpenDiscovery(context.Background(), admin, "prod")
	require.NoError(t, err)
	assert.Nil(t, watch, "a direct key never waits for agent readiness")
}

func TestDiscoveryWatch_FollowsPhase(t *testing.T) {
	caches := newFakeCaches(t)
	d := startDiscoveryCatalog(t, discoveryOptions(t, caches, 2), agent(t, uuidA, "edge", pending))
	watch := d.open(t, admin, uuidA)

	inactive := watch.Attach()
	require.Equal(t, DiscoveryInactive, inactive.State)
	assert.Zero(t, caches.fetchCount(uuidA), "no fill for a PENDING member")
	assert.False(t, caches.has(uuidA), "no cache for a PENDING member")

	d.setPhase(t, uuidA, active)
	attached := attachWithin(t, watch, DiscoveryAttached)
	assert.Equal(t, 2, len(attached.Cache.GetSnapshot()))
	valid, _ := watch.Current()
	assert.True(t, valid)

	d.setPhase(t, uuidA, revoked)
	<-attached.Changed
	valid, _ = watch.Current()
	assert.False(t, valid, "the attachment is stale after the revocation")
	assert.Equal(t, DiscoveryInactive, watch.Attach().State)
	require.Eventually(t, func() bool { return !caches.has(uuidA) }, testWait, time.Millisecond)

	require.NoError(t, d.agents.Replace(nil))
	assert.Equal(t, DiscoveryRemoved, attachWithin(t, watch, DiscoveryRemoved).State)

	info, err := d.Get(context.Background(), admin, "prod")
	require.NoError(t, err)
	assert.Equal(t, pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT, info.GetProvider())
}

// TestDiscoveryWatch_RemovalWaitsForDetach: the populator removes the cache of
// a revoked member only after the attached stream Unsubscribed — never under
// it — and a late stream cannot resurrect the cache.
func TestDiscoveryWatch_RemovalWaitsForDetach(t *testing.T) {
	caches := newFakeCaches(t)
	d := startDiscoveryCatalog(t, discoveryOptions(t, caches, 2), agent(t, uuidA, "edge", active))
	watch := d.open(t, admin, uuidA)
	attached := attachWithin(t, watch, DiscoveryAttached)

	d.setPhase(t, uuidA, revoked)
	<-attached.Changed
	time.Sleep(30 * time.Millisecond) // give a wrong implementation the chance to remove early
	require.True(t, caches.has(uuidA), "the cache must survive while a stream is attached")
	select {
	case _, ok := <-attached.Notify:
		require.True(t, ok, "the notifier must not be closed under an attached stream")
	default:
	}

	watch.Detach()
	require.Eventually(t, func() bool { return !caches.has(uuidA) }, testWait, time.Millisecond)

	fetches := caches.fetchCount(uuidA)
	late := d.open(t, admin, uuidA)
	assert.Equal(t, DiscoveryInactive, late.Attach().State)
	time.Sleep(20 * time.Millisecond)
	assert.False(t, caches.has(uuidA), "a stream late to the revocation must not recreate the cache")
	assert.Equal(t, fetches, caches.fetchCount(uuidA), "no fill for a revoked member")
}

func TestDiscoveryWatch_ReactivationBeforeRemovalRefillsFirst(t *testing.T) {
	caches := newFakeCaches(t)
	d := startDiscoveryCatalog(t, discoveryOptions(t, caches, 2), agent(t, uuidA, "edge", active))
	holder := d.open(t, admin, uuidA)
	attachWithin(t, holder, DiscoveryAttached)
	require.Eventually(t, func() bool { return caches.count(caches.installs, uuidA) >= 1 }, testWait, time.Millisecond)

	release := make(chan struct{})
	caches.setFetchHook(func(ctx context.Context, _ string) error {
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})
	installs := caches.count(caches.installs, uuidA)
	d.setPhase(t, uuidA, revoked)
	d.setPhase(t, uuidA, active)

	other := d.open(t, admin, uuidA)
	assert.Equal(t, DiscoveryPopulating, other.Attach().State,
		"a new generation attaches only after its own fill")
	close(release)
	attachWithin(t, other, DiscoveryAttached)
	assert.Greater(t, caches.count(caches.installs, uuidA), installs)
	assert.Zero(t, caches.count(caches.removals, uuidA), "re-activated before detachment: the cache is kept")
}

// TestDiscovery_EpochEndRemovesAgentCaches: the former leader drops every
// agent cache, streams learn the epoch ended, and nothing leaks.
func TestDiscovery_EpochEndRemovesAgentCaches(t *testing.T) {
	baseline := goleak.IgnoreCurrent()
	caches := newFakeCaches(t)
	d := startDiscoveryCatalog(t, discoveryOptions(t, caches, 2),
		agent(t, uuidA, "a", active), agent(t, uuidB, "b", active), agent(t, uuidC, "c", pending))
	watch := d.open(t, admin, uuidA)
	attached := attachWithin(t, watch, DiscoveryAttached)
	require.Eventually(t, func() bool { return caches.has(uuidB) }, testWait, time.Millisecond)

	d.stop(t)
	assert.False(t, caches.has(uuidA))
	assert.False(t, caches.has(uuidB))
	requireClosed(t, attached.Notify, "the removed cache's notifier is stopped")
	assert.Equal(t, DiscoveryEnded, watch.Attach().State)

	info, err := d.OpenDiscovery(context.Background(), admin, uuidA)
	assert.Nil(t, info)
	assert.ErrorIs(t, err, ErrNotRunning)
	watch.Close()
	goleak.VerifyNone(t, baseline)
}

func TestDiscovery_FillKeepsStatusUnknown(t *testing.T) {
	caches := newFakeCaches(t)
	d := startDiscoveryCatalog(t, discoveryOptions(t, caches, 1), agent(t, uuidA, "edge", active))
	require.Eventually(t, func() bool { return caches.has(uuidA) }, testWait, time.Millisecond)
	info, err := d.Get(context.Background(), admin, uuidA)
	require.NoError(t, err)
	assert.Equal(t, pbv1.ClusterStatus_CLUSTER_STATUS_UNKNOWN, info.GetStatus())
}
