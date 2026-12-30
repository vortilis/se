// discovery_populator_client_test.go covers the reusable discovery clients of
// the populator: one client per member across every refresh,
// exactly one rebuild after a failed fetch, release when the member leaves
// ACTIVE or the catalog, when a fill races a phase change and at the end of the
// epoch.
package catalog

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"

	"vortilis.com/vorpilot/internal/enterprise/registry"
)

// refreshN opens n discovery streams one after another, each after the previous
// refresh installed, so every one is a population trigger of its own.
func refreshN(t *testing.T, d *discoveryCatalog, caches *fakeCaches, key string, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		before := caches.count(caches.installs, key)
		watch := d.open(t, admin, key)
		require.Eventually(t, func() bool { return caches.count(caches.installs, key) > before }, testWait, time.Millisecond,
			"subscription %d refreshes the member", i)
		watch.Close()
	}
}

func TestDiscoveryPopulator_ReusesOneClientAcrossRefreshes(t *testing.T) {
	caches := newFakeCaches(t)
	d := startDiscoveryCatalog(t, discoveryOptions(t, caches, 2), agent(t, uuidA, "a", active))
	require.Eventually(t, func() bool { return caches.count(caches.installs, uuidA) == 1 }, testWait, time.Millisecond)

	const refreshes = 10
	refreshN(t, d, caches, uuidA, refreshes)

	assert.Equal(t, refreshes+1, caches.fetchCount(uuidA), "every subscription fetched")
	assert.Equal(t, 1, caches.count(caches.builds, uuidA), "one client for every fill of the member")
	assert.Equal(t, 1, caches.liveClients(uuidA), "the member keeps its client between fills")
}

func TestDiscoveryPopulator_FetchErrorRebuildsClientOnce(t *testing.T) {
	caches := newFakeCaches(t)
	d := startDiscoveryCatalog(t, discoveryOptions(t, caches, 2), agent(t, uuidA, "a", active))
	require.Eventually(t, func() bool { return caches.count(caches.installs, uuidA) == 1 }, testWait, time.Millisecond)

	// The access credential rotated under the held client: its next fetch fails.
	var failures atomic.Int32
	failures.Store(1)
	caches.setFetchHook(func(context.Context, string) error {
		if failures.Add(-1) >= 0 {
			return registry.ErrAccessCredentialUnavailable
		}
		return nil
	})
	watch := d.open(t, admin, uuidA)
	require.Eventually(t, func() bool { return caches.count(caches.installs, uuidA) == 2 }, testWait, time.Millisecond,
		"the watched member is retried after the failed refresh")
	watch.Close()

	assert.Equal(t, 2, caches.count(caches.builds, uuidA), "exactly one rebuild after the failed fetch")
	assert.Equal(t, 1, caches.count(caches.closes, uuidA), "the failed client is closed")
	assert.Equal(t, 1, caches.liveClients(uuidA))

	refreshN(t, d, caches, uuidA, 3)
	assert.Equal(t, 2, caches.count(caches.builds, uuidA), "the rebuilt client is reused again")
}

func TestDiscoveryPopulator_ReleasesClientWhenMemberLeaves(t *testing.T) {
	baseline := goleak.IgnoreCurrent()
	caches := newFakeCaches(t)
	d := startDiscoveryCatalog(t, discoveryOptions(t, caches, 2), agent(t, uuidA, "a", active), agent(t, uuidB, "b", active))
	require.Eventually(t, func() bool {
		return caches.liveClients(uuidA) == 1 && caches.liveClients(uuidB) == 1
	}, testWait, time.Millisecond)

	d.setPhase(t, uuidA, revoked)
	require.Eventually(t, func() bool { return caches.liveClients(uuidA) == 0 }, testWait, time.Millisecond,
		"a revoked member releases its client")
	assert.Equal(t, 1, caches.liveClients(uuidB), "other members keep theirs")

	d.setPhase(t, uuidA, active)
	require.Eventually(t, func() bool { return caches.count(caches.installs, uuidA) == 2 }, testWait, time.Millisecond)
	assert.Equal(t, 2, caches.count(caches.builds, uuidA), "a re-activated member builds a new client")

	require.NoError(t, d.agents.Replace([]Entry{agent(t, uuidA, "a", active)}))
	require.Eventually(t, func() bool { return caches.liveClients(uuidB) == 0 }, testWait, time.Millisecond,
		"a member removed from the catalog releases its client")

	d.stop(t)
	assert.Zero(t, caches.liveClients(uuidA), "the end of the epoch releases every client")
	assert.Zero(t, caches.liveClients(uuidB))
	goleak.VerifyNone(t, baseline)
}

// TestDiscoveryPopulator_CredentialChangeDropsTheIdleClient: a
// credential notification closes the member's idle client and the next fill
// builds one; availability keeps it.
func TestDiscoveryPopulator_CredentialChangeDropsTheIdleClient(t *testing.T) {
	caches := newFakeCaches(t)
	d := startDiscoveryCatalog(t, discoveryOptions(t, caches, 2), agent(t, uuidA, "a", active))
	require.Eventually(t, func() bool { return caches.liveClients(uuidA) == 1 }, testWait, time.Millisecond)

	d.NotifyAgentCredential(uuidA, AgentCredentialAvailable)
	assert.Equal(t, 1, caches.liveClients(uuidA), "availability keeps the idle client")

	d.NotifyAgentCredential(uuidA, AgentCredentialReplaced)
	assert.Zero(t, caches.liveClients(uuidA), "a renewal closes the idle client")
	refreshN(t, d, caches, uuidA, 1)
	assert.Equal(t, 2, caches.count(caches.builds, uuidA), "the next fill builds on the current credential")
	assert.Equal(t, 1, caches.liveClients(uuidA))
}

// TestDiscoveryPopulator_CredentialChangeDuringAFillDiscardsItsClient: the
// notification finds no idle client while a fill holds it, and that fill does
// not hand its client back afterwards.
func TestDiscoveryPopulator_CredentialChangeDuringAFillDiscardsItsClient(t *testing.T) {
	caches := newFakeCaches(t)
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	caches.setFetchHook(func(context.Context, string) error {
		started <- struct{}{}
		<-release
		return nil
	})
	d := startDiscoveryCatalog(t, discoveryOptions(t, caches, 2), agent(t, uuidA, "a", active))
	<-started
	d.NotifyAgentCredential(uuidA, AgentCredentialReplaced)
	close(release)
	require.Eventually(t, func() bool { return caches.count(caches.installs, uuidA) == 1 }, testWait, time.Millisecond)
	require.Eventually(t, func() bool { return caches.liveClients(uuidA) == 0 }, testWait, time.Millisecond,
		"the in-flight fill's client was handed back after a credential change")
	caches.setFetchHook(nil)
	refreshN(t, d, caches, uuidA, 1)
	assert.Equal(t, 2, caches.count(caches.builds, uuidA), "the next fill builds a new client")
}

func TestDiscoveryPopulator_FillRacingRevocationClosesItsClient(t *testing.T) {
	caches := newFakeCaches(t)
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	caches.setFetchHook(func(context.Context, string) error {
		started <- struct{}{}
		<-release // a context-less Discovery GET in flight
		return nil
	})
	d := startDiscoveryCatalog(t, discoveryOptions(t, caches, 2), agent(t, uuidA, "a", active))
	<-started
	d.setPhase(t, uuidA, revoked)
	close(release)
	require.Eventually(t, func() bool { return caches.count(caches.closes, uuidA) == 1 }, testWait, time.Millisecond,
		"the client of a discarded fill is closed, not handed back")
	assert.Zero(t, caches.liveClients(uuidA))
}
