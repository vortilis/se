// discovery_populator_test.go covers the leader-side discovery populator of
// agent members: fills on appearance in ACTIVE, on PENDING→ACTIVE
// and on subscription; bounded parallelism; single-flight; retry only while
// watched; discarding a fill that raced a phase change; options validation.
package catalog

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDiscoveryPopulator_FillsOnAppearanceActivationAndSubscription(t *testing.T) {
	caches := newFakeCaches(t)
	d := startDiscoveryCatalog(t, discoveryOptions(t, caches, 2),
		agent(t, uuidA, "a", active), agent(t, uuidB, "b", pending))

	require.Eventually(t, func() bool { return caches.has(uuidA) }, testWait, time.Millisecond, "ACTIVE on appearance")
	time.Sleep(20 * time.Millisecond)
	assert.Zero(t, caches.fetchCount(uuidB), "PENDING is never filled")

	d.setPhase(t, uuidB, active)
	require.Eventually(t, func() bool { return caches.has(uuidB) }, testWait, time.Millisecond, "PENDING→ACTIVE")

	before := caches.fetchCount(uuidA)
	d.open(t, admin, uuidA)
	require.Eventually(t, func() bool { return caches.fetchCount(uuidA) > before }, testWait, time.Millisecond,
		"a subscription refreshes an already filled member")
}

func TestDiscoveryPopulator_BoundedParallelism(t *testing.T) {
	caches := newFakeCaches(t)
	release := make(chan struct{})
	caches.setFetchHook(func(ctx context.Context, _ string) error {
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})
	var members []Entry
	for i := 0; i < 6; i++ {
		members = append(members, agent(t, fmt.Sprintf("rc-parallel-%d", i), fmt.Sprintf("p%d", i), active))
	}
	startDiscoveryCatalog(t, discoveryOptions(t, caches, 2), members...)

	require.Eventually(t, func() bool { return caches.peakInFlight() == 2 }, testWait, time.Millisecond)
	time.Sleep(30 * time.Millisecond)
	assert.Equal(t, 2, caches.peakInFlight(), "never more fetches than slots")
	close(release)
	for i := 0; i < 6; i++ {
		key := fmt.Sprintf("rc-parallel-%d", i)
		require.Eventually(t, func() bool { return caches.has(key) }, testWait, time.Millisecond)
	}
	assert.Equal(t, 2, caches.peakInFlight())
}

func TestDiscoveryPopulator_SingleFlightPerMember(t *testing.T) {
	caches := newFakeCaches(t)
	release := make(chan struct{})
	caches.setFetchHook(func(ctx context.Context, _ string) error {
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})
	d := startDiscoveryCatalog(t, discoveryOptions(t, caches, 4), agent(t, uuidA, "a", active))
	require.Eventually(t, func() bool { return caches.fetchCount(uuidA) == 1 }, testWait, time.Millisecond)

	var wg sync.WaitGroup
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			watch, err := d.OpenDiscovery(context.Background(), admin, uuidA)
			if err == nil && watch != nil {
				t.Cleanup(watch.Close)
			}
		}()
	}
	wg.Wait()
	time.Sleep(20 * time.Millisecond)
	assert.Equal(t, 1, caches.fetchCount(uuidA), "watchers joining an in-flight fill do not start another")
	close(release)
	require.Eventually(t, func() bool { return caches.has(uuidA) }, testWait, time.Millisecond)
}

func TestDiscoveryPopulator_RetriesOnlyWhileWatched(t *testing.T) {
	caches := newFakeCaches(t)
	caches.setFetchHook(func(context.Context, string) error { return errTunnelDown })
	d := startDiscoveryCatalog(t, discoveryOptions(t, caches, 2), agent(t, uuidA, "a", active))

	require.Eventually(t, func() bool { return caches.fetchCount(uuidA) == 1 }, testWait, time.Millisecond)
	time.Sleep(30 * time.Millisecond)
	assert.Equal(t, 1, caches.fetchCount(uuidA), "without subscribers a failed fill gives up")

	watch := d.open(t, admin, uuidA)
	require.Eventually(t, func() bool { return caches.fetchCount(uuidA) >= 4 }, testWait, time.Millisecond,
		"a watched member is retried with backoff")
	assert.Equal(t, DiscoveryPopulating, watch.Attach().State)

	watch.Close()
	time.Sleep(20 * time.Millisecond)
	settled := caches.fetchCount(uuidA)
	time.Sleep(40 * time.Millisecond)
	assert.Equal(t, settled, caches.fetchCount(uuidA), "retries stop with the last subscriber")

	caches.setFetchHook(nil)
	again := d.open(t, admin, uuidA)
	attachWithin(t, again, DiscoveryAttached)
}

func TestDiscoveryPopulator_RetryStopsWhenMemberLeavesActive(t *testing.T) {
	caches := newFakeCaches(t)
	caches.setFetchHook(func(context.Context, string) error { return errTunnelDown })
	d := startDiscoveryCatalog(t, discoveryOptions(t, caches, 2), agent(t, uuidA, "a", active))
	d.open(t, admin, uuidA)
	require.Eventually(t, func() bool { return caches.fetchCount(uuidA) >= 2 }, testWait, time.Millisecond)

	d.setPhase(t, uuidA, revoked)
	time.Sleep(20 * time.Millisecond)
	settled := caches.fetchCount(uuidA)
	time.Sleep(40 * time.Millisecond)
	assert.Equal(t, settled, caches.fetchCount(uuidA), "no retries for a revoked member")
	assert.False(t, caches.has(uuidA))
}

func TestDiscoveryPopulator_FillRacingRevocationIsDiscarded(t *testing.T) {
	caches := newFakeCaches(t)
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	caches.setFetchHook(func(context.Context, string) error {
		started <- struct{}{}
		<-release // ignores ctx on purpose: a context-less Discovery GET in flight
		return nil
	})
	d := startDiscoveryCatalog(t, discoveryOptions(t, caches, 2), agent(t, uuidA, "a", active))
	<-started
	d.setPhase(t, uuidA, revoked)
	close(release)
	time.Sleep(30 * time.Millisecond)
	assert.False(t, caches.has(uuidA), "a fill that completed after the revocation is not installed")
	assert.Zero(t, caches.count(caches.installs, uuidA))
}

func TestDiscoveryOptions_Validate(t *testing.T) {
	caches := newFakeCaches(t)
	valid := DiscoveryOptions{Caches: caches, Parallelism: 1, RetryMin: time.Millisecond, RetryMax: time.Millisecond}
	require.NoError(t, valid.validate())
	require.NoError(t, DiscoveryOptions{}.validate(), "a nil Caches disables the populator")
	for name, mutate := range map[string]func(*DiscoveryOptions){
		"parallelism": func(o *DiscoveryOptions) { o.Parallelism = 0 },
		"retry min":   func(o *DiscoveryOptions) { o.RetryMin = 0 },
		"retry max":   func(o *DiscoveryOptions) { o.RetryMax = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			bad := valid
			mutate(&bad)
			assert.Error(t, bad.validate())
			opts := testOptions(t)
			opts.Discovery = bad
			_, err := New(opts)
			assert.Error(t, err)
		})
	}
}
