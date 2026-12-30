// discovery_collision_test.go covers the key collision of the discovery seam:
// when a kubeconfig context literally named rc-X appears while agent
// rc-X is ACTIVE, the direct context wins the view and the populator removes
// only the agent cache after streams detach. A later agent reappearance gets
// a fresh cache; the epoch removes only that agent cache.
package catalog

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
)

func TestDiscoveryPopulator_KeyCollisionRemovesOnlyAgentCache(t *testing.T) {
	for _, withStream := range []bool{false, true} {
		name := "no stream"
		if withStream {
			name = "attached stream"
		}
		t.Run(name, func(t *testing.T) {
			caches := newFakeCaches(t)
			directSource := newFakeSource(pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT, false, []Entry{direct(t, "prod")})
			agentSource := newFakeSource(pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE, true, []Entry{agent(t, uuidA, "edge", active)})
			rc := startCatalog(t, discoveryOptions(t, caches, 2), directSource, agentSource)
			directSink := directSource.sink(t)
			agentSource.sink(t)
			require.Eventually(t, func() bool { return caches.count(caches.installs, uuidA) == 1 }, testWait, time.Millisecond)
			firstCache, ok := caches.LookupRemoteDiscoveryCache(uuidA)
			require.True(t, ok)

			var watch *DiscoveryWatch
			if withStream {
				watch = (&discoveryCatalog{runningCatalog: rc}).open(t, admin, uuidA)
				attachWithin(t, watch, DiscoveryAttached)
			}

			require.NoError(t, directSink.Upsert(direct(t, uuidA), pbv1.ClusterUpdate_CHANGE_TYPE_UNSPECIFIED))
			info, err := rc.Get(t.Context(), admin, uuidA)
			require.NoError(t, err)
			require.Equal(t, pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT, info.GetProvider(), "direct wins the key")

			if withStream {
				assert.Equal(t, DiscoveryRemoved, attachWithin(t, watch, DiscoveryRemoved).State,
					"the agent stream learns its member left (and detaches)")
			}
			require.Eventually(t, func() bool { return caches.liveClients(uuidA) == 0 }, testWait, time.Millisecond,
				"the agent member's client is released")
			require.Eventually(t, func() bool { return !caches.has(uuidA) }, testWait, time.Millisecond,
				"the hidden agent cache is removed after its streams detach")
			assert.Equal(t, 1, caches.count(caches.removals, uuidA))

			beforeReappear := caches.count(caches.installs, uuidA)
			directSink.Remove(uuidA)
			require.Eventually(t, func() bool { return caches.count(caches.installs, uuidA) > beforeReappear }, testWait, time.Millisecond,
				"the agent becomes visible and fills a fresh cache")
			secondCache, ok := caches.LookupRemoteDiscoveryCache(uuidA)
			require.True(t, ok)
			assert.NotSame(t, firstCache, secondCache)

			rc.stop(t)
			assert.False(t, caches.has(uuidA), "the epoch removes the agent cache")
			assert.Equal(t, 2, caches.count(caches.removals, uuidA))
		})
	}
}
