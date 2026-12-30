// policy_readiness_test.go covers readiness under the visibility policy:
// a non-admin read waits for the policy first and derives the sources it
// waits for from it (a group agent appears in List on a cold start), a policy
// still missing at the deadline is visibility.ErrVisibilityNotLoaded
// (→ Unavailable) on every catalog read path, admins and catalogs without a
// policy store never wait for it, and AdminMembers reports an incomplete
// member set until both sources reported.
package catalog

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/visibility"
)

// startPolicyReadinessCatalog: direct homelab is ready at once; the registry
// delivers agent A only when the test says so (deliver). No policy yet.
func startPolicyReadinessCatalog(t *testing.T) (*runningCatalog, func()) {
	t.Helper()
	opts := testOptions(t)
	opts.ReadyTimeout = readyTimeout
	directs := newFakeSource(pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT, false, []Entry{direct(t, "homelab")})
	registry := newFakeSource(pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE, true, nil)
	c := startCatalog(t, opts, directs, registry)
	directs.sink(t)
	registrySink := registry.sink(t)
	agentA := agent(t, uuidA, "edge", pbv1.ClusterPhase_CLUSTER_PHASE_ACTIVE) // built here: deliver may run off the test goroutine
	deliver := func() { _ = registrySink.Replace([]Entry{agentA}) }
	return c, deliver
}

func TestPolicyReadiness_NotLoadedIsUnavailableOnEveryReadPath(t *testing.T) {
	c, deliver := startPolicyReadinessCatalog(t)
	deliver()
	dev := groupViewer(c.Catalog, "dev")

	start := time.Now()
	_, err := c.List(context.Background(), dev)
	elapsed := time.Since(start)
	require.ErrorIs(t, err, visibility.ErrVisibilityNotLoaded)
	assert.Equal(t, codes.Unavailable, status.Code(ToStatus(err)))
	assert.GreaterOrEqual(t, elapsed, readyTimeout*8/10, "the read waited for the policy")
	assert.Less(t, elapsed, readyTimeout*3, "within the epoch deadline")

	// Past the deadline every path answers at once, direct keys included.
	start = time.Now()
	_, _, err = c.Subscribe(context.Background(), dev)
	assert.ErrorIs(t, err, visibility.ErrVisibilityNotLoaded, "Subscribe")
	_, err = c.Get(context.Background(), dev, "homelab")
	assert.ErrorIs(t, err, visibility.ErrVisibilityNotLoaded, "Get direct")
	_, err = c.OpenDiscovery(context.Background(), dev, "homelab")
	assert.ErrorIs(t, err, visibility.ErrVisibilityNotLoaded, "OpenDiscovery direct")
	_, err = c.OpenDiscovery(context.Background(), dev, uuidA)
	assert.ErrorIs(t, err, visibility.ErrVisibilityNotLoaded, "OpenDiscovery agent")
	assert.Less(t, time.Since(start), readyTimeout/2)

	// Admins and catalogs without a policy store are not affected.
	list, err := c.List(context.Background(), policyAdmin(c.Catalog))
	require.NoError(t, err)
	assert.Equal(t, []string{"homelab", uuidA}, infoKeys(list))
	list, err = c.List(context.Background(), nonAdmin)
	require.NoError(t, err)
	assert.Equal(t, []string{"homelab"}, infoKeys(list), "AdminOnlyAgents keeps its semantics")

	// Once the policy loads, the same viewer is served.
	c.SetPolicy(policySnapshot(t))
	list, err = c.List(context.Background(), dev)
	require.NoError(t, err)
	assert.Equal(t, []string{"homelab"}, infoKeys(list))
	watch, err := c.OpenDiscovery(context.Background(), dev, "homelab")
	require.NoError(t, err)
	assert.Nil(t, watch, "a visible direct member keeps the legacy cache path")
}

func TestPolicyReadiness_LoadDuringTheWaitServesTheRead(t *testing.T) {
	c, deliver := startPolicyReadinessCatalog(t)
	deliver()
	policy := policySnapshot(t)
	go func() {
		time.Sleep(readyTimeout / 6)
		c.SetPolicy(policy)
	}()
	start := time.Now()
	list, err := c.List(context.Background(), groupViewer(c.Catalog, "dev"))
	require.NoError(t, err)
	assert.Less(t, time.Since(start), readyTimeout*8/10)
	assert.Equal(t, []string{"homelab"}, infoKeys(list))
}

// TestPolicyReadiness_PolicyFirstThenRegistry: the policy loads during the
// epoch, the registry later; a non-admin shown agent A by its group still gets
// A in its List, because the expected sources are derived after the policy.
func TestPolicyReadiness_PolicyFirstThenRegistry(t *testing.T) {
	c, deliver := startPolicyReadinessCatalog(t)
	policy := policySnapshot(t, groupsPolicy(uuidA, providerAgent, "dev"))
	go func() {
		time.Sleep(readyTimeout / 8)
		c.SetPolicy(policy)
		time.Sleep(readyTimeout / 8)
		deliver()
	}()
	start := time.Now()
	list, err := c.List(context.Background(), groupViewer(c.Catalog, "dev"))
	require.NoError(t, err)
	assert.Less(t, time.Since(start), readyTimeout*8/10, "served on readiness, not on the deadline")
	assert.Equal(t, []string{"homelab", uuidA}, infoKeys(list))
}

func TestPolicyReadiness_OnlyViewersShownAnAgentWaitForTheRegistry(t *testing.T) {
	c, deliver := startPolicyReadinessCatalog(t)
	c.SetPolicy(policySnapshot(t, groupsPolicy(uuidA, providerAgent, "dev")))

	start := time.Now()
	list, err := c.List(context.Background(), groupViewer(c.Catalog, "ops"))
	require.NoError(t, err)
	assert.Less(t, time.Since(start), readyTimeout/2, "ops is shown no agent: no registry wait")
	assert.Equal(t, []string{"homelab"}, infoKeys(list))

	go func() {
		time.Sleep(readyTimeout / 6)
		deliver()
	}()
	start = time.Now()
	list, err = c.List(context.Background(), groupViewer(c.Catalog, "dev"))
	require.NoError(t, err)
	assert.Less(t, time.Since(start), readyTimeout*8/10)
	assert.Equal(t, []string{"homelab", uuidA}, infoKeys(list))
}

func TestAdminMembers_ReadinessOfBothSources(t *testing.T) {
	stopped, err := New(testOptions(t), newFakeSource(pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT, false, []Entry{}))
	require.NoError(t, err)
	_, _, err = stopped.AdminMembers()
	assert.ErrorIs(t, err, ErrNotRunning)

	c, deliver := startPolicyReadinessCatalog(t)
	c.SetPolicy(policySnapshot(t, modePolicy("homelab", providerDirect, visibility.ModeAdminOnly)))
	members, ready, err := c.AdminMembers()
	require.NoError(t, err)
	assert.False(t, ready, "the registry has not reported")
	assert.Equal(t, []AdminMember{{Key: "homelab", Provider: pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT, DisplayName: "name-homelab"}}, members)

	_, err = c.List(context.Background(), admin) // waits out the readiness deadline
	require.NoError(t, err)
	_, ready, err = c.AdminMembers()
	require.NoError(t, err)
	assert.False(t, ready, "still not ready after the deadline: absence of agents is not known")

	deliver()
	members, ready, err = c.AdminMembers()
	require.NoError(t, err)
	assert.True(t, ready)
	assert.Equal(t, []AdminMember{
		{Key: "homelab", Provider: pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT, DisplayName: "name-homelab"},
		{Key: uuidA, Provider: pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE, DisplayName: "edge"},
	}, members, "every member regardless of the policy")

	c.stop(t)
	_, _, err = c.AdminMembers()
	assert.ErrorIs(t, err, ErrNotRunning)
}

// An agent the hub-wide default shows has no entry of its own: a List on a
// cold start waits for the registry all the same, and so does a discovery of
// it instead of answering that there is no such cluster.
func TestPolicyReadiness_TheDefaultMakesAViewerWaitForTheRegistry(t *testing.T) {
	policy := []byte(`{"schemaVersion":1,"default":{"mode":"groups","groups":["dev"]},"clusters":{}}`)
	for name, read := range map[string]func(*Catalog, Viewer) error{
		"List": func(c *Catalog, viewer Viewer) error {
			list, err := c.List(context.Background(), viewer)
			if err == nil {
				assert.Equal(t, []string{"homelab", uuidA}, infoKeys(list))
			}
			return err
		},
		"OpenDiscovery": func(c *Catalog, viewer Viewer) error {
			_, err := c.OpenDiscovery(context.Background(), viewer, uuidA)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			c, deliver := startPolicyReadinessCatalog(t)
			c.SetPolicy(snapshotOfDocument(t, policy))
			go func() {
				time.Sleep(readyTimeout / 6)
				deliver()
			}()
			start := time.Now()
			require.NoError(t, read(c.Catalog, groupViewer(c.Catalog, "dev")))
			assert.Less(t, time.Since(start), readyTimeout*8/10, "served on readiness, not on the deadline")
		})
	}
}
