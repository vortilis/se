// clusters_scope_test.go covers clusterHooks as the core's ClusterScope:
// the rc-* answers of ProbeCluster / ForceRevalidate (syntactic
// UNKNOWN / not-triggered with enrollment, the catalog's health for an agent
// the viewer sees), kubeconfig contexts hidden by the policy (invisible, and
// "policy not loaded" is Unavailable), and the visible count of
// ForceRevalidate. How the core turns these answers into RPC results is
// covered by the core's cluster_source_test.go.
package hub

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/catalog"
)

// TestClusterScope_AgentKeyWithoutCatalog: on a replica without a catalog
// (follower, consumer role) an rc-* key gets UNKNOWN with an empty
// error_message and a not-triggered revalidation; other unknown keys stay
// NotFound, and every kubeconfig context is visible.
func TestClusterScope_AgentKeyWithoutCatalog(t *testing.T) {
	hooks := &clusterHooks{agentKeys: true, log: quietLogger(t)}
	ctx := context.Background()

	probe, ok := hooks.ProbeUnknownKey(ctx, catalogTestAgentKey)
	require.True(t, ok)
	assert.Equal(t, pbv1.ClusterStatus_CLUSTER_STATUS_UNKNOWN, probe.GetStatus())
	assert.Empty(t, probe.GetErrorMessage(), "a client leaves the probing state only on an empty error_message")
	triggered, ok := hooks.RevalidateUnknownKey(ctx, catalogTestAgentKey)
	assert.True(t, ok)
	assert.False(t, triggered)

	for _, key := range []string{"rc-", "unknown-context"} {
		_, ok = hooks.ProbeUnknownKey(ctx, key)
		assert.False(t, ok, "ProbeUnknownKey(%q)", key)
		_, ok = hooks.RevalidateUnknownKey(ctx, key)
		assert.False(t, ok, "RevalidateUnknownKey(%q)", key)
	}

	visible, err := hooks.DirectVisible(ctx, "any")
	assert.NoError(t, err)
	assert.True(t, visible)
	count, err := hooks.DirectCount(ctx)
	require.NoError(t, err)
	assert.Equal(t, 7, count(7))
	hooks.RevalidateAll(ctx) // nothing to schedule

	withoutEnrollment := &clusterHooks{log: quietLogger(t)}
	_, ok = withoutEnrollment.ProbeUnknownKey(ctx, catalogTestAgentKey)
	assert.False(t, ok, "without enrollment an rc-* key is NotFound")
}

// TestClusterScope_HiddenContextIsInvisible: a kubeconfig context the policy
// hides is invisible to that identity and visible to the one it is shown to;
// a hidden context literally named rc-* then takes the syntactic agent branch.
func TestClusterScope_HiddenContextIsInvisible(t *testing.T) {
	const directRC = "rc-direct-0001"
	h := newCatalogHarness(t, catalogHarnessOptions{clusters: harnessKubeconfig{"visible", "hidden", directRC}})
	h.usePolicy(catalogPolicySnapshot(t, catalogGroupsEntry("hidden", "direct", "ops"), catalogGroupsEntry(directRC, "direct", "ops")))
	dev, ops := catalogIdentityContext("dev"), catalogIdentityContext("ops")

	for _, tc := range []struct {
		ctx  context.Context
		key  string
		want bool
	}{
		{dev, "hidden", false},
		{dev, directRC, false},
		{dev, "visible", true},
		{ops, "hidden", true},
		{catalogIdentityContext("scout-admins"), "hidden", true},
	} {
		visible, err := h.hooks.DirectVisible(tc.ctx, tc.key)
		require.NoError(t, err)
		assert.Equal(t, tc.want, visible, "%s", tc.key)
	}

	probe, ok := h.hooks.ProbeUnknownKey(dev, directRC)
	require.True(t, ok)
	assert.Equal(t, pbv1.ClusterStatus_CLUSTER_STATUS_UNKNOWN, probe.GetStatus())
	assert.Empty(t, probe.GetErrorMessage())
	triggered, ok := h.hooks.RevalidateUnknownKey(dev, directRC)
	assert.True(t, ok)
	assert.False(t, triggered)
}

// TestClusterScope_PolicyNotLoadedIsUnavailable: until the policy loads, a
// non-admin's kubeconfig decisions and count fail with Unavailable (the core
// checks them before anything else); an admin is not affected.
func TestClusterScope_PolicyNotLoadedIsUnavailable(t *testing.T) {
	h := newCatalogHarness(t, catalogHarnessOptions{})
	h.usePolicy(nil)
	dev := catalogIdentityContext("dev")

	_, err := h.hooks.DirectVisible(dev, "ctx-a")
	assert.Equal(t, codes.Unavailable, status.Code(err), "DirectVisible")
	_, err = h.hooks.DirectCount(dev)
	assert.Equal(t, codes.Unavailable, status.Code(err), "DirectCount")

	admin := catalogIdentityContext("scout-admins")
	visible, err := h.hooks.DirectVisible(admin, "ctx-a")
	require.NoError(t, err)
	assert.True(t, visible)
	count, err := h.hooks.DirectCount(admin)
	require.NoError(t, err)
	assert.Equal(t, 2, count(2))
}

// TestClusterScope_DirectCountCountsVisibleContexts: clusters_count is the
// number of kubeconfig clusters the caller sees; whoever sees them all keeps
// ClusterManager's own count.
func TestClusterScope_DirectCountCountsVisibleContexts(t *testing.T) {
	h := newCatalogHarness(t, catalogHarnessOptions{clusters: harnessKubeconfig{"a", "b", "c"}})
	h.usePolicy(catalogPolicySnapshot(t, catalogGroupsEntry("c", "direct", "ops")))

	for _, tc := range []struct {
		groups []string
		want   int
	}{
		{[]string{"dev"}, 2},
		{[]string{"ops"}, 3},
		{[]string{"scout-admins"}, 3},
	} {
		count, err := h.hooks.DirectCount(catalogIdentityContext(tc.groups...))
		require.NoError(t, err)
		assert.Equal(t, tc.want, count(3), "groups %v", tc.groups)
	}
}

// healthyAgentClients answers every agent health check with success.
type healthyAgentClients struct{}

func (healthyAgentClients) NewAgentHealthClient(context.Context, string) (catalog.AgentHealthClient, error) {
	return healthyAgentClient{}, nil
}

type healthyAgentClient struct{}

func (healthyAgentClient) Probe(context.Context, bool) catalog.AgentHealthObservation {
	return catalog.AgentHealthObservation{}
}

func (healthyAgentClient) Close() {}

// TestClusterScope_AgentHealthPerViewer: an agent the viewer sees is
// checked by the catalog's health monitor and answered with its health, and a
// revalidation schedules a check; a viewer who does not see it keeps the
// syntactic answer — for the admin-only viewer and under the visibility policy.
func TestClusterScope_AgentHealthPerViewer(t *testing.T) {
	for name, tc := range map[string]struct {
		policy        bool
		seen, notSeen context.Context
	}{
		"admin-only agents": {seen: adminContext(context.Background()), notSeen: context.Background()},
		"policy":            {policy: true, seen: catalogIdentityContext("dev"), notSeen: catalogIdentityContext("ops")},
	} {
		t.Run(name, func(t *testing.T) {
			h := newCatalogHarness(t, catalogHarnessOptions{health: healthyAgentClients{}})
			if tc.policy {
				h.usePolicy(catalogPolicySnapshot(t, catalogGroupsEntry(catalogTestAgentKey, "agent", "dev")))
			}

			probe, ok := h.hooks.ProbeUnknownKey(tc.seen, catalogTestAgentKey)
			require.True(t, ok)
			assert.Equal(t, pbv1.ClusterStatus_CLUSTER_STATUS_HEALTHY, probe.GetStatus(), "the real check, not the syntactic UNKNOWN")
			require.Eventually(t, func() bool { // a check still in flight is not scheduled twice
				triggered, ok := h.hooks.RevalidateUnknownKey(tc.seen, catalogTestAgentKey)
				return ok && triggered
			}, catalogTestWait, 10*time.Millisecond)

			probe, ok = h.hooks.ProbeUnknownKey(tc.notSeen, catalogTestAgentKey)
			require.True(t, ok)
			assert.Equal(t, pbv1.ClusterStatus_CLUSTER_STATUS_UNKNOWN, probe.GetStatus())
			assert.Empty(t, probe.GetErrorMessage())
			triggered, ok := h.hooks.RevalidateUnknownKey(tc.notSeen, catalogTestAgentKey)
			assert.True(t, ok)
			assert.False(t, triggered)
		})
	}
}
