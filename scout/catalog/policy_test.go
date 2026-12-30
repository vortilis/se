// policy_test.go covers the visibility projection: the policy viewer's
// decisions, per-identity List / Subscribe / deltas, SetPolicy's personal
// ADDED / REMOVED (only where visibility changed, ordered after queued deltas,
// overflow → ResourceExhausted, outside an epoch, across epochs), the
// VALIDATION_PROGRESS gate, and a policy change leaving the leader's own
// machinery (view, discovery, health, census) untouched.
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

const (
	providerDirect = string(visibility.ProviderDirect)
	providerAgent  = string(visibility.ProviderAgent)
)

// basePolicy: prod for dev, agent A for dev, agent B for ops; staging keeps
// the direct default (everyone).
func basePolicy(t *testing.T) *visibility.Snapshot {
	return policySnapshot(t,
		groupsPolicy("prod", providerDirect, "dev"),
		groupsPolicy(uuidA, providerAgent, "dev"),
		groupsPolicy(uuidB, providerAgent, "ops"))
}

// startPolicyCatalog runs a catalog with direct prod + staging and ACTIVE
// agents A ("edge") and B ("core"), with policy installed before the epoch
// (nil: none).
func startPolicyCatalog(t *testing.T, opts Options, policy *visibility.Snapshot) (*runningCatalog, Sink, Sink) {
	t.Helper()
	directs := newFakeSource(pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT, false, []Entry{direct(t, "prod"), direct(t, "staging")})
	agents := newFakeSource(pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE, true, []Entry{
		agent(t, uuidA, "edge", pbv1.ClusterPhase_CLUSTER_PHASE_ACTIVE),
		agent(t, uuidB, "core", pbv1.ClusterPhase_CLUSTER_PHASE_ACTIVE),
	})
	c, err := New(opts, directs, agents)
	require.NoError(t, err)
	if policy != nil {
		c.SetPolicy(policy)
	}
	rc := startEpoch(t, c)
	return rc, directs.sink(t), agents.sink(t)
}

func TestPolicyViewer_Decisions(t *testing.T) {
	c, err := New(testOptions(t))
	require.NoError(t, err)
	dev, ops, adminViewer := groupViewer(c, "dev"), groupViewer(c, "ops"), policyAdmin(c)
	prod := Member{Key: "prod", Provider: pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT}
	staging := Member{Key: "staging", Provider: pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT}
	agentA := Member{Key: uuidA, Provider: pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE}
	agentC := Member{Key: uuidC, Provider: pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE}
	unknown := Member{Key: "x", Provider: pbv1.ClusterProvider_CLUSTER_PROVIDER_UNSPECIFIED}

	// Not loaded: a non-admin sees nothing and can tell why; an admin sees all.
	assert.ErrorIs(t, dev.Check(staging), visibility.ErrVisibilityNotLoaded)
	assert.False(t, dev.Sees(staging))
	assert.False(t, dev.SeesProvider(pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE))
	assert.NoError(t, adminViewer.Check(agentA))
	assert.True(t, adminViewer.Admin())
	assert.False(t, dev.Admin())
	assert.Nil(t, c.Policy())

	policy := policySnapshot(t,
		groupsPolicy("prod", providerDirect, "dev"),
		groupsPolicy(uuidA, providerAgent, "dev"),
		modePolicy("broken", providerAgent, visibility.ModeAllAuthenticated)) // agent entry on a non-rc id
	c.SetPolicy(policy)
	assert.Same(t, policy, c.Policy())

	assert.NoError(t, dev.Check(prod))
	assert.ErrorIs(t, ops.Check(prod), visibility.ErrNotVisible, "one shared group is required")
	assert.NoError(t, ops.Check(staging), "a direct cluster without an entry is visible to everyone")
	assert.NoError(t, dev.Check(agentA))
	assert.ErrorIs(t, ops.Check(agentA), visibility.ErrNotVisible)
	assert.ErrorIs(t, dev.Check(agentC), visibility.ErrNotVisible, "an agent without an entry is admin-only")
	assert.NoError(t, adminViewer.Check(agentC))
	assert.ErrorIs(t, dev.Check(Member{Key: "broken", Provider: pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT}),
		visibility.ErrNotVisible, "an entry invalid for its key closes the cluster")
	assert.False(t, adminViewer.Sees(unknown), "an unknown provider fails closed, admin included")

	assert.True(t, dev.SeesProvider(pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT))
	assert.True(t, dev.SeesProvider(pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE), "dev is shown an agent by an explicit entry")
	assert.False(t, ops.SeesProvider(pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE), "no explicit agent entry shows ops anything")
	assert.True(t, adminViewer.SeesProvider(pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE))
	assert.False(t, dev.SeesProvider(pbv1.ClusterProvider_CLUSTER_PROVIDER_UNSPECIFIED))

	// A viewer derived before the change follows the catalog's current policy.
	c.SetPolicy(policySnapshot(t))
	assert.NoError(t, dev.Check(prod))
	assert.ErrorIs(t, dev.Check(agentA), visibility.ErrNotVisible)

	// No identity extractor: fail-closed non-admin without groups.
	anonymous := c.PolicyVisibility(nil)(context.Background())
	assert.False(t, anonymous.Admin())
	assert.ErrorIs(t, anonymous.Check(agentA), visibility.ErrNotVisible)
}

func TestPolicy_TwoIdentitiesGetDifferentViewsAndEvents(t *testing.T) {
	c, _, agentSink := startPolicyCatalog(t, testOptions(t), basePolicy(t))
	dev, ops := groupViewer(c.Catalog, "dev"), groupViewer(c.Catalog, "ops")

	devList, err := c.List(context.Background(), dev)
	require.NoError(t, err)
	opsList, err := c.List(context.Background(), ops)
	require.NoError(t, err)
	adminList, err := c.List(context.Background(), policyAdmin(c.Catalog))
	require.NoError(t, err)
	assert.Equal(t, []string{"prod", uuidA, "staging"}, infoKeys(devList))
	assert.Equal(t, []string{uuidB, "staging"}, infoKeys(opsList))
	assert.Equal(t, []string{"prod", uuidA, uuidB, "staging"}, infoKeys(adminList))

	devSub, devSnapshot := subscribe(t, c.Catalog, dev)
	opsSub, opsSnapshot := subscribe(t, c.Catalog, ops)
	assert.Equal(t, []string{"prod", uuidA, "staging"}, keysOf(devSnapshot))
	assert.Equal(t, []string{uuidB, "staging"}, keysOf(opsSnapshot))

	_, err = c.Get(context.Background(), ops, "prod")
	assert.ErrorIs(t, err, ErrNotFound, "an invisible member answers like an absent one")
	_, err = c.Get(context.Background(), dev, "prod")
	assert.NoError(t, err)

	require.NoError(t, agentSink.Upsert(agent(t, uuidA, "edge", pbv1.ClusterPhase_CLUSTER_PHASE_ERROR), pbv1.ClusterUpdate_CHANGE_TYPE_UNSPECIFIED))
	update := next(t, devSub)
	assert.Equal(t, pbv1.ClusterUpdate_MODIFIED, update.GetAction())
	assert.Equal(t, uuidA, update.GetCluster().GetId())
	expectQuiet(t, opsSub)
}

func TestSetPolicy_PersonalAddedRemovedOnlyWhereVisibilityChanged(t *testing.T) {
	c, _, _ := startPolicyCatalog(t, testOptions(t), basePolicy(t))
	devSub, _ := subscribe(t, c.Catalog, groupViewer(c.Catalog, "dev"))
	opsSub, _ := subscribe(t, c.Catalog, groupViewer(c.Catalog, "ops"))
	bothSub, _ := subscribe(t, c.Catalog, groupViewer(c.Catalog, "dev", "ops"))
	adminSub, _ := subscribe(t, c.Catalog, policyAdmin(c.Catalog))
	legacySub, _ := subscribe(t, c.Catalog, nonAdmin) // no policy source: AdminOnlyAgents

	c.SetPolicy(policySnapshot(t,
		groupsPolicy("prod", providerDirect, "ops"),
		groupsPolicy(uuidA, providerAgent, "dev", "ops"),
		groupsPolicy(uuidB, providerAgent, "ops")))

	assert.Equal(t, []string{"REMOVED prod"}, actionKeys(t, devSub, 1))
	expectQuiet(t, devSub)
	opsUpdates := actionKeys(t, opsSub, 2)
	assert.Equal(t, []string{"ADDED prod", "ADDED " + uuidA}, opsUpdates, "key order")
	expectQuiet(t, opsSub)
	expectQuiet(t, bothSub) // saw prod, A, B before and after
	expectQuiet(t, adminSub)
	expectQuiet(t, legacySub)

	// The ADDED record is the canonical one (resolved name included).
	c.SetPolicy(policySnapshot(t, groupsPolicy(uuidA, providerAgent, "dev")))
	update := next(t, devSub)
	assert.Equal(t, pbv1.ClusterUpdate_ADDED, update.GetAction())
	assert.Equal(t, "prod", update.GetCluster().GetId(), "prod back to the default")
	assert.Equal(t, "name-prod", update.GetCluster().GetName())
}

func TestSetPolicy_OrderedAfterQueuedDeltas(t *testing.T) {
	c, _, agentSink := startPolicyCatalog(t, testOptions(t), basePolicy(t))
	devSub, _ := subscribe(t, c.Catalog, groupViewer(c.Catalog, "dev"))

	require.NoError(t, agentSink.Upsert(agent(t, uuidA, "edge", pbv1.ClusterPhase_CLUSTER_PHASE_ERROR), pbv1.ClusterUpdate_CHANGE_TYPE_UNSPECIFIED))
	c.SetPolicy(policySnapshot(t, groupsPolicy("prod", providerDirect, "dev"))) // A back to admin-only
	require.NoError(t, agentSink.Upsert(agent(t, uuidA, "edge", pbv1.ClusterPhase_CLUSTER_PHASE_ACTIVE), pbv1.ClusterUpdate_CHANGE_TYPE_UNSPECIFIED))

	assert.Equal(t, []string{"MODIFIED " + uuidA, "REMOVED " + uuidA}, actionKeys(t, devSub, 2))
	expectQuiet(t, devSub) // the later change is computed under the new policy
}

func TestSetPolicy_OverflowTerminatesOnlyTheSlowSubscriber(t *testing.T) {
	opts := testOptions(t)
	opts.DeltaBufferSize = 1
	c, _, _ := startPolicyCatalog(t, opts, basePolicy(t))
	devSub, _ := subscribe(t, c.Catalog, groupViewer(c.Catalog, "dev"))
	opsSub, _ := subscribe(t, c.Catalog, groupViewer(c.Catalog, "ops"))

	c.SetPolicy(policySnapshot(t, groupsPolicy("prod", providerDirect, "admins"), groupsPolicy(uuidB, providerAgent, "ops")))

	ctx, cancel := context.WithTimeout(context.Background(), testWait)
	defer cancel()
	_, err := devSub.Next(ctx, nil)
	require.ErrorIs(t, err, ErrSubscriberOverflow, "two REMOVED do not fit one slot")
	assert.Equal(t, codes.ResourceExhausted, status.Code(ToStatus(err)))
	expectQuiet(t, opsSub)
}

func TestSetPolicy_OutsideAnEpochAndIntoTheNextEpoch(t *testing.T) {
	directs := newFakeSource(pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT, false, []Entry{direct(t, "prod")})
	agents := newFakeSource(pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE, true, []Entry{agent(t, uuidA, "edge", pbv1.ClusterPhase_CLUSTER_PHASE_ACTIVE)})
	c, err := New(testOptions(t), directs, agents)
	require.NoError(t, err)
	dev, ops := groupViewer(c, "dev"), groupViewer(c, "ops")

	c.SetPolicy(policySnapshot(t, groupsPolicy(uuidA, providerAgent, "dev"))) // before the first epoch
	first := startEpoch(t, c)
	directs.sink(t)
	agents.sink(t)
	list, err := c.List(context.Background(), dev)
	require.NoError(t, err)
	assert.Equal(t, []string{"prod", uuidA}, infoKeys(list))
	first.stop(t)

	changed := policySnapshot(t, groupsPolicy(uuidA, providerAgent, "ops"))
	c.SetPolicy(changed) // between epochs: nothing to fan out, nothing breaks
	assert.Same(t, changed, c.Policy())

	startEpoch(t, c)
	directs.sink(t)
	agents.sink(t)
	list, err = c.List(context.Background(), dev)
	require.NoError(t, err)
	assert.Equal(t, []string{"prod"}, infoKeys(list), "the new epoch starts with the current policy")
	list, err = c.List(context.Background(), ops)
	require.NoError(t, err)
	assert.Equal(t, []string{"prod", uuidA}, infoKeys(list))
}

func TestPolicy_ProgressOnlyToViewersSeeingEveryDirectMember(t *testing.T) {
	c, directSink, _ := startPolicyCatalog(t, testOptions(t), basePolicy(t))
	devSub, _ := subscribe(t, c.Catalog, groupViewer(c.Catalog, "dev"))
	opsSub, _ := subscribe(t, c.Catalog, groupViewer(c.Catalog, "ops")) // prod is hidden from ops
	adminSub, _ := subscribe(t, c.Catalog, policyAdmin(c.Catalog))
	legacySub, _ := subscribe(t, c.Catalog, nonAdmin)
	progress := func(done int32) { directSink.Progress(&pbv1.ValidationProgress{Done: done, Total: 9}) }
	expectProgress := func(s *Subscription, done int32) {
		t.Helper()
		update := next(t, s)
		require.Equal(t, pbv1.ClusterUpdate_VALIDATION_PROGRESS, update.GetAction())
		assert.Equal(t, done, update.GetProgress().GetDone())
	}

	progress(1)
	for _, s := range []*Subscription{devSub, adminSub, legacySub} {
		expectProgress(s, 1)
	}
	expectQuiet(t, opsSub)

	// The policy shows ops every direct member: progress reaches it.
	c.SetPolicy(policySnapshot(t, groupsPolicy(uuidA, providerAgent, "dev")))
	assert.Equal(t, []string{"ADDED prod", "REMOVED " + uuidB}, actionKeys(t, opsSub, 2))
	progress(2)
	for _, s := range []*Subscription{devSub, opsSub, adminSub, legacySub} {
		expectProgress(s, 2)
	}

	// A new direct member hidden from dev (its entry predates it) withdraws
	// progress from dev until it is gone again.
	c.SetPolicy(policySnapshot(t, groupsPolicy(uuidA, providerAgent, "dev"), modePolicy("vault", providerDirect, visibility.ModeAdminOnly)))
	require.NoError(t, directSink.Upsert(direct(t, "vault"), pbv1.ClusterUpdate_CHANGE_TYPE_UNSPECIFIED))
	assert.Equal(t, []string{"ADDED vault"}, actionKeys(t, adminSub, 1))
	progress(3)
	expectProgress(adminSub, 3)
	expectQuiet(t, devSub)
	directSink.Remove("vault")
	assert.Equal(t, []string{"REMOVED vault"}, actionKeys(t, adminSub, 1))
	progress(4)
	expectProgress(devSub, 4)
}

// TestSetPolicy_LeavesLeaderMachineryUntouched: the policy is a projection,
// not a view mutation — the canonical view, the discovery tracker, the health
// monitor and the tunnel census stay exactly as they were.
func TestSetPolicy_LeavesLeaderMachineryUntouched(t *testing.T) {
	// One check and one census at the start, then nothing on a timer: any
	// difference between the two captures is the policy change's doing.
	census := &fakeCensus{expected: 2, connected: map[string]int{healthAgentA: 1}}
	opts := healthOptions(t, newFakeHealthClients())
	opts.Health.Interval, opts.Health.RetryInterval, opts.Health.Freshness = time.Hour, time.Hour, time.Hour
	opts.Tunnels = TunnelOptions{Source: census, Interval: time.Hour}
	h := startHealthCatalog(t, opts, agent(t, healthAgentA, "alpha", pbv1.ClusterPhase_CLUSTER_PHASE_ACTIVE))
	h.SetPolicy(policySnapshot(t, groupsPolicy(healthAgentA, providerAgent, "dev")))
	h.waitStatus(t, healthAgentA, pbv1.ClusterStatus_CLUSTER_STATUS_HEALTHY)
	waitTunnelReplicas(t, h, healthAgentA, replicas(2, 1))
	devSub, _ := subscribe(t, h.Catalog, groupViewer(h.Catalog, "dev"))
	opsSub, _ := subscribe(t, h.Catalog, groupViewer(h.Catalog, "ops"))

	before := captureMachinery(h.Catalog)
	h.SetPolicy(policySnapshot(t, groupsPolicy(healthAgentA, providerAgent, "ops")))
	after := captureMachinery(h.Catalog)

	assert.Equal(t, []string{"REMOVED " + healthAgentA}, actionKeys(t, devSub, 1))
	update := next(t, opsSub)
	assert.Equal(t, pbv1.ClusterUpdate_ADDED, update.GetAction())
	assert.Equal(t, uint32(1), update.GetCluster().GetTunnelReplicas().GetConnected(), "the ADDED record carries the census")

	require.Len(t, after.view, len(before.view))
	for key, record := range before.view {
		assert.Same(t, record, after.view[key], "record %s was rebuilt", key)
	}
	assert.NotNil(t, before.tunnels)
	assert.Same(t, before.tunnels, after.tunnels, "census state")
	assert.Equal(t, before.discoveryGens, after.discoveryGens, "discovery tracker")
	assert.Equal(t, before.healthGens, after.healthGens, "health monitor")
}

// machinery is the observable state of the leader-side consumers of the view.
type machinery struct {
	view          map[string]*pbv1.Cluster
	tunnels       *tunnelCensus
	discoveryGens map[string]uint64
	healthGens    map[string]uint64
}

func captureMachinery(c *Catalog) machinery {
	c.mu.RLock()
	defer c.mu.RUnlock()
	state := c.state
	m := machinery{view: map[string]*pbv1.Cluster{}, tunnels: state.tunnels, discoveryGens: map[string]uint64{}, healthGens: map[string]uint64{}}
	for key, record := range state.view {
		m.view[key] = record // pointer identity: nothing was rebuilt
	}
	state.discovery.mu.Lock()
	for key, member := range state.discovery.members {
		m.discoveryGens[key] = member.gen
	}
	state.discovery.mu.Unlock()
	state.health.mu.Lock()
	for key, member := range state.health.members {
		m.healthGens[key] = member.gen
	}
	state.health.mu.Unlock()
	return m
}

// TestPolicy_GroupViewerKeepsTunnelReplicasAndStatusOnly (the tunnel census
// through the projection): a non-admin shown an agent by its group gets the census
// changes as MODIFIED / STATUS_ONLY with tunnel_replicas intact.
func TestPolicy_GroupViewerKeepsTunnelReplicasAndStatusOnly(t *testing.T) {
	census := &fakeCensus{expected: 2, connected: map[string]int{healthAgentA: 1}}
	h := startHealthCatalog(t, censusOptions(t, census), agent(t, healthAgentA, "alpha", pbv1.ClusterPhase_CLUSTER_PHASE_ACTIVE))
	h.SetPolicy(policySnapshot(t, groupsPolicy(healthAgentA, providerAgent, "dev")))
	waitTunnelReplicas(t, h, healthAgentA, replicas(2, 1))
	devSub, snapshot := subscribe(t, h.Catalog, groupViewer(h.Catalog, "dev"))
	require.Equal(t, []string{"prod", healthAgentA}, keysOf(snapshot))
	assert.Equal(t, uint32(1), snapshot[1].GetTunnelReplicas().GetConnected())

	census.set(2, map[string]int{healthAgentA: 0}, nil)
	update := next(t, devSub)
	assert.Equal(t, pbv1.ClusterUpdate_MODIFIED, update.GetAction())
	assert.Equal(t, pbv1.ClusterUpdate_CHANGE_TYPE_STATUS_ONLY, update.GetChangeType())
	assert.Equal(t, uint32(2), update.GetCluster().GetTunnelReplicas().GetExpected())
	assert.Equal(t, uint32(0), update.GetCluster().GetTunnelReplicas().GetConnected())
}

// TestPolicy_GroupViewerGetsRealAgentHealth (health through the projection):
// ProbeAgent / TriggerAgentHealth act for a non-admin the policy shows the
// agent to, and keep the syntactic answer for anyone else.
func TestPolicy_GroupViewerGetsRealAgentHealth(t *testing.T) {
	clients := newFakeHealthClients()
	h := startHealthCatalog(t, healthOptions(t, clients), agent(t, healthAgentA, "alpha", pbv1.ClusterPhase_CLUSTER_PHASE_ACTIVE))
	h.SetPolicy(policySnapshot(t, groupsPolicy(healthAgentA, providerAgent, "dev")))
	dev, ops := groupViewer(h.Catalog, "dev"), groupViewer(h.Catalog, "ops")

	_, probed := h.ProbeAgent(context.Background(), ops, healthAgentA)
	assert.False(t, probed, "ops is not shown the agent: syntactic answer")
	assert.False(t, h.TriggerAgentHealth(ops, healthAgentA))
	assert.Zero(t, h.TriggerAllAgentHealth(ops))

	probe, probed := h.ProbeAgent(context.Background(), dev, healthAgentA)
	require.True(t, probed, "dev is shown the agent by its group")
	assert.Equal(t, pbv1.ClusterStatus_CLUSTER_STATUS_HEALTHY, probe.Status)
}

// The hub-wide default opens agents nobody wrote an entry
// for: a viewer it shows them to expects the registry, and a change of the
// default reaches open subscriptions as any policy change does.
func TestSetPolicy_TheDefaultMovesEveryClusterWithoutAnEntry(t *testing.T) {
	withDefault := func(def string) *visibility.Snapshot {
		return snapshotOfDocument(t, []byte(`{"schemaVersion":1,`+def+`"clusters":{"prod":{"provider":"direct","mode":"groups","groups":["ops"]},"`+
			uuidB+`":{"provider":"agent","mode":"admin-only"}}}`))
	}
	c, _, _ := startPolicyCatalog(t, testOptions(t), withDefault(""))
	dev := groupViewer(c.Catalog, "dev")
	devSub, snapshot := subscribe(t, c.Catalog, dev)
	opsSub, _ := subscribe(t, c.Catalog, groupViewer(c.Catalog, "ops"))
	assert.Equal(t, []string{"staging"}, keysOf(snapshot))
	assert.False(t, dev.SeesProvider(pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE))

	c.SetPolicy(withDefault(`"default":{"mode":"groups","groups":["dev"]},`))
	assert.Equal(t, []string{"ADDED " + uuidA}, actionKeys(t, devSub, 1), "not prod or B: they have entries")
	assert.Equal(t, []string{"REMOVED staging"}, actionKeys(t, opsSub, 1), "a direct cluster closes to the others")
	expectQuiet(t, devSub)
	expectQuiet(t, opsSub)
	assert.True(t, dev.SeesProvider(pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE))
	assert.False(t, groupViewer(c.Catalog, "ops").SeesProvider(pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE))

	c.SetPolicy(withDefault(""))
	assert.Equal(t, []string{"REMOVED " + uuidA}, actionKeys(t, devSub, 1))
	assert.Equal(t, []string{"ADDED staging"}, actionKeys(t, opsSub, 1))
}
