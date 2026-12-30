// resolve_test.go covers the naming rule (suffixes, group disambiguation,
// order independence) and the key-collision rule, both on resolveView and
// through the catalog's event stream.
package catalog

import (
	"context"
	"math/rand"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
)

const (
	uuidA = "rc-aaaaaaaa-1111-2222-3333-444444444444"
	uuidB = "rc-bbbbbbbb-1111-2222-3333-444444444444"
	uuidC = "rc-cccccccc-1111-2222-3333-444444444444"
)

func agentRecords(records ...AgentRecord) map[string]AgentRecord {
	out := map[string]AgentRecord{}
	for _, r := range records {
		out[r.ClusterID] = r
	}
	return out
}

func directRecords(t *testing.T, keys ...string) map[string]*pbv1.Cluster {
	out := map[string]*pbv1.Cluster{}
	for _, key := range keys {
		out[key] = direct(t, key).direct
	}
	return out
}

func TestResolveView_NamingRule(t *testing.T) {
	active := pbv1.ClusterPhase_CLUSTER_PHASE_ACTIVE
	cases := []struct {
		name   string
		direct []string
		agents []AgentRecord
		want   map[string]string
	}{
		{
			name:   "display name when unique",
			direct: []string{"staging"},
			agents: []AgentRecord{{ClusterID: uuidA, DisplayName: "prod", Phase: active}},
			want:   map[string]string{uuidA: "prod"},
		},
		{
			name:   "collision with a direct context gets -agent",
			direct: []string{"homelab"},
			agents: []AgentRecord{{ClusterID: uuidA, DisplayName: "homelab"}},
			want:   map[string]string{uuidA: "homelab-agent"},
		},
		{
			name:   "several agents with one display name all get the uuid suffix",
			agents: []AgentRecord{{ClusterID: uuidA, DisplayName: "prod"}, {ClusterID: uuidB, DisplayName: "prod"}},
			want:   map[string]string{uuidA: "prod-agent-aaaaaaaa", uuidB: "prod-agent-bbbbbbbb"},
		},
		{
			name:   "direct already named x-agent forces the uuid suffix",
			direct: []string{"homelab", "homelab-agent"},
			agents: []AgentRecord{{ClusterID: uuidA, DisplayName: "homelab"}},
			want:   map[string]string{uuidA: "homelab-agent-aaaaaaaa"},
		},
		{
			name:   "a -agent candidate shared with another agent's display name splits the whole group",
			direct: []string{"x"},
			agents: []AgentRecord{{ClusterID: uuidA, DisplayName: "x"}, {ClusterID: uuidB, DisplayName: "x-agent"}, {ClusterID: uuidC, DisplayName: "y"}},
			want:   map[string]string{uuidA: "x-agent-aaaaaaaa", uuidB: "x-agent-agent-bbbbbbbb", uuidC: "y"},
		},
		{
			name:   "empty display name falls back to the key",
			agents: []AgentRecord{{ClusterID: uuidA}},
			want:   map[string]string{uuidA: uuidA},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			view, hidden := resolveView(directRecords(t, tc.direct...), agentRecords(tc.agents...))
			assert.Empty(t, hidden)
			for key, want := range tc.want {
				require.Contains(t, view, key)
				assert.Equal(t, want, view[key].GetName())
				assert.Equal(t, pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE, view[key].GetProvider())
			}
			assert.Len(t, view, len(tc.direct)+len(tc.agents))
		})
	}
}

// A suffix can itself be another agent's display name or a direct context.
// The first naming pass handles candidate groups, while the final reservation
// must keep every published label distinct regardless of insertion order.
func TestResolveView_FinalNamesStayUnique(t *testing.T) {
	active := pbv1.ClusterPhase_CLUSTER_PHASE_ACTIVE
	cases := []struct {
		name   string
		direct []string
		agents []AgentRecord
	}{
		{
			name:   "generated suffix equals another display name",
			direct: []string{"prod"},
			agents: []AgentRecord{
				{ClusterID: uuidA, DisplayName: "prod", Phase: active},
				{ClusterID: uuidB, DisplayName: "prod-agent", Phase: active},
				{ClusterID: uuidC, DisplayName: "prod-agent-aaaaaaaa", Phase: active},
			},
		},
		{
			name:   "direct owns the generated suffix",
			direct: []string{"prod", "prod-agent", "prod-agent-aaaaaaaa"},
			agents: []AgentRecord{{ClusterID: uuidA, DisplayName: "prod", Phase: active}},
		},
		{
			name: "two ids share their first eight hex digits",
			agents: []AgentRecord{
				{ClusterID: uuidA, DisplayName: "prod", Phase: active},
				{ClusterID: "rc-aaaaaaaa-2222-3333-4444-555555555555", DisplayName: "prod", Phase: active},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var reference map[string]string
			for round := 0; round < 5; round++ {
				view, hidden := resolveView(directRecords(t, tc.direct...), agentRecords(tc.agents...))
				require.Empty(t, hidden)
				labels := make(map[string]string, len(view))
				names := make(map[string]string, len(view))
				for key, record := range view {
					name := record.GetName()
					if previous, taken := names[name]; taken {
						t.Errorf("%q and %q have the same published name %q", previous, key, name)
					}
					names[name], labels[key] = key, name
				}
				if round == 0 {
					reference = labels
				} else {
					assert.Equal(t, reference, labels)
				}
			}
		})
	}
}

func TestResolveView_KeyCollisionDirectWins(t *testing.T) {
	view, hidden := resolveView(directRecords(t, uuidA), agentRecords(AgentRecord{ClusterID: uuidA, DisplayName: "prod"}))
	assert.Equal(t, pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT, view[uuidA].GetProvider())
	assert.Contains(t, hidden, uuidA)
	assert.Len(t, view, 1)
}

func TestResolveMembers_SameNamesSortedWithoutHidden(t *testing.T) {
	directs := directRecords(t, "prod", uuidC)
	members := ResolveMembers(
		[]*pbv1.Cluster{directs["prod"], directs[uuidC]},
		[]AgentRecord{{ClusterID: uuidB, DisplayName: "prod"}, {ClusterID: uuidA, DisplayName: "edge"}, {ClusterID: uuidC, DisplayName: "x"}},
	)
	var ids, names []string
	for _, member := range members {
		ids = append(ids, member.GetId())
		names = append(names, member.GetName())
	}
	// Sorted by key; uuidC's agent is hidden by the direct context of that key;
	// "prod" collides with a direct context and takes the suffix.
	assert.Equal(t, []string{"prod", uuidA, uuidB, uuidC}, ids)
	assert.Equal(t, "edge", names[1])
	assert.Equal(t, "prod-agent", names[2])
	assert.Equal(t, pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT, members[3].GetProvider())
}

func TestAgentUUIDPrefix(t *testing.T) {
	assert.Equal(t, "0f1e2d3c", agentUUIDPrefix("rc-0F1E2D3C-aaaa-bbbb-cccc-000000000001"))
	assert.Equal(t, "abcd1234", agentUUIDPrefix("rc-ab-cd-12-34-ff"), "dashes are skipped")
	assert.Equal(t, "ab", agentUUIDPrefix("rc-ab"))
}

// TestNaming_PermutationInvariant feeds the same members in every order of
// several shuffles through a real catalog: the published names are identical,
// which is what lets a new leader compute the same names from its snapshot.
func TestNaming_PermutationInvariant(t *testing.T) {
	directs := []string{"homelab", "prod", "prod-agent"}
	agents := []AgentRecord{
		{ClusterID: uuidA, DisplayName: "homelab"},
		{ClusterID: uuidB, DisplayName: "prod"},
		{ClusterID: uuidC, DisplayName: "prod"},
		{ClusterID: "rc-dddddddd-0000", DisplayName: "edge"},
		{ClusterID: "rc-eeeeeeee-0000", DisplayName: "edge-agent"},
	}
	var reference map[string]string
	rng := rand.New(rand.NewSource(510))
	for round := 0; round < 12; round++ {
		rng.Shuffle(len(directs), func(i, j int) { directs[i], directs[j] = directs[j], directs[i] })
		rng.Shuffle(len(agents), func(i, j int) { agents[i], agents[j] = agents[j], agents[i] })

		var directEntries, agentEntries []Entry
		for _, key := range directs {
			directEntries = append(directEntries, direct(t, key))
		}
		for _, record := range agents {
			agentEntries = append(agentEntries, agent(t, record.ClusterID, record.DisplayName, record.Phase))
		}
		c := startCatalog(t, testOptions(t),
			newFakeSource(pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT, false, directEntries),
			newFakeSource(pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE, true, agentEntries))
		_, snapshot := subscribe(t, c.Catalog, admin)
		names := namesByKey(snapshot)
		c.stop(t)

		if reference == nil {
			reference = names
			continue
		}
		assert.Equal(t, reference, names, "round %d", round)
	}
	assert.Equal(t, "homelab-agent", reference[uuidA])
	assert.Equal(t, "prod-agent-bbbbbbbb", reference[uuidB])
	assert.Equal(t, "prod-agent-cccccccc", reference[uuidC])
	assert.Equal(t, "edge", reference["rc-dddddddd-0000"])
	assert.Equal(t, "edge-agent", reference["rc-eeeeeeee-0000"])
}

// TestNaming_RenameIsModifiedMetadataSameKey: a direct context appearing with
// the agent's display name renames the agent to -agent as MODIFIED/METADATA
// under the unchanged rc-* key; its disappearance renames it back.
func TestNaming_RenameIsModifiedMetadataSameKey(t *testing.T) {
	directs := newFakeSource(pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT, false, []Entry{})
	agents := newFakeSource(pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE, true, []Entry{agent(t, uuidA, "homelab", pbv1.ClusterPhase_CLUSTER_PHASE_ACTIVE)})
	c := startCatalog(t, testOptions(t), directs, agents)
	directSink := directs.sink(t)
	agentSink := agents.sink(t)
	sub, snapshot := subscribe(t, c.Catalog, admin)
	require.Equal(t, "homelab", namesByKey(snapshot)[uuidA])

	require.NoError(t, directSink.Upsert(direct(t, "homelab"), pbv1.ClusterUpdate_CHANGE_TYPE_UNSPECIFIED))
	added := next(t, sub)
	renamed := next(t, sub)
	assert.Equal(t, pbv1.ClusterUpdate_ADDED, added.GetAction())
	assert.Equal(t, "homelab", added.GetCluster().GetId())
	assert.Equal(t, pbv1.ClusterUpdate_MODIFIED, renamed.GetAction())
	assert.Equal(t, pbv1.ClusterUpdate_CHANGE_TYPE_METADATA, renamed.GetChangeType())
	assert.Equal(t, uuidA, renamed.GetCluster().GetId())
	assert.Equal(t, "homelab-agent", renamed.GetCluster().GetName())

	// A display-name change of the agent itself is also MODIFIED/METADATA.
	require.NoError(t, agentSink.Upsert(agent(t, uuidA, "edge", pbv1.ClusterPhase_CLUSTER_PHASE_ACTIVE), pbv1.ClusterUpdate_CHANGE_TYPE_UNSPECIFIED))
	edge := next(t, sub)
	assert.Equal(t, pbv1.ClusterUpdate_MODIFIED, edge.GetAction())
	assert.Equal(t, pbv1.ClusterUpdate_CHANGE_TYPE_METADATA, edge.GetChangeType())
	assert.Equal(t, "edge", edge.GetCluster().GetName())

	// A phase change (revoke) is MODIFIED/METADATA with phase=REVOKED, not REMOVED.
	require.NoError(t, agentSink.Upsert(agent(t, uuidA, "edge", pbv1.ClusterPhase_CLUSTER_PHASE_REVOKED), pbv1.ClusterUpdate_CHANGE_TYPE_UNSPECIFIED))
	revoked := next(t, sub)
	assert.Equal(t, pbv1.ClusterUpdate_MODIFIED, revoked.GetAction())
	assert.Equal(t, pbv1.ClusterUpdate_CHANGE_TYPE_METADATA, revoked.GetChangeType())
	assert.Equal(t, pbv1.ClusterPhase_CLUSTER_PHASE_REVOKED, revoked.GetCluster().GetPhase())
	expectQuiet(t, sub)
}

// TestKeyCollision_TransitionsPerViewer: a kubeconfig context literally equal
// to rc-<uuid> appears and disappears while the agent exists. The admin sees
// MODIFIED/CONFIGURATION under the same key both ways; the non-admin, who
// cannot see the agent, sees ADDED of the direct record and then REMOVED.
func TestKeyCollision_TransitionsPerViewer(t *testing.T) {
	directs := newFakeSource(pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT, false, []Entry{})
	agents := newFakeSource(pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE, true, []Entry{agent(t, uuidA, "prod", pbv1.ClusterPhase_CLUSTER_PHASE_ACTIVE)})
	c := startCatalog(t, testOptions(t), directs, agents)
	directSink := directs.sink(t)
	agents.sink(t)
	adminSub, adminSnapshot := subscribe(t, c.Catalog, admin)
	userSub, userSnapshot := subscribe(t, c.Catalog, nonAdmin)
	require.Equal(t, []string{uuidA}, keysOf(adminSnapshot))
	require.Empty(t, userSnapshot)

	// agent → direct
	require.NoError(t, directSink.Upsert(direct(t, uuidA), pbv1.ClusterUpdate_CHANGE_TYPE_UNSPECIFIED))
	toDirect := next(t, adminSub)
	assert.Equal(t, pbv1.ClusterUpdate_MODIFIED, toDirect.GetAction())
	assert.Equal(t, pbv1.ClusterUpdate_CHANGE_TYPE_CONFIGURATION, toDirect.GetChangeType())
	assert.Equal(t, uuidA, toDirect.GetCluster().GetId())
	assert.Equal(t, pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT, toDirect.GetCluster().GetProvider())
	userAdded := next(t, userSub)
	assert.Equal(t, pbv1.ClusterUpdate_ADDED, userAdded.GetAction())
	assert.Equal(t, pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT, userAdded.GetCluster().GetProvider())

	got, err := c.Get(context.Background(), admin, uuidA)
	require.NoError(t, err)
	assert.Equal(t, pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT, got.GetProvider(), "direct wins the key")

	// direct → agent
	directSink.Remove(uuidA)
	toAgent := next(t, adminSub)
	assert.Equal(t, pbv1.ClusterUpdate_MODIFIED, toAgent.GetAction())
	assert.Equal(t, pbv1.ClusterUpdate_CHANGE_TYPE_CONFIGURATION, toAgent.GetChangeType())
	assert.Equal(t, pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE, toAgent.GetCluster().GetProvider())
	assert.Equal(t, "prod", toAgent.GetCluster().GetName())
	userRemoved := next(t, userSub)
	assert.Equal(t, pbv1.ClusterUpdate_REMOVED, userRemoved.GetAction())
	assert.Equal(t, uuidA, userRemoved.GetCluster().GetId())

	expectQuiet(t, adminSub)
	expectQuiet(t, userSub)
}

// TestKeyCollision_HiddenAgentChangesArePrivate: while hidden, agent updates
// publish nothing; the direct record owns the key.
func TestKeyCollision_HiddenAgentChangesArePrivate(t *testing.T) {
	directs := newFakeSource(pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT, false, []Entry{direct(t, uuidA)})
	agents := newFakeSource(pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE, false, []Entry{agent(t, uuidA, "prod", pbv1.ClusterPhase_CLUSTER_PHASE_PENDING)})
	c := startCatalog(t, testOptions(t), directs, agents)
	directs.sink(t)
	agentSink := agents.sink(t)
	sub, snapshot := subscribe(t, c.Catalog, admin)
	require.Len(t, snapshot, 1)
	require.Equal(t, pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT, snapshot[0].GetProvider())

	// Even a non-suppressing source does not force a MODIFIED for a hidden key.
	require.NoError(t, agentSink.Upsert(agent(t, uuidA, "prod", pbv1.ClusterPhase_CLUSTER_PHASE_ACTIVE), pbv1.ClusterUpdate_CHANGE_TYPE_UNSPECIFIED))
	require.NoError(t, agentSink.Upsert(agent(t, uuidA, "renamed", pbv1.ClusterPhase_CLUSTER_PHASE_ACTIVE), pbv1.ClusterUpdate_CHANGE_TYPE_UNSPECIFIED))
	expectQuiet(t, sub)
}
