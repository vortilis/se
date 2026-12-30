// source_test.go covers the Sink contract: Replace as a full snapshot with
// computed removals, pass-through vs suppressed unchanged MODIFIED (the
// per-source switch), change-type handling and entry validation.
package catalog

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
)

// TestSuppression_OnlyForSourcesThatAskForIt drives an identical Upsert of an
// unchanged member through a suppressing (registry-like) and a
// non-suppressing (kubeconfig-like) source.
func TestSuppression_OnlyForSourcesThatAskForIt(t *testing.T) {
	cluster := directCluster("a")
	cluster.Status = pbv1.ClusterStatus_CLUSTER_STATUS_UNHEALTHY
	directs := newFakeSource(pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT, false, []Entry{directEntry(t, cluster)})
	agents := newFakeSource(pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE, true, []Entry{agent(t, uuidA, "prod", pbv1.ClusterPhase_CLUSTER_PHASE_ACTIVE)})
	c := startCatalog(t, testOptions(t), directs, agents)
	directSink, agentSink := directs.sink(t), agents.sink(t)
	sub, _ := subscribe(t, c.Catalog, admin)

	// Registry noise: same public projection → nothing, however often.
	for i := 0; i < 3; i++ {
		require.NoError(t, agentSink.Upsert(agent(t, uuidA, "prod", pbv1.ClusterPhase_CLUSTER_PHASE_ACTIVE), pbv1.ClusterUpdate_CHANGE_TYPE_UNSPECIFIED))
	}
	expectQuiet(t, sub)

	// Kubeconfig pass-through: the repeated still-UNHEALTHY MODIFIED arrives
	// every time with ClusterManager's change type.
	for i := 0; i < 2; i++ {
		require.NoError(t, directSink.Upsert(directEntry(t, cluster), pbv1.ClusterUpdate_CHANGE_TYPE_STATUS_ONLY))
		update := next(t, sub)
		assert.Equal(t, pbv1.ClusterUpdate_MODIFIED, update.GetAction())
		assert.Equal(t, pbv1.ClusterUpdate_CHANGE_TYPE_STATUS_ONLY, update.GetChangeType())
		assert.Equal(t, pbv1.ClusterStatus_CLUSTER_STATUS_UNHEALTHY, update.GetCluster().GetStatus())
	}

	// A real registry change still publishes.
	require.NoError(t, agentSink.Upsert(agent(t, uuidA, "prod", pbv1.ClusterPhase_CLUSTER_PHASE_PENDING), pbv1.ClusterUpdate_CHANGE_TYPE_UNSPECIFIED))
	recovered := next(t, sub)
	assert.Equal(t, pbv1.ClusterUpdate_MODIFIED, recovered.GetAction())
	assert.Equal(t, pbv1.ClusterPhase_CLUSTER_PHASE_PENDING, recovered.GetCluster().GetPhase())
	expectQuiet(t, sub)
}

func TestSourceChangeType_PreservedForDirectModified(t *testing.T) {
	directs := newFakeSource(pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT, false, []Entry{direct(t, "a")})
	c := startCatalog(t, testOptions(t), directs)
	sink := directs.sink(t)
	sub, _ := subscribe(t, c.Catalog, nonAdmin)

	changed := directCluster("a")
	changed.Namespace = "other"
	require.NoError(t, sink.Upsert(directEntry(t, changed), pbv1.ClusterUpdate_CHANGE_TYPE_CONFIGURATION))
	update := next(t, sub)
	assert.Equal(t, pbv1.ClusterUpdate_CHANGE_TYPE_CONFIGURATION, update.GetChangeType(), "source classification wins")

	changed = directCluster("a")
	changed.Server = "https://moved"
	require.NoError(t, sink.Upsert(directEntry(t, changed), pbv1.ClusterUpdate_CHANGE_TYPE_UNSPECIFIED))
	update = next(t, sub)
	assert.Equal(t, pbv1.ClusterUpdate_CHANGE_TYPE_CONFIGURATION, update.GetChangeType(), "derived when the source gives none")
}

// TestReplace_ComputesRemovalsAndAdditions: any full snapshot replaces the
// source's set; a member missing from it is REMOVED, a new one ADDED, an
// unchanged one publishes nothing.
func TestReplace_ComputesRemovalsAndAdditions(t *testing.T) {
	agents := newFakeSource(pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE, true, []Entry{
		agent(t, uuidA, "a", pbv1.ClusterPhase_CLUSTER_PHASE_ACTIVE),
		agent(t, uuidB, "b", pbv1.ClusterPhase_CLUSTER_PHASE_ACTIVE),
	})
	c := startCatalog(t, testOptions(t), agents)
	sink := agents.sink(t)
	sub, snapshot := subscribe(t, c.Catalog, admin)
	require.Equal(t, []string{uuidA, uuidB}, keysOf(snapshot))

	require.NoError(t, sink.Replace([]Entry{
		agent(t, uuidB, "b", pbv1.ClusterPhase_CLUSTER_PHASE_ACTIVE),
		agent(t, uuidC, "c", pbv1.ClusterPhase_CLUSTER_PHASE_PENDING),
	}))
	removed := next(t, sub)
	added := next(t, sub)
	assert.Equal(t, pbv1.ClusterUpdate_REMOVED, removed.GetAction())
	assert.Equal(t, uuidA, removed.GetCluster().GetId())
	assert.Equal(t, pbv1.ClusterUpdate_ADDED, added.GetAction())
	assert.Equal(t, uuidC, added.GetCluster().GetId())
	expectQuiet(t, sub)
}

func TestSink_RejectsInvalidEntries(t *testing.T) {
	agents := newFakeSource(pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE, true, []Entry{})
	c := startCatalog(t, testOptions(t), agents)
	sink := agents.sink(t)

	assert.ErrorIs(t, sink.Upsert(direct(t, "a"), pbv1.ClusterUpdate_CHANGE_TYPE_UNSPECIFIED), ErrInvalidEntry, "wrong provider")
	assert.ErrorIs(t, sink.Upsert(Entry{}, pbv1.ClusterUpdate_CHANGE_TYPE_UNSPECIFIED), ErrInvalidEntry, "zero entry")
	dup := agent(t, uuidA, "a", pbv1.ClusterPhase_CLUSTER_PHASE_ACTIVE)
	assert.ErrorIs(t, sink.Replace([]Entry{dup, dup}), ErrInvalidEntry, "duplicate key")
	sink.Remove("unknown") // ignored

	_, snapshot := subscribe(t, c.Catalog, admin)
	assert.Empty(t, snapshot, "rejected calls change nothing")
}

func TestNew_ValidatesSources(t *testing.T) {
	opts := testOptions(t)
	_, err := New(opts,
		newFakeSource(pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT, false, nil),
		newFakeSource(pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT, false, nil))
	assert.Error(t, err, "one source per provider")
	_, err = New(opts, newFakeSource(pbv1.ClusterProvider_CLUSTER_PROVIDER_UNSPECIFIED, false, nil))
	assert.Error(t, err)
	_, err = New(opts, nil)
	assert.Error(t, err)

	for _, bad := range []Options{
		{DeltaBufferSize: 1, Logger: opts.Logger},
		{ReadyTimeout: opts.ReadyTimeout, Logger: opts.Logger},
		{ReadyTimeout: opts.ReadyTimeout, DeltaBufferSize: 1},
	} {
		_, err = New(bad)
		assert.Error(t, err)
	}
}
