// tunnel_replicas_test.go pins the gateway replica census of agent tunnels:
// only an ACTIVE agent holding fewer tunnels than expected carries
// the counts, a change is published as STATUS_ONLY, a replica restart is quiet
// for whole agents, a failed census withdraws the counts, neither a rebuilt
// record nor a health update drops them, a marked cluster the census sees
// connected gets its stale "agent upgrade required" mark cleared, a cluster
// whose agent is connected again after none counts as returned and one
// connected to no replica any more as departed, which checks it at once.
package catalog

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/registry"
)

type fakeCensus struct {
	mu        sync.Mutex
	expected  int
	connected map[string]int
	err       error
}

func (f *fakeCensus) Census(context.Context) (registry.LiveTunnelReport, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	connected := map[string]int{}
	for key, count := range f.connected {
		connected[key] = count
	}
	return registry.LiveTunnelReport{Expected: f.expected, Connected: connected}, f.err
}

func (f *fakeCensus) set(expected int, connected map[string]int, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.expected, f.connected, f.err = expected, connected, err
}

func censusOptions(t *testing.T, census TunnelCensusSource) Options {
	opts := testOptions(t)
	opts.Tunnels = TunnelOptions{Source: census, Interval: 10 * time.Millisecond}
	return opts
}

func replicas(expected, connected uint32) *pbv1.TunnelReplicas {
	return &pbv1.TunnelReplicas{Expected: expected, Connected: connected}
}

func waitTunnelReplicas(t *testing.T, h *healthCatalog, key string, want *pbv1.TunnelReplicas) {
	t.Helper()
	require.Eventually(t, func() bool {
		return proto.Equal(h.record(t, key).GetTunnelReplicas(), want)
	}, testWait, time.Millisecond, "%s never carried %v", key, want)
}

func TestTunnelCensus_PartialLossOfActiveAgentsOnly(t *testing.T) {
	census := &fakeCensus{expected: 3, connected: map[string]int{"rc-a": 2, "rc-b": 3, "rc-c": 1, "rc-gone": 3}}
	h := startHealthCatalog(t, censusOptions(t, census),
		agent(t, "rc-a", "alpha", pbv1.ClusterPhase_CLUSTER_PHASE_ACTIVE),
		agent(t, "rc-b", "beta", pbv1.ClusterPhase_CLUSTER_PHASE_ACTIVE),
		agent(t, "rc-c", "gamma", pbv1.ClusterPhase_CLUSTER_PHASE_PENDING))
	waitTunnelReplicas(t, h, "rc-a", replicas(3, 2))
	require.Nil(t, h.record(t, "rc-b").GetTunnelReplicas(), "an agent on every replica carries nothing")
	require.Nil(t, h.record(t, "rc-c").GetTunnelReplicas(), "a PENDING agent has no tunnel counts")
	require.Nil(t, h.record(t, "prod").GetTunnelReplicas(), "a direct cluster has no tunnel counts")
}

func TestTunnelCensus_ChangesAreStatusOnlyAndFailureWithdraws(t *testing.T) {
	census := &fakeCensus{expected: 2, connected: map[string]int{"rc-a": 1}}
	h := startHealthCatalog(t, censusOptions(t, census), agent(t, "rc-a", "alpha", pbv1.ClusterPhase_CLUSTER_PHASE_ACTIVE))
	waitTunnelReplicas(t, h, "rc-a", replicas(2, 1))
	subscription, _ := subscribe(t, h.Catalog, admin)

	census.set(2, map[string]int{"rc-a": 0}, nil)
	update := next(t, subscription)
	require.Equal(t, pbv1.ClusterUpdate_MODIFIED, update.GetAction())
	require.Equal(t, pbv1.ClusterUpdate_CHANGE_TYPE_STATUS_ONLY, update.GetChangeType())
	require.True(t, proto.Equal(replicas(2, 0), update.GetCluster().GetTunnelReplicas()))

	census.set(2, map[string]int{"rc-a": 2}, nil) // whole again: the field goes away
	update = next(t, subscription)
	require.Equal(t, pbv1.ClusterUpdate_CHANGE_TYPE_STATUS_ONLY, update.GetChangeType())
	require.Nil(t, update.GetCluster().GetTunnelReplicas())

	census.set(2, map[string]int{"rc-a": 1}, nil)
	require.True(t, proto.Equal(replicas(2, 1), next(t, subscription).GetCluster().GetTunnelReplicas()))
	census.set(0, nil, errors.New("no gateway replica answered"))
	update = next(t, subscription)
	require.Nil(t, update.GetCluster().GetTunnelReplicas(), "a failed census must not leave stale counts")
}

// A replica restart changes what every agent can reach at once; agents that
// are whole before and after must publish nothing (one event per
// agent would overflow the subscribers' buffers).
func TestTunnelCensus_ReplicaRestartIsQuietForWholeAgents(t *testing.T) {
	agents := []Entry{}
	whole := map[string]int{}
	for _, id := range []string{"rc-a", "rc-b", "rc-c", "rc-d"} {
		agents = append(agents, agent(t, id, id, pbv1.ClusterPhase_CLUSTER_PHASE_ACTIVE))
		whole[id] = 3
	}
	census := &fakeCensus{expected: 3, connected: whole}
	h := startHealthCatalog(t, censusOptions(t, census), agents...)
	time.Sleep(30 * time.Millisecond) // a few census rounds
	subscription, _ := subscribe(t, h.Catalog, admin)

	down := map[string]int{"rc-a": 2, "rc-b": 2, "rc-c": 2, "rc-d": 2}
	census.set(2, down, nil) // one replica restarting: each agent still on the other two
	expectQuiet(t, subscription)
	census.set(3, whole, nil)
	expectQuiet(t, subscription)
}

func TestTunnelCensus_SurvivesRebuildAndPhaseChange(t *testing.T) {
	census := &fakeCensus{expected: 2, connected: map[string]int{"rc-a": 1}}
	h := startHealthCatalog(t, censusOptions(t, census), agent(t, "rc-a", "alpha", pbv1.ClusterPhase_CLUSTER_PHASE_ACTIVE))
	waitTunnelReplicas(t, h, "rc-a", replicas(2, 1))

	h.upsert(t, "rc-a", "alpha-renamed", pbv1.ClusterPhase_CLUSTER_PHASE_ACTIVE) // re-resolves the view
	require.True(t, proto.Equal(replicas(2, 1), h.record(t, "rc-a").GetTunnelReplicas()), "rebuilding the record dropped the counts")

	h.upsert(t, "rc-a", "alpha-renamed", pbv1.ClusterPhase_CLUSTER_PHASE_REVOKED)
	require.Nil(t, h.record(t, "rc-a").GetTunnelReplicas(), "a REVOKED agent kept its tunnel counts")
}

func TestWithHealthKeepsTunnelReplicas(t *testing.T) {
	record := &pbv1.Cluster{
		Id: "rc-a", Provider: pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE, Phase: pbv1.ClusterPhase_CLUSTER_PHASE_ACTIVE,
		TunnelReplicas: replicas(3, 2),
	}
	out := withHealth(record, agentHealth{status: pbv1.ClusterStatus_CLUSTER_STATUS_HEALTHY})
	require.True(t, proto.Equal(replicas(3, 2), out.GetTunnelReplicas()))
	require.Same(t, record, withTunnelReplicas(record, replicas(3, 2)), "an unchanged count must keep the record")
	require.Nil(t, withTunnelReplicas(record, nil).GetTunnelReplicas())
	require.NotNil(t, record.GetTunnelReplicas(), "withTunnelReplicas mutated the shared record")
}

type fakeMarks struct {
	mu      sync.Mutex
	cleared []string
}

func (f *fakeMarks) ClearAgentUpgradeRequired(_ context.Context, clusterID string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cleared = append(f.cleared, clusterID)
	return true, nil
}

func (f *fakeMarks) clearedOnce(clusterID string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, cleared := range f.cleared {
		if cleared == clusterID {
			return true
		}
	}
	return false
}

// A marked cluster the census sees connected has a stale mark: only an agent
// on the current tunnel protocol connects. An unmarked or an
// unconnected one is left alone.
func TestTunnelCensus_ClearsStaleUpgradeMarks(t *testing.T) {
	census := &fakeCensus{expected: 3, connected: map[string]int{"rc-new": 2, "rc-fine": 3}}
	marks := &fakeMarks{}
	opts := censusOptions(t, census)
	opts.Tunnels.Marks = marks
	marked := func(id string) Entry {
		entry, err := AgentEntry(AgentRecord{ClusterID: id, DisplayName: id, Phase: pbv1.ClusterPhase_CLUSTER_PHASE_ACTIVE, UpgradeRequired: true})
		require.NoError(t, err)
		return entry
	}
	startHealthCatalog(t, opts, marked("rc-new"), marked("rc-old"), agent(t, "rc-fine", "fine", pbv1.ClusterPhase_CLUSTER_PHASE_ACTIVE))
	require.Eventually(t, func() bool { return marks.clearedOnce("rc-new") }, testWait, time.Millisecond)
	time.Sleep(30 * time.Millisecond) // a few more rounds
	require.False(t, marks.clearedOnce("rc-old"), "a cluster no replica holds kept its mark cleared")
	require.False(t, marks.clearedOnce("rc-fine"), "an unmarked cluster was cleared")
}

func TestTunnelOptionsNeedAnInterval(t *testing.T) {
	opts := testOptions(t)
	opts.Tunnels = TunnelOptions{Source: &fakeCensus{}}
	_, err := New(opts)
	require.Error(t, err)
}

// A cluster counts as returned when this round sees its agent and the previous
// answered round saw none, as departed when the previous round saw it and this
// one sees none; the epoch's first round names none.
func TestConnectivityChangesAreReturnsAndDepartures(t *testing.T) {
	require.Equal(t, agentChanges{}, connectivityChanges(nil, map[string]int{"rc-a": 2}), "no previous round")
	previous := map[string]int{"rc-whole": 3, "rc-partial": 1, "rc-gone": 2, "rc-left": 1, "rc-away": 0}
	connected := map[string]int{"rc-whole": 3, "rc-partial": 2, "rc-back": 1, "rc-also": 3, "rc-left": 0}
	require.Equal(t, agentChanges{
		returned: []string{"rc-also", "rc-back"},
		departed: []string{"rc-gone", "rc-left"},
	}, connectivityChanges(previous, connected))
}

// A healthy cluster whose agent left every replica is checked at once, not
// after the health interval — also when the census failed in between (the
// failed round keeps the last answered counts); an unchanged round checks
// nothing.
func TestTunnelCensus_DepartedAgentIsCheckedAtOnce(t *testing.T) {
	clients := newFakeHealthClients()
	opts := healthOptions(t, clients)
	opts.Health.Interval, opts.Health.Freshness = time.Hour, 2*time.Hour
	census := &fakeCensus{expected: 1, connected: map[string]int{"rc-a": 1}}
	opts.Tunnels = TunnelOptions{Source: census, Interval: 10 * time.Millisecond}
	h := startHealthCatalog(t, opts, agent(t, "rc-a", "alpha", pbv1.ClusterPhase_CLUSTER_PHASE_ACTIVE))
	h.waitStatus(t, "rc-a", statusHealthy)
	time.Sleep(30 * time.Millisecond) // a few rounds with the agent connected
	probes := clients.count(clients.probes, "rc-a")

	census.set(0, nil, errors.New("no gateway replica answered"))
	time.Sleep(30 * time.Millisecond)
	require.Equal(t, probes, clients.count(clients.probes, "rc-a"), "a failed census checks nothing")
	census.set(1, map[string]int{"rc-a": 0}, nil)
	require.Eventually(t, func() bool { return clients.count(clients.probes, "rc-a") == probes+1 },
		testWait, time.Millisecond, "the departure was not checked")
	time.Sleep(50 * time.Millisecond)
	require.Equal(t, probes+1, clients.count(clients.probes, "rc-a"), "a round without a change checked again")
}
