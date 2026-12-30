// tunnel_replicas.go publishes a partial loss of an ACTIVE agent cluster's
// tunnels over the tunnel-gateway replicas:
// tunnel_replicas on the agent record. The leader polls a census of the ready
// replicas once per interval; the latest answer is laid over the agent records
// like health (health_catalog.go), so rebuilding a record never drops it. The
// field exists only while an agent holds fewer tunnels than it should, so a
// replica restart or a rollout's surge Pod — which change what every agent can
// reach at once — publishes nothing for agents that are whole (one
// event per agent would overflow every subscriber). The status itself does not
// depend on it: a dial goes to a replica that has the tunnel. The same census
// clears stale "agent upgrade required" marks and has the health monitor check
// a cluster whose agent returned or left every replica; while it
// answers, the monitor checks a healthy cluster whose agent it sees less often.
package catalog

import (
	"context"
	"fmt"
	"sort"
	"time"

	"google.golang.org/protobuf/proto"
	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/registry"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// TunnelCensusSource answers to how many gateway replicas an agent should hold
// a tunnel right now — the replicas that answered, capped by the replica
// count they announce to agents — where every agent cluster does, and the
// tunnel trouble the replicas report (registry.LiveTunnelCensus). An error
// means nothing is known this round.
type TunnelCensusSource interface {
	Census(ctx context.Context) (registry.LiveTunnelReport, error)
}

// UpgradeMarkClearer clears a registration's "agent upgrade required" mark
// (registry.Client); changed is false when it carried none.
type UpgradeMarkClearer interface {
	ClearAgentUpgradeRequired(ctx context.Context, clusterID string) (bool, error)
}

// TunnelOptions configures the census; a nil Source disables it. A nil Marks
// leaves stale upgrade marks alone.
type TunnelOptions struct {
	Source   TunnelCensusSource
	Interval time.Duration
	Marks    UpgradeMarkClearer
}

// upgradeMarksPerRound bounds the marks one census round clears.
const upgradeMarksPerRound = 16

func (o TunnelOptions) validate() error {
	if o.Source != nil && o.Interval <= 0 {
		return fmt.Errorf("catalog: tunnel census interval must be positive, got %s", o.Interval)
	}
	return nil
}

// tunnelCensus is the latest successful answer of one epoch.
type tunnelCensus struct {
	expected  int
	connected map[string]int
}

// runTunnelCensus polls at once and then every Interval until the epoch ends.
// A failed poll removes the numbers rather than leaving stale ones. A cluster
// whose agent the census sees connected again after none was, or connected to
// no replica after it was, is checked at once (recheckAgentConnectivity).
func (c *Catalog) runTunnelCensus(ctx context.Context, state *epochState) {
	ticker := time.NewTicker(c.opts.Tunnels.Interval)
	defer ticker.Stop()
	failing := false
	// previous: the last answered round's counts. A failed round keeps them,
	// so agents that return across a restart of every gateway replica — which
	// the census cannot count meanwhile — are still seen returning.
	var previous map[string]int
	var troubleLogged time.Time
	for {
		report, err := c.opts.Tunnels.Source.Census(ctx)
		if ctx.Err() != nil {
			return
		}
		switch {
		case err != nil:
			if !failing {
				c.log.TypedWithFields(logpkg.LogTypeKubernetes, map[string]any{"error": err.Error()}).
					Warn("Gateway replica census failed; tunnel replica counts are withdrawn")
			}
			failing = true
			c.publishTunnelCensus(state, nil)
			c.tellHealthCensus(state, nil, false)
		default:
			if failing {
				c.log.TypedInfo(logpkg.LogTypeKubernetes, "Gateway replica census answers again")
			}
			failing = false
			c.publishTunnelCensus(state, &tunnelCensus{expected: report.Expected, connected: report.Connected})
			c.tellHealthCensus(state, report.Connected, true)
			c.recheckAgentConnectivity(state, connectivityChanges(previous, report.Connected))
			previous = report.Connected
			if len(report.Trouble) == 0 {
				troubleLogged = time.Time{}
			} else if now := time.Now(); now.Sub(troubleLogged) >= troubleLogEvery {
				c.logTunnelTrouble(report.Trouble)
				troubleLogged = now
			}
			c.clearStaleUpgradeMarks(ctx, state, report.Connected)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// agentChanges is how the clusters' agents changed between two answered
// census rounds, each list sorted.
type agentChanges struct {
	returned []string // connected now, with no tunnel in the previous round
	departed []string // connected in the previous round, with no tunnel now
}

// connectivityChanges compares a round with the previous answered one;
// nothing without one (the epoch's first round says nothing about a change).
func connectivityChanges(previous, connected map[string]int) agentChanges {
	var changes agentChanges
	if previous == nil {
		return changes
	}
	for key, count := range connected {
		if count > 0 && previous[key] == 0 {
			changes.returned = append(changes.returned, key)
		}
	}
	for key, count := range previous {
		if count > 0 && connected[key] == 0 {
			changes.departed = append(changes.departed, key)
		}
	}
	sort.Strings(changes.returned)
	sort.Strings(changes.departed)
	return changes
}

// recheckAgentConnectivity tells the health monitor about every return and
// departure (healthMonitor.agentConnectivity): a returned agent's failing
// cluster is checked at once instead of at its next retry, which backs off up
// to the health interval while UNHEALTHY; a departed agent's healthy cluster
// at once instead of after the health interval.
func (c *Catalog) recheckAgentConnectivity(state *epochState, changes agentChanges) {
	if len(changes.returned)+len(changes.departed) == 0 {
		return
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.state != state || state.closed || state.health == nil {
		return
	}
	for _, key := range changes.returned {
		state.health.agentConnectivity(key, true)
	}
	for _, key := range changes.departed {
		state.health.agentConnectivity(key, false)
	}
}

// tellHealthCensus gives the health monitor an answered round's connected
// agents, or that the round failed: a healthy cluster is checked less often
// only while the census can see its agent leave.
func (c *Catalog) tellHealthCensus(state *epochState, connected map[string]int, answered bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.state != state || state.closed || state.health == nil {
		return
	}
	if !answered {
		state.health.censusLost()
		return
	}
	state.health.censusRound(connected)
}

// troubleLogClusters is how many clusters the trouble line names.
const troubleLogClusters = 5

// troubleLogEvery spaces the trouble lines while trouble lasts: the census
// runs every few seconds, and a stalled stream can last its whole timeout.
const troubleLogEvery = time.Minute

// logTunnelTrouble writes one line, at most every troubleLogEvery while it
// lasts, about streams whose readers take nothing or agent connections unfit
// for dials that any replica reports; admins see it in the log
// only, never in the catalog.
func (c *Catalog) logTunnelTrouble(trouble map[string]registry.TunnelClusterCounters) {
	if len(trouble) == 0 {
		return
	}
	stalled, unfit := 0, 0
	var oldest time.Duration
	clusters := make([]string, 0, len(trouble))
	for clusterID, counters := range trouble {
		stalled += counters.StalledStreams
		unfit += counters.UnfitConnections
		oldest = max(oldest, counters.OldestStall)
		clusters = append(clusters, clusterID)
	}
	sort.Slice(clusters, func(i, j int) bool {
		left, right := trouble[clusters[i]], trouble[clusters[j]]
		if a, b := left.StalledStreams+left.UnfitConnections, right.StalledStreams+right.UnfitConnections; a != b {
			return a > b
		}
		return clusters[i] < clusters[j]
	})
	c.log.TypedWithFields(logpkg.LogTypeKubernetes, map[string]any{
		"stalled_streams": stalled, "oldest_stall": oldest.String(), "unfit_connections": unfit,
		"clusters": clusters[:min(len(clusters), troubleLogClusters)],
	}).Warn("Agent tunnel trouble across the gateway replicas")
}

// clearStaleUpgradeMarks clears the "agent upgrade required" mark of every
// marked agent cluster the census sees connected: only an agent
// on the current tunnel protocol connects, so the mark is stale — an old
// instance's lifecycle stream set it on a replica the new agent does not
// hold. The registry watch then brings the cleared record. Bounded per round;
// the rest follow on the next.
func (c *Catalog) clearStaleUpgradeMarks(ctx context.Context, state *epochState, connected map[string]int) {
	marks := c.opts.Tunnels.Marks
	if marks == nil {
		return
	}
	c.mu.RLock()
	var stale []string
	if c.state == state && !state.closed {
		for key, agent := range state.agents {
			if agent.UpgradeRequired && connected[key] > 0 {
				stale = append(stale, key)
			}
		}
	}
	c.mu.RUnlock()
	sort.Strings(stale)
	for _, clusterID := range stale[:min(len(stale), upgradeMarksPerRound)] {
		if ctx.Err() != nil {
			return
		}
		changed, err := marks.ClearAgentUpgradeRequired(ctx, clusterID)
		entry := c.log.TypedWithFields(logpkg.LogTypeKubernetes, map[string]any{"cluster_id": clusterID})
		switch {
		case err != nil:
			entry.WithField("error", err.Error()).Warn("Stale agent upgrade mark could not be cleared")
		case changed:
			entry.Info("Stale agent upgrade mark cleared: the census sees the agent connected")
		}
	}
}

// publishTunnelCensus installs census (nil: unknown) and publishes the agent
// records whose partial-loss numbers appeared, changed or went away.
func (c *Catalog) publishTunnelCensus(state *epochState, census *tunnelCensus) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state != state || state.closed {
		return
	}
	state.tunnels = census
	keys := make([]string, 0, len(state.view))
	for key, record := range state.view {
		if record.GetProvider() == pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	var changes []change
	for _, key := range keys {
		old := state.view[key]
		record := withTunnelReplicas(old, tunnelReplicasLocked(state, key, old))
		if changed, ok := diffRecord(key, old, record); ok {
			state.view[key] = record
			changes = append(changes, changed)
		}
	}
	c.publishLocked(state, changes)
}

// tunnelReplicasLocked is what record of key should carry: the numbers only
// for an ACTIVE agent that, by the latest census, holds fewer tunnels than it
// should. CALLER HOLDS mu.
func tunnelReplicasLocked(state *epochState, key string, record *pbv1.Cluster) *pbv1.TunnelReplicas {
	if state.tunnels == nil || state.tunnels.expected <= 0 ||
		record.GetProvider() != pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE ||
		record.GetPhase() != pbv1.ClusterPhase_CLUSTER_PHASE_ACTIVE {
		return nil
	}
	expected, connected := state.tunnels.expected, state.tunnels.connected[key]
	if connected >= expected {
		return nil
	}
	return &pbv1.TunnelReplicas{Expected: uint32(expected), Connected: uint32(connected)} //nolint:gosec // bounded by the replica count
}

// withTunnelReplicas returns record carrying replicas (nil removes them), or
// record itself when nothing changes. Records are shared read-only, so the
// original is never mutated.
func withTunnelReplicas(record *pbv1.Cluster, replicas *pbv1.TunnelReplicas) *pbv1.Cluster {
	if proto.Equal(record.GetTunnelReplicas(), replicas) {
		return record
	}
	out, ok := proto.Clone(record).(*pbv1.Cluster)
	if !ok {
		return record
	}
	out.TunnelReplicas = replicas
	return out
}
