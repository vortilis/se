// stall.go is the replica's periodic sweep of its pairs and connections.
//
// STALLED READERS. A pair one of whose writes has been blocked for the stall
// bound (30 minutes by default) — its reader took nothing while the window
// stayed full the whole time — is closed with STALLED_READER, and only that
// pair; the log says how old it was and how much it carried. Shorter stalls
// are legitimate pauses (a hidden browser tab, a debugger) and are only
// counted: the census reports them per cluster, and a summary line goes to
// the log every few minutes while there are any.
//
// UNFIT CONNECTIONS. An unfit connection (connections.go) that carries no
// stream is closed after a minute; the agent reconnects. One that still
// carries streams stays — those streams are fine — and is reported in the
// summary: the agent's control loop may be stuck, which only it can fix.
package agenttunnel

import (
	"context"
	"sort"
	"time"

	"vortilis.com/vorpilot/internal/enterprise/registry"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

const (
	sweepInterval = 30 * time.Second
	// stallReportAfter: a write blocked this long counts as a stall in the
	// census and the summary.
	stallReportAfter = time.Minute
	// summaryInterval bounds the summary lines.
	summaryInterval = 5 * time.Minute
	// unfitCloseAfter closes an unfit connection without streams.
	unfitCloseAfter = time.Minute
	// summaryClusters is how many clusters a summary names.
	summaryClusters = 5
)

// runSweep sweeps every sweepInterval until ctx ends.
func (g *Gateway) runSweep(ctx context.Context) {
	ticker := time.NewTicker(sweepInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			g.sweep(g.now())
		}
	}
}

// sweep closes the stalled pairs and the unfit empty connections, and writes
// the summary when due.
func (g *Gateway) sweep(now time.Time) {
	for _, p := range g.table.pairSnapshot() {
		stalled := p.stalledFor(now)
		if g.cfg.StalledReaderTimeout <= 0 || stalled < g.cfg.StalledReaderTimeout {
			continue
		}
		p.cancel(errStalledReader)
		g.logger.TypedWithFields(logpkg.LogTypeGRPC, map[string]any{
			"cluster_id": p.clusterID, "stalled_for": stalled.Round(time.Second).String(),
			"age": now.Sub(p.startedAt).Round(time.Second).String(), "bytes": p.transferred(),
		}).Warn("Agent tunnel stream closed: its reader took nothing for the stall bound")
	}
	for _, unfit := range g.table.unfitSnapshot() {
		if unfit.streams == 0 && now.Sub(unfit.since) >= unfitCloseAfter {
			unfit.conn.cancel(errUnfitClosed)
		}
	}
	if now.Sub(g.lastSummary) >= summaryInterval {
		if g.logSummary(now) {
			g.lastSummary = now
		}
	}
}

// logSummary writes one line about the current stalls and the unfit
// connections that still carry streams; false when there is nothing to say.
func (g *Gateway) logSummary(now time.Time) bool {
	counters := g.clusterCounters(now)
	if len(counters) == 0 {
		return false
	}
	stalled, unfit := 0, 0
	var oldest time.Duration
	for _, counter := range counters {
		stalled += counter.StalledStreams
		unfit += counter.UnfitConnections
		oldest = max(oldest, counter.OldestStall)
	}
	sort.Slice(counters, func(i, j int) bool {
		left, right := counters[i].StalledStreams+counters[i].UnfitConnections, counters[j].StalledStreams+counters[j].UnfitConnections
		if left != right {
			return left > right
		}
		return counters[i].ClusterID < counters[j].ClusterID
	})
	clusters := make([]string, 0, summaryClusters)
	for _, counter := range counters[:min(len(counters), summaryClusters)] {
		clusters = append(clusters, counter.ClusterID)
	}
	g.logger.TypedWithFields(logpkg.LogTypeGRPC, map[string]any{
		"stalled_streams": stalled, "oldest_stall": oldest.Round(time.Second).String(),
		"unfit_connections": unfit, "clusters": clusters,
	}).Warn("Agent tunnel trouble on this replica: streams whose readers take nothing, or agent connections that do not acknowledge dials")
	return true
}

// clusterCounters counts, per cluster, the stalls of at least
// stallReportAfter and the unfit connections; clusters with neither are left
// out. Sorted by cluster ID.
func (g *Gateway) clusterCounters(now time.Time) []registry.TunnelClusterCounters {
	byCluster := map[string]*registry.TunnelClusterCounters{}
	entry := func(clusterID string) *registry.TunnelClusterCounters {
		counter := byCluster[clusterID]
		if counter == nil {
			counter = &registry.TunnelClusterCounters{ClusterID: clusterID}
			byCluster[clusterID] = counter
		}
		return counter
	}
	for _, p := range g.table.pairSnapshot() {
		if stalled := p.stalledFor(now); stalled >= stallReportAfter {
			counter := entry(p.clusterID)
			counter.StalledStreams++
			counter.OldestStall = max(counter.OldestStall, stalled)
		}
	}
	for _, unfit := range g.table.unfitSnapshot() {
		entry(unfit.conn.clusterID).UnfitConnections++
	}
	counters := make([]registry.TunnelClusterCounters, 0, len(byCluster))
	for _, counter := range byCluster {
		counters = append(counters, *counter)
	}
	sort.Slice(counters, func(i, j int) bool { return counters[i].ClusterID < counters[j].ClusterID })
	return counters
}
