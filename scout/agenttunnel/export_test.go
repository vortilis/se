// export_test.go opens the gateway's internals to its external tests.
package agenttunnel

import (
	"time"

	"vortilis.com/vorpilot/internal/enterprise/registry"
)

// UnfitCloseAfter is how long an unfit, empty connection is kept.
const UnfitCloseAfter = unfitCloseAfter

// SweepAt runs one stall and fitness sweep as if it were now.
func (g *Gateway) SweepAt(now time.Time) { g.sweep(now) }

// ClusterCountersAt is the census counters as if it were now.
func (g *Gateway) ClusterCountersAt(now time.Time) []registry.TunnelClusterCounters {
	return g.clusterCounters(now)
}

// Connections counts the admitted agent connections.
func (g *Gateway) Connections() int { return len(g.table.connections()) }

// Pairs counts the joined pairs.
func (g *Gateway) Pairs() int { return len(g.table.pairSnapshot()) }

// BlockedPairs counts the pairs with a write blocked now.
func (g *Gateway) BlockedPairs() int {
	blocked := 0
	for _, p := range g.table.pairSnapshot() {
		if p.stalledFor(time.Now()) > 0 {
			blocked++
		}
	}
	return blocked
}

// ShuttingDown counts the connections whose agent said it is stopping.
func (g *Gateway) ShuttingDown() int {
	g.table.mu.Lock()
	defer g.table.mu.Unlock()
	count := 0
	for _, conn := range g.table.transports {
		if conn.shuttingDownLocked() {
			count++
		}
	}
	return count
}

// AnnounceReplicas sets the ready replica count and announces it.
func (g *Gateway) AnnounceReplicas(count int) {
	g.replicas.value.Store(int32(count)) //nolint:gosec // a test count
	g.announceReplicas()
}

// StalledReaderTimeout is the configured stall bound.
func (g *Gateway) StalledReaderTimeout() time.Duration { return g.cfg.StalledReaderTimeout }
