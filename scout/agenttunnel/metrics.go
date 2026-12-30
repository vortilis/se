// metrics.go is the tunnel gateway's view of its agents:
// how many are connected, which (scout_tunnel_agent_connected by cluster
// name), connects by result, disconnects by reason, open streams, bytes in each
// direction and how long a dial takes to open. Gauges and byte totals are read
// from the connection table when scraped; the bytes of a pair that ended are
// kept in a counter, so the total never goes back.
package agenttunnel

import (
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"vortilis.com/vorpilot/internal/observability/ops"
)

// Connect results.
const (
	connectAdmitted = "admitted"
	connectRefused  = "refused"
)

var (
	tunnelConnects = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "scout_tunnel_connects_total",
		Help: "Agent tunnel connections this replica admitted or refused.",
	}, []string{"result"})
	tunnelDisconnects = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "scout_tunnel_disconnects_total",
		Help: "Admitted agent tunnel connections that ended, by reason.",
	}, []string{"reason"})
	tunnelDialDuration = prometheus.NewHistogram(prometheus.HistogramOpts{
		Name:    "scout_tunnel_dial_duration_seconds",
		Help:    "Time to open a stream through an agent (failed opens included).",
		Buckets: prometheus.ExponentialBuckets(0.005, 2, 12),
	})

	agentsConnectedDesc = prometheus.NewDesc("scout_tunnel_agents_connected",
		"Agent clusters with at least one tunnel connection to this replica.", nil, nil)
	agentConnectedDesc = prometheus.NewDesc("scout_tunnel_agent_connected",
		"1 for each agent cluster connected to this replica, by cluster name.", []string{ops.TargetClusterLabel}, nil)
	streamsOpenDesc = prometheus.NewDesc("scout_tunnel_streams_open",
		"Streams this replica carries through agents now (joined pairs and dials being opened).", nil, nil)
	bytesDesc = prometheus.NewDesc("scout_tunnel_bytes_total",
		"Bytes this replica carried through agents, by direction (to_agent, to_scout).", []string{"direction"}, nil)
)

// pairBytes holds the bytes of pairs that ended.
type pairBytes struct {
	mu               sync.Mutex
	toAgent, toScout uint64
}

func (b *pairBytes) add(p *pair) {
	b.mu.Lock()
	b.toAgent += p.toAgent.bytes.Load()
	b.toScout += p.toScout.bytes.Load()
	b.mu.Unlock()
}

// ClusterName is the display name of an agent cluster this replica admitted
// (its registration's, the hub's override when an admin set one); "" for one
// it never saw. Read when an agent connects: a rename shows in the metrics from
// its next connection, at the latest when its certificate is renewed. A name
// stays after the last tunnel closed, so the series of a cluster that is away
// keep it: one short string per cluster this process ever admitted.
func (g *Gateway) ClusterName(clusterID string) string {
	if name, ok := g.names.Load(clusterID); ok {
		return name.(string)
	}
	return ""
}

// endPair takes an ended pair out of the table and keeps its bytes, both
// under the table's lock (the collector reads them under it).
func (g *Gateway) endPair(p *pair) {
	g.table.mu.Lock()
	defer g.table.mu.Unlock()
	delete(g.table.pairs, p)
	g.finished.add(p)
}

// Collectors returns the gateway's metrics for its process registry.
func (g *Gateway) Collectors() []prometheus.Collector {
	return []prometheus.Collector{tunnelConnects, tunnelDisconnects, tunnelDialDuration, &tunnelCollector{g: g}}
}

// observeDial records one open through an agent.
func observeDial(started time.Time) {
	tunnelDialDuration.Observe(time.Since(started).Seconds())
}

type tunnelCollector struct{ g *Gateway }

func (c *tunnelCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- agentsConnectedDesc
	ch <- agentConnectedDesc
	ch <- streamsOpenDesc
	ch <- bytesDesc
}

func (c *tunnelCollector) Collect(ch chan<- prometheus.Metric) {
	t := c.g.table
	t.mu.Lock()
	clusters := make([]string, 0, len(t.clusters))
	for id := range t.clusters {
		clusters = append(clusters, id)
	}
	streams := t.streams
	var toAgent, toScout uint64
	for p := range t.pairs {
		toAgent += p.toAgent.bytes.Load()
		toScout += p.toScout.bytes.Load()
	}
	// Under the table's lock: a pair leaves the table and adds its bytes to
	// the finished ones under it too (endPair), so none counts twice.
	c.g.finished.mu.Lock()
	toAgent += c.g.finished.toAgent
	toScout += c.g.finished.toScout
	c.g.finished.mu.Unlock()
	t.mu.Unlock()

	ch <- prometheus.MustNewConstMetric(agentsConnectedDesc, prometheus.GaugeValue, float64(len(clusters)))
	named := map[string]struct{}{}
	for _, id := range clusters {
		name := ops.ClusterName(id)
		if _, seen := named[name]; seen {
			continue
		}
		named[name] = struct{}{}
		ch <- prometheus.MustNewConstMetric(agentConnectedDesc, prometheus.GaugeValue, 1, name)
	}
	ch <- prometheus.MustNewConstMetric(streamsOpenDesc, prometheus.GaugeValue, float64(streams))
	ch <- prometheus.MustNewConstMetric(bytesDesc, prometheus.CounterValue, float64(toAgent), "to_agent")
	ch <- prometheus.MustNewConstMetric(bytesDesc, prometheus.CounterValue, float64(toScout), "to_scout")
}
