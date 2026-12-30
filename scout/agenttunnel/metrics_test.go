// metrics_test.go covers the tunnel collector: connected clusters by name,
// open streams, and byte totals that never go back when a pair ends.
package agenttunnel

import (
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
)

// collectTunnel gathers the collector alone, keyed by name and label value.
func collectTunnel(t *testing.T, g *Gateway) map[string]float64 {
	t.Helper()
	reg := prometheus.NewPedanticRegistry()
	if err := reg.Register(&tunnelCollector{g: g}); err != nil {
		t.Fatal(err)
	}
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	values := map[string]float64{}
	for _, family := range families {
		for _, metric := range family.GetMetric() {
			key := family.GetName()
			for _, label := range metric.GetLabel() {
				key += "/" + label.GetValue()
			}
			values[key] = metricValue(metric)
		}
	}
	return values
}

func metricValue(m *dto.Metric) float64 {
	if m.GetCounter() != nil {
		return m.GetCounter().GetValue()
	}
	return m.GetGauge().GetValue()
}

func TestTunnelCollector(t *testing.T) {
	g := &Gateway{table: newConnTable(10, 100, time.Now)}
	g.table.clusters["c1"] = map[*agentConn]struct{}{{}: {}, {}: {}}
	g.table.clusters["c2"] = map[*agentConn]struct{}{{}: {}}
	g.table.streams = 3
	first, second := &pair{clusterID: "c1"}, &pair{clusterID: "c2"}
	first.toAgent.bytes.Store(100)
	first.toScout.bytes.Store(1000)
	second.toAgent.bytes.Store(5)
	second.toScout.bytes.Store(50)
	g.table.pairs[first] = struct{}{}
	g.table.pairs[second] = struct{}{}

	got := collectTunnel(t, g)
	want := map[string]float64{
		"scout_tunnel_agents_connected":     2,
		"scout_tunnel_agent_connected/c1":   1,
		"scout_tunnel_agent_connected/c2":   1,
		"scout_tunnel_streams_open":         3,
		"scout_tunnel_bytes_total/to_agent": 105,
		"scout_tunnel_bytes_total/to_scout": 1050,
	}
	for key, value := range want {
		if got[key] != value {
			t.Errorf("%s = %v, want %v (all: %v)", key, got[key], value, got)
		}
	}

	g.endPair(first)
	after := collectTunnel(t, g)
	if after["scout_tunnel_bytes_total/to_agent"] != 105 || after["scout_tunnel_bytes_total/to_scout"] != 1050 {
		t.Fatalf("an ended pair changed the totals: %v", after)
	}
	if _, still := g.table.pairs[first]; still {
		t.Fatal("endPair left the pair in the table")
	}
}

func TestGatewayClusterName(t *testing.T) {
	g := &Gateway{}
	if g.ClusterName("c1") != "" {
		t.Fatal("an unknown cluster has a name")
	}
	g.names.Store("c1", "prod")
	if g.ClusterName("c1") != "prod" {
		t.Fatalf("name: %q", g.ClusterName("c1"))
	}
}
