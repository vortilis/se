// client_live_tunnels.go counts on how many gateway replicas each agent
// cluster holds a tunnel, and sums the tunnel trouble the replicas
// report for it (stalled streams, connections unfit for new dials). Live
// connections are replica-local, so the leader asks every ready replica of the
// headless Service: each answer comes from a short-lived mTLS client to that
// Pod, with the same identity, CA and server name as the Service client.
package registry

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"sync"
	"time"

	"vortilis.com/vorpilot/internal/enterprise/agentconfig"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
)

// ListLiveTunnels asks the replica this client is connected to for its live
// tunnels.
func (c *Client) ListLiveTunnels(ctx context.Context) (*controlv1.ListLiveTunnelsResponse, error) {
	callCtx, cancel := context.WithTimeout(ctx, c.rpcTimeout)
	defer cancel()
	return c.client.ListLiveTunnels(callCtx, &controlv1.ListLiveTunnelsRequest{})
}

// ClearAgentUpgradeRequired clears a registration's "agent upgrade required"
// mark; changed is false when it carried none.
func (c *Client) ClearAgentUpgradeRequired(ctx context.Context, clusterID string) (bool, error) {
	callCtx, cancel := context.WithTimeout(ctx, c.rpcTimeout)
	defer cancel()
	response, err := c.client.ClearAgentUpgradeRequired(callCtx, &controlv1.ClearAgentUpgradeRequiredRequest{ClusterId: clusterID})
	if err != nil {
		return false, err
	}
	return response.GetChanged(), nil
}

// LiveTunnelReport is one census of the ready gateway replicas.
type LiveTunnelReport struct {
	// Expected is how many replicas an agent should hold a tunnel to right
	// now: the replicas that answered, capped by the largest replica count
	// they announce to agents — a rollout's surge Pod is not a missing tunnel.
	Expected int
	// Connected counts, per cluster ID, the replicas holding a tunnel of any
	// of its instances.
	Connected map[string]int
	// Replicas are the server IDs that answered, sorted.
	Replicas []string
	// Trouble sums, per cluster ID, the stalled streams and unfit connections
	// the replicas report; clusters with none are absent.
	Trouble map[string]TunnelClusterCounters
}

// LiveTunnelCensus polls the ready gateway replicas. Safe for concurrent use.
type LiveTunnelCensus struct {
	cfg        agentconfig.AgentEnrollmentConfig
	host, port string
	options    []ClientOption
	lookup     func(ctx context.Context, host string) ([]string, error)
	// list asks one replica; listReplica outside tests.
	list func(ctx context.Context, cfg agentconfig.AgentEnrollmentConfig, options []ClientOption) (*controlv1.ListLiveTunnelsResponse, error)
}

// NewLiveTunnelCensus needs cfg.RegistryReplicasAddress (host:port of the
// headless Service at the registry port).
func NewLiveTunnelCensus(cfg agentconfig.AgentEnrollmentConfig, options ...ClientOption) (*LiveTunnelCensus, error) {
	host, port, err := net.SplitHostPort(cfg.RegistryReplicasAddress)
	if err != nil || host == "" || port == "" {
		return nil, errors.New("registry replicas address must be host:port")
	}
	return &LiveTunnelCensus{
		cfg: cfg, host: host, port: port, options: options, lookup: net.DefaultResolver.LookupHost,
		list: listReplica,
	}, nil
}

// Census asks the replicas in parallel, each within the registry RPC timeout;
// one that does not answer is left out. An error means no replica answered.
func (p *LiveTunnelCensus) Census(ctx context.Context) (LiveTunnelReport, error) {
	hosts, err := p.lookup(ctx, p.host)
	if err != nil {
		return LiveTunnelReport{}, fmt.Errorf("resolve gateway replicas: %w", err)
	}
	if len(hosts) == 0 {
		return LiveTunnelReport{}, errors.New("no ready gateway replica")
	}
	answers := make([]*controlv1.ListLiveTunnelsResponse, len(hosts))
	var wg sync.WaitGroup
	for index, host := range hosts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			replica := p.cfg
			replica.RegistryAddress = net.JoinHostPort(host, p.port)
			if response, listErr := p.list(ctx, replica, p.options); listErr == nil {
				answers[index] = response
			}
		}()
	}
	wg.Wait()
	return reportFromAnswers(answers)
}

// reportFromAnswers folds the replicas' answers (nil: no answer) into one
// report.
func reportFromAnswers(answers []*controlv1.ListLiveTunnelsResponse) (LiveTunnelReport, error) {
	report := LiveTunnelReport{Connected: map[string]int{}, Trouble: map[string]TunnelClusterCounters{}}
	seen := map[string]bool{}
	announced := 0
	for _, answer := range answers {
		if answer == nil || seen[answer.GetServerId()] {
			continue // no answer, or the same Pod listed twice
		}
		seen[answer.GetServerId()] = true
		report.Replicas = append(report.Replicas, answer.GetServerId())
		announced = max(announced, int(answer.GetReadyReplicas()))
		for _, clusterID := range answer.GetClusterIds() {
			report.Connected[clusterID]++
		}
		for _, counters := range answer.GetClusterCounters() {
			sum := report.Trouble[counters.GetClusterId()]
			sum.ClusterID = counters.GetClusterId()
			sum.StalledStreams += int(counters.GetStalledStreams())
			sum.UnfitConnections += int(counters.GetUnfitConnections())
			sum.OldestStall = max(sum.OldestStall, time.Duration(counters.GetOldestStallSeconds())*time.Second) //nolint:gosec // seconds of a stall
			report.Trouble[counters.GetClusterId()] = sum
		}
	}
	if len(report.Replicas) == 0 {
		return LiveTunnelReport{}, errors.New("no gateway replica answered")
	}
	slices.Sort(report.Replicas)
	report.Expected = len(report.Replicas)
	if announced > 0 {
		report.Expected = min(report.Expected, announced)
	}
	return report, nil
}

func listReplica(ctx context.Context, cfg agentconfig.AgentEnrollmentConfig, options []ClientOption) (*controlv1.ListLiveTunnelsResponse, error) {
	client, err := NewClient(cfg, options...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = client.Close() }()
	return client.ListLiveTunnels(ctx)
}
