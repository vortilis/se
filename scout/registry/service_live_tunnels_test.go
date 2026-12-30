// service_live_tunnels_test.go pins the replica-local live tunnel snapshot and
// the leader's census over the replicas: every replica
// answers for itself with the replica count it announces to agents and its
// tunnel trouble; silent replicas are left out, one Pod resolved twice counts
// once, a surge Pod is not a missing tunnel, and no answer at all is an error
// rather than zero tunnels.
package registry

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"vortilis.com/vorpilot/internal/enterprise/agentconfig"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
)

type fakeTunnelReporter struct {
	ready    int
	counters []TunnelClusterCounters
}

func (f fakeTunnelReporter) ReadyReplicas() int                       { return f.ready }
func (f fakeTunnelReporter) ClusterCounters() []TunnelClusterCounters { return f.counters }

func TestServiceListLiveTunnelsAnswersForThisReplica(t *testing.T) {
	live, err := NewLiveRegistry(8, 4)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for _, connection := range [][2]string{{"rc-b", "i1"}, {"rc-a", "i1"}, {"rc-a", "i2"}} {
		if _, err := live.Attach(connection[0], connection[1], now); err != nil {
			t.Fatal(err)
		}
	}
	service := &Service{live: live}
	reporter := fakeTunnelReporter{ready: 3, counters: []TunnelClusterCounters{
		{ClusterID: "rc-a", StalledStreams: 2, OldestStall: 90 * time.Second, UnfitConnections: 1},
	}}
	if err := WithReplicaIdentity("gateway-0", reporter)(service); err != nil {
		t.Fatal(err)
	}
	response, err := service.ListLiveTunnels(context.Background(), &controlv1.ListLiveTunnelsRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if response.GetServerId() != "gateway-0" || response.GetReadyReplicas() != 3 || !slices.Equal(response.GetClusterIds(), []string{"rc-a", "rc-b"}) {
		t.Fatalf("live tunnels = %s/%d %v", response.GetServerId(), response.GetReadyReplicas(), response.GetClusterIds())
	}
	var instances []string
	for _, tunnel := range response.GetTunnels() {
		instances = append(instances, tunnel.GetClusterId()+"/"+tunnel.GetInstanceId())
	}
	if !slices.Equal(instances, []string{"rc-a/i1", "rc-a/i2", "rc-b/i1"}) {
		t.Fatalf("tunnels = %v", instances)
	}
	counters := response.GetClusterCounters()
	if len(counters) != 1 || counters[0].GetClusterId() != "rc-a" || counters[0].GetStalledStreams() != 2 ||
		counters[0].GetOldestStallSeconds() != 90 || counters[0].GetUnfitConnections() != 1 {
		t.Fatalf("cluster counters = %v", counters)
	}
	if WithReplicaIdentity("", reporter)(&Service{}) == nil {
		t.Fatal("empty replica ID accepted")
	}
	// Without the tunnel (agent enrollment on, tunnel off): one replica.
	plain := &Service{live: live}
	if err := WithReplicaIdentity("gateway-0", nil)(plain); err != nil {
		t.Fatal(err)
	}
	if response, _ := plain.ListLiveTunnels(context.Background(), &controlv1.ListLiveTunnelsRequest{}); response.GetReadyReplicas() != 1 || len(response.GetClusterCounters()) != 0 {
		t.Fatalf("without a tunnel = %d/%v", response.GetReadyReplicas(), response.GetClusterCounters())
	}
}

type fakeUpgradeMarks struct{ set map[string]bool }

func (f *fakeUpgradeMarks) SetAgentUpgradeRequired(_ context.Context, clusterID string, required bool) (bool, error) {
	if clusterID == "rc-broken" {
		return false, errors.New("api down")
	}
	changed := f.set[clusterID] != required
	f.set[clusterID] = required
	return changed, nil
}

// The leader clears a stale upgrade mark through the registry.
func TestServiceClearsAgentUpgradeMarks(t *testing.T) {
	ctx := context.Background()
	if _, err := (&Service{}).ClearAgentUpgradeRequired(ctx, &controlv1.ClearAgentUpgradeRequiredRequest{ClusterId: "rc-a"}); status.Code(err) != codes.Unimplemented {
		t.Fatalf("without agent enrollment = %v", err)
	}
	marks := &fakeUpgradeMarks{set: map[string]bool{"rc-a": true}}
	service := &Service{}
	if err := WithAgentUpgradeMarks(marks)(service); err != nil {
		t.Fatal(err)
	}
	if _, err := service.ClearAgentUpgradeRequired(ctx, &controlv1.ClearAgentUpgradeRequiredRequest{}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("without a cluster ID = %v", err)
	}
	for _, want := range []bool{true, false} {
		response, err := service.ClearAgentUpgradeRequired(ctx, &controlv1.ClearAgentUpgradeRequiredRequest{ClusterId: "rc-a"})
		if err != nil || response.GetChanged() != want || marks.set["rc-a"] {
			t.Fatalf("clear = %v, %v; want changed %v", response, err, want)
		}
	}
	if _, err := service.ClearAgentUpgradeRequired(ctx, &controlv1.ClearAgentUpgradeRequiredRequest{ClusterId: "rc-broken"}); err == nil {
		t.Fatal("a store failure was not reported")
	}
}

func TestLiveTunnelCensusCountsReplicas(t *testing.T) {
	cfg := *agentconfig.DefaultAgentEnrollmentConfig()
	cfg.RegistryServerName = "scout-tunnel-gateway.vorp.svc"
	cfg.RegistryReplicasAddress = "replicas.test:50053"
	census, err := NewLiveTunnelCensus(cfg)
	if err != nil {
		t.Fatal(err)
	}
	census.lookup = func(context.Context, string) ([]string, error) {
		return []string{"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"}, nil
	}
	var mu sync.Mutex
	var asked []string
	census.list = func(_ context.Context, replica agentconfig.AgentEnrollmentConfig, _ []ClientOption) (*controlv1.ListLiveTunnelsResponse, error) {
		mu.Lock()
		asked = append(asked, replica.RegistryAddress)
		mu.Unlock()
		if replica.RegistryServerName != "scout-tunnel-gateway.vorp.svc" {
			t.Errorf("replica %s dialled with server name %q", replica.RegistryAddress, replica.RegistryServerName)
		}
		switch replica.RegistryAddress {
		case "10.0.0.1:50053", "10.0.0.4:50053": // one Pod resolved twice
			return &controlv1.ListLiveTunnelsResponse{ServerId: "gateway-0", ReadyReplicas: 3, ClusterIds: []string{"rc-a", "rc-b"},
				ClusterCounters: []*controlv1.LiveTunnelClusterCounters{{ClusterId: "rc-a", StalledStreams: 1, OldestStallSeconds: 120}},
			}, nil
		case "10.0.0.2:50053":
			return &controlv1.ListLiveTunnelsResponse{ServerId: "gateway-1", ReadyReplicas: 3, ClusterIds: []string{"rc-a"},
				ClusterCounters: []*controlv1.LiveTunnelClusterCounters{{ClusterId: "rc-a", StalledStreams: 2, OldestStallSeconds: 60, UnfitConnections: 1}},
			}, nil
		default:
			return nil, errors.New("replica did not answer")
		}
	}
	report, err := census.Census(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	// Two of three replicas answered: an agent can hold two tunnels now.
	if report.Expected != 2 || report.Connected["rc-a"] != 2 || report.Connected["rc-b"] != 1 || len(report.Connected) != 2 {
		t.Fatalf("census = %d %v", report.Expected, report.Connected)
	}
	if !slices.Equal(report.Replicas, []string{"gateway-0", "gateway-1"}) {
		t.Fatalf("replicas = %v", report.Replicas)
	}
	trouble := report.Trouble["rc-a"]
	if len(report.Trouble) != 1 || trouble.StalledStreams != 3 || trouble.UnfitConnections != 1 || trouble.OldestStall != 2*time.Minute {
		t.Fatalf("trouble = %+v", report.Trouble)
	}
	slices.Sort(asked)
	if !slices.Equal(asked, []string{"10.0.0.1:50053", "10.0.0.2:50053", "10.0.0.3:50053", "10.0.0.4:50053"}) {
		t.Fatalf("asked %v", asked)
	}

	// A rollout's surge Pod: four answer, but agents hold three tunnels.
	census.list = func(_ context.Context, replica agentconfig.AgentEnrollmentConfig, _ []ClientOption) (*controlv1.ListLiveTunnelsResponse, error) {
		return &controlv1.ListLiveTunnelsResponse{ServerId: replica.RegistryAddress, ReadyReplicas: 3, ClusterIds: []string{"rc-a"}}, nil
	}
	if report, err := census.Census(context.Background()); err != nil || report.Expected != 3 {
		t.Fatalf("surge census = %d, %v; want the announced replica count", report.Expected, err)
	}
	census.list = func(context.Context, agentconfig.AgentEnrollmentConfig, []ClientOption) (*controlv1.ListLiveTunnelsResponse, error) {
		return nil, errors.New("down")
	}
	if _, err := census.Census(context.Background()); err == nil {
		t.Fatal("no answer at all reported as zero tunnels")
	}
	census.lookup = func(context.Context, string) ([]string, error) { return nil, nil }
	if _, err := census.Census(context.Background()); err == nil {
		t.Fatal("no ready replica reported as zero tunnels")
	}
	cfg.RegistryReplicasAddress = "replicas.test"
	if _, err := NewLiveTunnelCensus(cfg); err == nil {
		t.Fatal("replicas address without a port accepted")
	}
}
