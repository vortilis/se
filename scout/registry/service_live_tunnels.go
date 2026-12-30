// service_live_tunnels.go answers ListLiveTunnels: which agent
// instances hold an admitted tunnel connection to THIS gateway replica. Live
// connections are replica-local by design (live.go); the catalog leader asks
// every ready replica and counts on how many an agent is connected, which is
// how a partial loss of replicas becomes visible without probing through
// each one. Per cluster it also reports the tunnel's trouble on the replica —
// stalled streams and connections unfit for new dials — for the leader's log.
// ClearAgentUpgradeRequired lets the leader clear a stale "agent upgrade
// required" mark of a cluster its census sees connected.
package registry

import (
	"context"
	"fmt"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
)

// AgentUpgradeMarks sets or clears a registration's "agent upgrade required"
// mark (kubernetes_agent_upgrade.go).
type AgentUpgradeMarks interface {
	SetAgentUpgradeRequired(ctx context.Context, clusterID string, required bool) (bool, error)
}

// WithAgentUpgradeMarks serves ClearAgentUpgradeRequired.
func WithAgentUpgradeMarks(marks AgentUpgradeMarks) ServiceOption {
	return func(service *Service) error {
		if marks == nil {
			return fmt.Errorf("agent upgrade marks are required")
		}
		service.upgradeMarks = marks
		return nil
	}
}

// ClearAgentUpgradeRequired clears the mark of a cluster the catalog leader's
// census sees connected.
func (s *Service) ClearAgentUpgradeRequired(ctx context.Context, request *controlv1.ClearAgentUpgradeRequiredRequest) (*controlv1.ClearAgentUpgradeRequiredResponse, error) {
	if s.upgradeMarks == nil {
		return nil, status.Error(codes.Unimplemented, "agent enrollment is not enabled")
	}
	if request == nil || request.GetClusterId() == "" {
		return nil, status.Error(codes.InvalidArgument, "cluster_id is required")
	}
	changed, err := s.upgradeMarks.SetAgentUpgradeRequired(ctx, request.GetClusterId(), false)
	if err != nil {
		return nil, registryStatusError(err)
	}
	return &controlv1.ClearAgentUpgradeRequiredResponse{Changed: changed}, nil
}

// TunnelClusterCounters are one cluster's tunnel trouble on this replica.
type TunnelClusterCounters struct {
	ClusterID        string
	StalledStreams   int
	OldestStall      time.Duration
	UnfitConnections int
}

// TunnelReplicaReporter is what the replica's agent tunnel reports to the
// census: how many ready replicas it announces to agents, and the clusters
// with stalled streams or unfit connections (sorted by cluster ID).
type TunnelReplicaReporter interface {
	ReadyReplicas() int
	ClusterCounters() []TunnelClusterCounters
}

// WithReplicaIdentity names the replica in ListLiveTunnels answers — its Pod
// name, as announced to agents, so the leader can tell replicas apart — and
// the tunnel that reports the announced replica count and the counters (nil
// while the tunnel is off: one replica, no counters).
func WithReplicaIdentity(replicaID string, tunnel TunnelReplicaReporter) ServiceOption {
	return func(service *Service) error {
		if replicaID == "" {
			return fmt.Errorf("gateway replica ID is required")
		}
		service.replicaID, service.tunnel = replicaID, tunnel
		return nil
	}
}

// ListLiveTunnels lists, sorted, the clusters with at least one live tunnel on
// this replica. It reads only replica memory; a half-open connection stays
// listed until the keepalive drops it.
func (s *Service) ListLiveTunnels(context.Context, *controlv1.ListLiveTunnelsRequest) (*controlv1.ListLiveTunnelsResponse, error) {
	snapshot := s.live.Snapshot() // sorted by cluster, then instance ID
	clusterIDs := make([]string, 0, len(snapshot))
	var tunnels []*controlv1.LiveTunnel
	for _, cluster := range snapshot {
		if len(cluster.Connections) == 0 {
			continue
		}
		clusterIDs = append(clusterIDs, cluster.ClusterID)
		for _, connection := range cluster.Connections {
			tunnels = append(tunnels, &controlv1.LiveTunnel{ClusterId: cluster.ClusterID, InstanceId: connection.InstanceID})
		}
	}
	response := &controlv1.ListLiveTunnelsResponse{ServerId: s.replicaID, ClusterIds: clusterIDs, Tunnels: tunnels, ReadyReplicas: 1}
	if s.tunnel == nil {
		return response, nil
	}
	response.ReadyReplicas = uint32(max(1, s.tunnel.ReadyReplicas())) //nolint:gosec // a DNS answer's address count
	for _, counters := range s.tunnel.ClusterCounters() {
		response.ClusterCounters = append(response.ClusterCounters, &controlv1.LiveTunnelClusterCounters{
			ClusterId:          counters.ClusterID,
			StalledStreams:     uint32(counters.StalledStreams),            //nolint:gosec // bounded by the stream budget
			OldestStallSeconds: uint64(counters.OldestStall / time.Second), //nolint:gosec // non-negative
			UnfitConnections:   uint32(counters.UnfitConnections),          //nolint:gosec // bounded by the connection limit
		})
	}
	return response, nil
}
