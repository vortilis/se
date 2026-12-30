// interceptor.go provides gRPC unary + stream interceptors for leader-only method enforcement.
// Nil-safe: nil LeaseManager = pass through (desktop/embedded mode, zero overhead).
// Placed FIRST in interceptor chain -- rejected requests don't reach licensing/oidc/logging,
// so a rejection logs its own warning.
// On rejection: codes.Unavailable + x-scout-leader trailer with the refusing replica's
// identity; Envoy retries leader routes on another host when it sees that header.
package leadership

import (
	"context"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

// leaderOnly contains methods that must execute on the leader instance only.
// Package-level var allocated once at init, never modified. Map lookup is O(1) per request.
var leaderOnly = map[string]bool{
	// ClusterService (1 stream + 3 unary)
	"/scout.v1.ClusterService/WatchClusters":   true, // stream
	"/scout.v1.ClusterService/ListClusters":    true,
	"/scout.v1.ClusterService/GetCluster":      true,
	"/scout.v1.ClusterService/ForceRevalidate": true,

	// AuthService (2 unary)
	"/scout.v1.AuthService/GetAllPermissions":     true,
	"/scout.v1.AuthService/GetPermissionsSummary": true,

	// DiscoveryService (1 stream + 2 unary)
	"/scout.v1.DiscoveryService/WatchKubernetesApiDiscovery": true, // stream
	"/scout.v1.DiscoveryService/GetPrinterColumns":           true,
	"/scout.v1.DiscoveryService/GetTopology":                 true,

	// MetaService (1 unary)
	"/scout.v1.MetaService/SyncDiagnostics": true,

	// HubSessionService (1 unary): the session registry is the leader's.
	"/scout.v1.HubSessionService/GetSession": true,

	// HubAdminService (5 of 8 unary): the ledger of seats and the
	// port-forward authority a block or a freed seat ends are the leader's, and
	// one writer keeps the blocks simple; ListGlobalVariables and the sign-in
	// methods (the policy every replica reads) answer on any
	// replica with that replica's settings.
	"/scout.v1.HubAdminService/ListSeats":        true,
	"/scout.v1.HubAdminService/ReleaseSeat":      true,
	"/scout.v1.HubAdminService/KickUser":         true,
	"/scout.v1.HubAdminService/UnblockUser":      true,
	"/scout.v1.HubAdminService/ListBlockedUsers": true,

	// LicenseService (5 unary)
	"/scout.v1.LicenseService/Activate":       true,
	"/scout.v1.LicenseService/Deactivate":     true,
	"/scout.v1.LicenseService/GetStatus":      true,
	"/scout.v1.LicenseService/ImportLicense":  true,
	"/scout.v1.LicenseService/RequestFreeKey": true,

	// SystemService (2 unary)
	"/scout.v1.SystemService/GetVersion": true,
	"/scout.v1.SystemService/GetConfig":  true,

	// AgentEnrollmentAdminService (9 unary)
	"/scout.v1.AgentEnrollmentAdminService/CreateEnrollmentToken":     true,
	"/scout.v1.AgentEnrollmentAdminService/CreateAgentRecoveryToken":  true,
	"/scout.v1.AgentEnrollmentAdminService/RevokeEnrollmentToken":     true,
	"/scout.v1.AgentEnrollmentAdminService/RevokeAgentAccess":         true,
	"/scout.v1.AgentEnrollmentAdminService/GetAgentInstallParameters": true,
	"/scout.v1.AgentEnrollmentAdminService/ListEnrollmentTokens":      true,
	"/scout.v1.AgentEnrollmentAdminService/GetAgentRegistration":      true,
	"/scout.v1.AgentEnrollmentAdminService/RemoveAgentRegistration":   true,
	"/scout.v1.AgentEnrollmentAdminService/SetAgentDisplayName":       true,

	// ClusterVisibilityService (4 unary): membership and readiness come
	// from the catalog, which runs on the leader only.
	"/scout.v1.ClusterVisibilityService/GetClusterVisibility":        true,
	"/scout.v1.ClusterVisibilityService/SetClusterVisibility":        true,
	"/scout.v1.ClusterVisibilityService/BulkSetClusterVisibility":    true,
	"/scout.v1.ClusterVisibilityService/SetDefaultClusterVisibility": true,

	// KubeAccessService (12 unary): the kubeconfig cluster list and the policy
	// rows come from the catalog, and the per-user token limit is serialized by
	// the leader's per-user lock.
	"/scout.v1.KubeAccessService/IssueKubeToken":         true,
	"/scout.v1.KubeAccessService/ApproveKubeToken":       true,
	"/scout.v1.KubeAccessService/ListKubeconfigClusters": true,
	"/scout.v1.KubeAccessService/ListMyKubeTokens":       true,
	"/scout.v1.KubeAccessService/RevokeMyKubeToken":      true,
	"/scout.v1.KubeAccessService/RenewKubeLease":         true,
	"/scout.v1.KubeAccessService/ListKubeTokens":         true,
	"/scout.v1.KubeAccessService/RevokeUserKubeTokens":   true,
	"/scout.v1.KubeAccessService/ResetKubeLeases":        true,
	"/scout.v1.KubeAccessService/ExtendKubeLease":        true,
	"/scout.v1.KubeAccessService/GetKubectlPolicy":       true,
	"/scout.v1.KubeAccessService/SetKubectlPolicy":       true,
}

// LeaderUnaryInterceptor returns a unary interceptor that rejects leader-only
// methods on non-leader instances. Nil LeaseManager = all methods pass through.
func LeaderUnaryInterceptor(lm *LeaseManager) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req interface{}, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (interface{}, error) {
		if err := checkLeader(lm, ctx, info.FullMethod); err != nil {
			return nil, err
		}
		return handler(ctx, req)
	}
}

// LeaderStreamInterceptor returns a stream interceptor that rejects leader-only
// methods on non-leader instances and binds admitted leader-only streams to the
// current leadership epoch (epoch_stream.go): when the epoch ends the stream is
// cancelled and closes with Unavailable. Other methods are not touched. Nil
// LeaseManager = all methods pass through.
func LeaderStreamInterceptor(lm *LeaseManager) grpc.StreamServerInterceptor {
	return func(srv interface{}, stream grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		if err := checkLeader(lm, stream.Context(), info.FullMethod); err != nil {
			return err
		}
		if lm == nil || !leaderOnly[info.FullMethod] {
			return handler(srv, stream)
		}
		return runInLeaderEpoch(lm, srv, stream, info.FullMethod, handler)
	}
}

// checkLeader verifies the current instance is leader for leader-only methods.
// Returns nil if: (a) lm is nil (desktop mode), (b) method not in leaderOnly map,
// (c) this instance is leader. Otherwise returns codes.Unavailable with trailer.
func checkLeader(lm *LeaseManager, ctx context.Context, method string) error {
	// Nil manager = desktop/embedded mode, pass through
	if lm == nil {
		return nil
	}

	// Method not in leader-only list = pass through
	if !leaderOnly[method] {
		return nil
	}

	// This instance is leader = pass through
	if lm.IsLeader() {
		return nil
	}

	return refuseNotLeader(lm, ctx, method)
}

// refuseNotLeader is the refusal of a leader-only call on a replica without
// leadership: the x-scout-leader trailer (this refusing replica's identity —
// Envoy retries on another host when it sees the header) and Unavailable.
// Logged here: the logging interceptor comes later in the chain and never sees
// a refusal, and a client that keeps landing on a follower (a connection pinned
// to a former leader) was otherwise visible only as an error in the UI. A burst
// at a leadership move is expected; a steady stream is not. The peer is the
// Envoy replica (or other client) that sent it.
func refuseNotLeader(lm *LeaseManager, ctx context.Context, method string) error {
	_ = grpc.SetTrailer(ctx, metadata.Pairs("x-scout-leader", lm.Identity()))
	// A LeaseManager always has a logger (NewLeaseManager); the zero-value
	// managers of the unit tests do not.
	if lm.logger != nil {
		from := "unknown"
		if p, ok := peer.FromContext(ctx); ok && p.Addr != nil {
			from = p.Addr.String()
		}
		lm.logWarn("refused leader-only %s from %s: this replica is not the leader", method, from)
	}
	return status.Error(codes.Unavailable, "not leader; retry on leader instance")
}
