// Package tunnelwire holds what the three ends of the agent tunnel — the
// agent, the tunnel gateway and Scout — must agree on beyond the proto: frame
// and message sizes, the connection-level gRPC tuning, the dial refusal
// reasons and how they travel (google.rpc.ErrorInfo). The same reasons also
// name the few refusals of the gateway's other services that a caller acts on
// — the agent's credential writer, Scout's access cache — so one domain and
// one ReasonOf serve all of them.
//
// FLOW CONTROL. Every tunneled connection is one gRPC stream with an explicit
// window (BDP estimation off): a slow reader stops only its own stream, all
// the way back to the source, and holds at most one window of memory on each
// hop. The connection window is large and refilled as data arrives, not as the
// application reads it, so it never stalls the other streams.
package tunnelwire

import (
	"errors"
	"time"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/status"
	agentv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/agent/v1"
)

const (
	// ProtocolVersion is the tunnel protocol this build speaks.
	ProtocolVersion = agentv1.TunnelProtocolVersion_TUNNEL_PROTOCOL_VERSION_1

	// MaxChunkBytes is the largest data frame a side sends.
	MaxChunkBytes = 32 * 1024
	// MaxMessageBytes bounds every tunnel message: a frame plus framing, far
	// below the stream window, so a peer cannot make the receiver buffer more
	// than the window (gRPC checks the length before reading the body).
	MaxMessageBytes = 64 * 1024
	// ConnectionWindow is the HTTP/2 connection window: large, because gRPC
	// refills it on receipt; it never bounds memory, the stream windows do.
	ConnectionWindow = 16 * 1024 * 1024
	// AgentStreamWindow is the agent's own receive window: the agent only
	// receives what is uploaded into a pod, and the gateway paces it anyway.
	AgentStreamWindow = 1024 * 1024
	// ReadBufferSize is the per-connection read buffer of the gRPC transport.
	ReadBufferSize = 16 * 1024
	// NotSentLowat keeps at most this much unsent data in a socket, so a dial
	// or a ping never waits behind megabytes of queued bulk data. Each message
	// of another stream on a busy connection waits about this much divided by
	// the link's bandwidth (plus what is in flight): one tunnel frame
	// (MaxChunkBytes) keeps that near 30 ms at 8 Mbit/s, where 128 KiB cost a
	// new connection — three or four such waits — about 0.8 s. Throughput is
	// bound by the stream window, not by this.
	NotSentLowat = 32 * 1024

	// KeepaliveEnforcementMinTime is the shortest ping interval a tunnel
	// listener accepts: well below the clients' 20s minimum, so jitter never
	// earns a too_many_pings GOAWAY.
	KeepaliveEnforcementMinTime = 10 * time.Second
	// ClientKeepaliveTime / ClientKeepaliveTimeout are the defaults of the
	// agent and Scout ends.
	ClientKeepaliveTime    = 30 * time.Second
	ClientKeepaliveTimeout = 20 * time.Second

	// DialIDMetadataKey carries the dial a Data stream answers.
	DialIDMetadataKey = "dial-id"
)

// ErrorDomain is the google.rpc.ErrorInfo domain of tunnel refusals, and of
// the access-credential refusals below: they come from the same gateway.
const ErrorDomain = "tunnel.vortilis.com"

// Reason is a dial refusal or stream end reason, or a refusal the gateway's
// enrollment or registry service gives about an access credential
// (google.rpc.ErrorInfo.reason).
type Reason string

const (
	// ReasonNoAgent: this replica holds no usable connection of the cluster's
	// agent. Another replica may.
	ReasonNoAgent Reason = "NO_AGENT"
	// ReasonAgentDialFailed: the agent could not connect to its Kubernetes API.
	ReasonAgentDialFailed Reason = "AGENT_DIAL_FAILED"
	// ReasonAgentTimeout: the agent did not answer the dial in time.
	ReasonAgentTimeout Reason = "AGENT_TIMEOUT"
	// ReasonGatewayDraining: the replica is stopping and takes no new dials.
	ReasonGatewayDraining Reason = "GATEWAY_DRAINING"
	// ReasonStreamLimit: the replica's or the agent's stream budget is spent.
	ReasonStreamLimit Reason = "STREAM_LIMIT"
	// ReasonStalledReader: the stream's reader took nothing for the stall
	// bound while its window stayed full; only that stream was closed.
	ReasonStalledReader Reason = "STALLED_READER"
	// ReasonProtocolUnsupported: the replica does not speak the agent's tunnel
	// protocol version. An answer to the agent, never to Scout; it says
	// nothing about the agent's identity.
	ReasonProtocolUnsupported Reason = "PROTOCOL_UNSUPPORTED"
	// ReasonAccessCredentialNotNewer: the hub keeps the agent's current access
	// credential, which outlives the one just published (the agent's token TTL
	// was lowered). An answer to the agent's credential writer, not a failure:
	// the current credential serves, and a later publish is accepted.
	ReasonAccessCredentialNotNewer Reason = "ACCESS_CREDENTIAL_NOT_NEWER"
	// ReasonAccessCredentialExpired: the registry holds the agent's access
	// credential, but it has expired. The registry service's answer to Scout's
	// access cache, which keeps it as the cause (UNHEALTHY at once) instead of
	// a transient "unavailable".
	ReasonAccessCredentialExpired Reason = "ACCESS_CREDENTIAL_EXPIRED"
	// ReasonClusterNotRegistered: the registry has no registration of the
	// cluster (never enrolled, or deleted), unlike a registered one whose
	// credential is not there yet. The registry service's answer to Scout's
	// access cache, which keeps it as the cause so the cluster reads as absent.
	ReasonClusterNotRegistered Reason = "CLUSTER_NOT_REGISTERED"
)

// Error is a status carrying reason in its ErrorInfo.
func Error(code codes.Code, reason Reason, message string) error {
	return ErrorWithMetadata(code, reason, message, nil)
}

// ErrorWithMetadata is Error with ErrorInfo metadata (no secrets, no
// addresses: the status reaches Scout's logs).
func ErrorWithMetadata(code codes.Code, reason Reason, message string, metadata map[string]string) error {
	st := status.New(code, message)
	detailed, err := st.WithDetails(&errdetails.ErrorInfo{Reason: string(reason), Domain: ErrorDomain, Metadata: metadata})
	if err != nil {
		return st.Err()
	}
	return detailed.Err()
}

// ReasonOf returns the tunnel reason err carries, or "".
func ReasonOf(err error) Reason {
	info := errorInfo(err)
	if info == nil {
		return ""
	}
	return Reason(info.GetReason())
}

func errorInfo(err error) *errdetails.ErrorInfo {
	if err == nil {
		return nil
	}
	st, ok := status.FromError(err)
	if !ok {
		var wrapped interface{ GRPCStatus() *status.Status }
		if !errors.As(err, &wrapped) {
			return nil
		}
		st = wrapped.GRPCStatus()
	}
	for _, detail := range st.Details() {
		if info, ok := detail.(*errdetails.ErrorInfo); ok && info.GetDomain() == ErrorDomain {
			return info
		}
	}
	return nil
}

// AgentFailureMetadataKey carries the agent's own failure reason with
// ReasonAgentDialFailed.
const AgentFailureMetadataKey = "agent_reason"

// ServerOptions are the flow-control and framing options of both gateway
// listeners; window is the per-stream window and maxStreams the transport's
// stream bound (kept above the gateway's own budgets so gRPC never queues a
// stream silently). Write buffers are shared across idle connections: gRPC's
// default since v1.84, which deprecated the option that used to switch it on.
func ServerOptions(window int, maxStreams uint32) []grpc.ServerOption {
	return []grpc.ServerOption{
		grpc.InitialWindowSize(int32(window)), //nolint:gosec // validated <= 16MiB
		grpc.InitialConnWindowSize(ConnectionWindow),
		grpc.MaxRecvMsgSize(MaxMessageBytes),
		grpc.MaxSendMsgSize(MaxMessageBytes),
		grpc.MaxConcurrentStreams(maxStreams),
		grpc.ReadBufferSize(ReadBufferSize),
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{
			MinTime: KeepaliveEnforcementMinTime, PermitWithoutStream: true,
		}),
	}
}

// DialOptions are the matching client options of the agent and Scout ends
// (shared write buffers too — gRPC's default since v1.84).
func DialOptions(window int, keepaliveTime, keepaliveTimeout time.Duration) []grpc.DialOption {
	return []grpc.DialOption{
		grpc.WithInitialWindowSize(int32(window)), //nolint:gosec // validated <= 16MiB
		grpc.WithInitialConnWindowSize(ConnectionWindow),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(MaxMessageBytes), grpc.MaxCallSendMsgSize(MaxMessageBytes)),
		grpc.WithReadBufferSize(ReadBufferSize),
		grpc.WithKeepaliveParams(keepalive.ClientParameters{
			Time: keepaliveTime, Timeout: keepaliveTimeout, PermitWithoutStream: true,
		}),
	}
}
