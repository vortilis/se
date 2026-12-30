// dial.go serves Scout's Dial streams and the agents' Data streams.
//
// A Dial goes: Open accepted (response headers: Scout now knows the gateway
// answered and waits for the agent), budgets checked, a connection chosen,
// TunnelDial sent, the agent's DialAck awaited (DialAckTimeout), then its
// Data stream or DialFailed (within the opening budget), Opened, and the
// pair is joined. An agent connection that misses the ack is marked unfit and
// the dial moves to another connection of the cluster on this replica; one
// that answers DialFailed for its own budget or shutdown, likewise. What ends
// the dial is told to Scout as an ErrorInfo reason (tunnelwire); Scout tries
// the next replica on the retryable ones.
package agenttunnel

import (
	"context"
	"errors"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	agentv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/agent/v1"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
	"vortilis.com/vorpilot/internal/enterprise/tunnelwire"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// dialService serves AgentTunnelDialService on the Scout listener.
type dialService struct {
	controlv1.UnimplementedAgentTunnelDialServiceServer
	g *Gateway
}

func (s dialService) Dial(stream controlv1.AgentTunnelDialService_DialServer) error {
	return s.g.dial(stream)
}

func (g *Gateway) dial(stream controlv1.AgentTunnelDialService_DialServer) error {
	first, err := stream.Recv()
	if err != nil {
		return err
	}
	open := first.GetOpen()
	if open == nil || open.GetClusterId() == "" {
		return status.Error(codes.InvalidArgument, "the first frame must be open with a cluster_id")
	}
	if g.draining.Load() {
		return tunnelwire.Error(codes.Unavailable, tunnelwire.ReasonGatewayDraining, "the gateway replica is draining")
	}
	// Headers now: Scout tells a silent gateway from a silent agent.
	if err := stream.SendHeader(metadata.MD{}); err != nil {
		return err
	}
	budget := g.cfg.ConnectTimeout
	if requested := time.Duration(open.GetOpenTimeoutMs()) * time.Millisecond; requested > 0 && requested < budget {
		budget = requested
	}
	openCtx, cancel := context.WithTimeout(stream.Context(), budget)
	defer cancel()
	started := time.Now()
	conn, data, err := g.openThroughAgent(openCtx, open.GetClusterId())
	observeDial(started)
	if err != nil {
		return err
	}
	defer g.table.release(conn)
	if err := stream.Send(&controlv1.DialResponse{Frame: &controlv1.DialResponse_Opened{Opened: &controlv1.AgentTunnelOpened{}}}); err != nil {
		data.done <- status.Error(codes.Canceled, "scout stream ended")
		return err
	}
	p := &pair{clusterID: open.GetClusterId(), conn: conn, startedAt: g.now()}
	scoutErr, agentErr := g.splice(p, stream, data.stream)
	data.done <- agentErr
	return scoutErr
}

// openThroughAgent gets one agent connection of the cluster to open a Data
// stream. On success the connection stays reserved for the pair.
func (g *Gateway) openThroughAgent(ctx context.Context, clusterID string) (*agentConn, *agentData, error) {
	tried := map[*agentConn]bool{}
	var previous tunnelwire.Reason // why the last connection tried did not serve
	for {
		conn, reason := g.table.reserve(clusterID, tried)
		if conn == nil {
			if reason == tunnelwire.ReasonNoAgent && previous != "" {
				// Nothing else to try: tell why the last one did not serve.
				reason = previous
			}
			return nil, nil, refusal(reason)
		}
		tried[conn] = true
		data, retry, err := g.dialOnce(ctx, conn)
		if data != nil {
			return conn, data, nil
		}
		g.table.release(conn)
		if retry == "" {
			return nil, nil, err
		}
		previous = retry
	}
}

// dialOnce sends one dial on conn and waits for its answer: the agent's Data
// stream; or, when another connection of the cluster may still serve the
// dial, the reason to report if none does (retry); or the error that ends it.
func (g *Gateway) dialOnce(ctx context.Context, conn *agentConn) (*agentData, tunnelwire.Reason, error) {
	dial, err := g.table.addDial(conn)
	if err != nil {
		return nil, "", status.Error(codes.Internal, "dial id")
	}
	remaining := g.cfg.ConnectTimeout
	if deadline, ok := ctx.Deadline(); ok {
		remaining = time.Until(deadline)
	}
	if !conn.send(&agentv1.ControlResponse{Message: &agentv1.ControlResponse_Dial{Dial: &agentv1.TunnelDial{
		DialId: dial.id, OpenTimeoutMs: uint32(max(remaining, time.Millisecond) / time.Millisecond), //nolint:gosec // at most a minute
	}}}) {
		g.table.abandon(dial)
		if conn.ctx.Err() != nil {
			// The connection ended just now: another one may serve.
			return nil, tunnelwire.ReasonNoAgent, nil
		}
		// A full outbox: the agent does not read its control stream.
		if g.table.markUnfit(conn) {
			g.logger.TypedWithFields(logpkg.LogTypeGRPC, map[string]any{"cluster_id": conn.clusterID, "instance_id": conn.instanceID}).
				Warn("Agent tunnel connection does not read its control stream; no new dials go to it until it acknowledges one")
		}
		return nil, tunnelwire.ReasonAgentTimeout, nil
	}
	ackTimer := time.NewTimer(g.cfg.DialAckTimeout)
	defer ackTimer.Stop()
	acked := dial.acked
	for {
		select {
		case result := <-dial.result:
			return g.dialResult(conn, result)
		case <-acked:
			acked = nil
			ackTimer.Stop()
		case <-ackTimer.C:
			if !g.table.abandon(dial) {
				// Its Data stream claimed it just now; the result follows.
				return g.dialResult(conn, <-dial.result)
			}
			if g.table.markUnfit(conn) {
				g.logger.TypedWithFields(logpkg.LogTypeGRPC, map[string]any{
					"cluster_id": conn.clusterID, "instance_id": conn.instanceID, "ack_timeout": g.cfg.DialAckTimeout.String(),
				}).Warn("Agent tunnel connection did not acknowledge a dial in time; no new dials go to it until it does")
			}
			return nil, tunnelwire.ReasonAgentTimeout, nil
		case <-conn.ctx.Done():
			if !g.table.abandon(dial) {
				return g.dialResult(conn, <-dial.result)
			}
			return nil, tunnelwire.ReasonNoAgent, nil
		case <-ctx.Done():
			if !g.table.abandon(dial) {
				return g.dialResult(conn, <-dial.result)
			}
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return nil, "", refusal(tunnelwire.ReasonAgentTimeout)
			}
			return nil, "", status.FromContextError(ctx.Err()).Err()
		}
	}
}

// dialResult judges the agent's answer to one dial.
func (g *Gateway) dialResult(conn *agentConn, result dialResult) (*agentData, tunnelwire.Reason, error) {
	if result.data != nil {
		if conn.ctx.Err() != nil {
			// Its connection ended as the stream arrived: the stream ends with
			// it, so tell Scout nothing opened and let another one serve.
			result.data.done <- status.Error(codes.Unavailable, "the agent connection ended")
			return nil, tunnelwire.ReasonNoAgent, nil
		}
		return result.data, "", nil
	}
	switch result.failed.GetReason() {
	case agentv1.TunnelDialFailureReason_TUNNEL_DIAL_FAILURE_REASON_STREAM_LIMIT:
		return nil, tunnelwire.ReasonStreamLimit, nil
	case agentv1.TunnelDialFailureReason_TUNNEL_DIAL_FAILURE_REASON_SHUTTING_DOWN:
		g.table.setRetiring(conn, agentv1.TunnelRetiringReason_TUNNEL_RETIRING_REASON_SHUTDOWN)
		return nil, tunnelwire.ReasonNoAgent, nil
	default:
		return nil, "", tunnelwire.ErrorWithMetadata(codes.Unavailable, tunnelwire.ReasonAgentDialFailed,
			"the agent could not connect to the Kubernetes API",
			map[string]string{tunnelwire.AgentFailureMetadataKey: result.failed.GetReason().String()})
	}
}

// refusal is the status Scout gets for a reason the gateway refused a dial.
func refusal(reason tunnelwire.Reason) error {
	switch reason {
	case tunnelwire.ReasonStreamLimit:
		return tunnelwire.Error(codes.ResourceExhausted, reason, "the tunnel stream budget is exhausted")
	case tunnelwire.ReasonAgentTimeout:
		return tunnelwire.Error(codes.DeadlineExceeded, reason, "the agent did not answer the dial in time")
	case tunnelwire.ReasonGatewayDraining:
		return tunnelwire.Error(codes.Unavailable, reason, "the gateway replica is draining")
	default:
		return tunnelwire.Error(codes.Unavailable, tunnelwire.ReasonNoAgent, "no agent of the cluster is connected to this gateway replica")
	}
}

// Data serves one agent Data stream: it hands the stream to the dial it
// answers and waits for the pair's verdict.
func (s agentService) Data(stream agentv1.AgentTunnelService_DataServer) error {
	return s.g.data(stream)
}

func (g *Gateway) data(stream agentv1.AgentTunnelService_DataServer) error {
	tr, _, err := transportPeer(stream.Context())
	if err != nil {
		return err
	}
	ids := metadata.ValueFromIncomingContext(stream.Context(), tunnelwire.DialIDMetadataKey)
	if len(ids) != 1 {
		return status.Error(codes.InvalidArgument, "one dial id is required")
	}
	dial, err := g.table.claim(ids[0], tr)
	switch {
	case errors.Is(err, errDialWrongTransport):
		return status.Error(codes.PermissionDenied, "the dial belongs to another connection")
	case err != nil:
		// Late: the dial was abandoned (Scout gave up, or the ack timed out).
		return status.Error(codes.NotFound, "the dial is not pending")
	}
	data := &agentData{stream: stream, done: make(chan error, 1)}
	dial.ackOnce.Do(func() { close(dial.acked) })
	dial.result <- dialResult{data: data}
	select {
	case err := <-data.done:
		return err
	case <-dial.conn.ctx.Done():
		// The dial may not have been joined yet; the pair, if any, ends too.
		return status.Error(codes.Unavailable, "the agent connection ended")
	}
}
