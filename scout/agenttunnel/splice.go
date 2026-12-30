// splice.go joins a Scout Dial stream with the agent's Data stream: one
// goroutine per direction, each reading one stream and writing the other. A
// blocked write holds only its own stream, because each stream has its own
// flow-control window; the other streams of both connections go on.
//
// HALF-CLOSE. Both gateway legs are server streams, and a gRPC server cannot
// close only its sending side: returning from the handler sends trailers and
// RST_STREAM. So a side announces it sends nothing more with a close_write
// frame, which the gateway forwards to the other leg; a leg that ends its
// sending side the gRPC way (CloseSend, seen as EOF) is forwarded as
// close_write too. The pair ends OK once both directions have closed; any
// error ends both legs at once, each with a status.
package agenttunnel

import (
	"context"
	"errors"
	"io"
	"sync/atomic"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	agentv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/agent/v1"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
	"vortilis.com/vorpilot/internal/enterprise/tunnelwire"
)

// direction is one half of a pair, with what the stall sweep reads.
type direction struct {
	// blockedSince is the UnixNano at which the current write started, zero
	// while none is in progress: a write blocked this long means the reader
	// on that side took nothing that whole time (its window stayed full).
	blockedSince atomic.Int64
	bytes        atomic.Uint64
}

func (d *direction) write(now func() time.Time, send func() error, size int) error {
	d.blockedSince.Store(now().UnixNano())
	err := send()
	d.blockedSince.Store(0)
	if err == nil {
		d.bytes.Add(uint64(size)) //nolint:gosec // a frame size
	}
	return err
}

// blockedFor is how long the current write has been blocked (zero: none).
func (d *direction) blockedFor(now time.Time) time.Duration {
	since := d.blockedSince.Load()
	if since == 0 {
		return 0
	}
	return now.Sub(time.Unix(0, since))
}

// pair is one joined Scout stream and agent stream.
type pair struct {
	clusterID string
	conn      *agentConn
	startedAt time.Time
	// toAgent carries Scout's writes (an upload, a request body); toScout the
	// cluster's answer.
	toAgent, toScout direction
	cancel           context.CancelCauseFunc
}

// errStalledReader is the cause that ends a pair the stall sweep closed.
var errStalledReader = errors.New("stalled reader")

// stalledFor is the longer of the two directions' blocked writes.
func (p *pair) stalledFor(now time.Time) time.Duration {
	return max(p.toAgent.blockedFor(now), p.toScout.blockedFor(now))
}

func (p *pair) transferred() uint64 { return p.toAgent.bytes.Load() + p.toScout.bytes.Load() }

// splice runs the pair until both directions closed or either failed, then
// reports the outcome for each leg: scoutErr is the Dial handler's return
// value, agentErr the Data handler's. The goroutines it started may still
// unwind for a moment after it returns; returning the handlers tears the
// streams down, which unblocks them.
func (g *Gateway) splice(p *pair, scout controlv1.AgentTunnelDialService_DialServer, agent agentv1.AgentTunnelService_DataServer) (scoutErr, agentErr error) {
	// Not derived from either stream: the cause must say which side ended.
	pairCtx, cancel := context.WithCancelCause(context.Background())
	defer cancel(context.Canceled)
	p.cancel = cancel
	for _, stop := range []func() bool{
		context.AfterFunc(scout.Context(), func() { cancel(legError{scout: true, err: context.Cause(scout.Context())}) }),
		context.AfterFunc(agent.Context(), func() { cancel(legError{scout: false, err: context.Cause(agent.Context())}) }),
		context.AfterFunc(p.conn.ctx, func() { cancel(context.Cause(p.conn.ctx)) }),
	} {
		defer stop()
	}
	g.table.addPair(p)
	defer g.endPair(p)

	done := make(chan error, 2)
	go func() { done <- g.forwardToAgent(p, scout, agent) }()
	go func() { done <- g.forwardToScout(p, agent, scout) }()
	for finished := 0; finished < 2; finished++ {
		select {
		case err := <-done:
			if err != nil {
				cancel(err)
				return pairOutcome(err)
			}
		case <-pairCtx.Done():
			return pairOutcome(context.Cause(pairCtx))
		}
	}
	return nil, nil
}

// forwardToAgent copies Scout's frames to the agent until Scout closes its
// side.
func (g *Gateway) forwardToAgent(p *pair, scout controlv1.AgentTunnelDialService_DialServer, agent agentv1.AgentTunnelService_DataServer) error {
	closeWrite := func() error {
		return p.toAgent.write(g.now, func() error {
			return agent.Send(&agentv1.DataResponse{Chunk: &agentv1.DataResponse_CloseWrite{CloseWrite: true}})
		}, 0)
	}
	for {
		frame, err := scout.Recv()
		if errors.Is(err, io.EOF) {
			return closeWrite()
		}
		if err != nil {
			return legError{scout: true, err: err}
		}
		switch body := frame.GetFrame().(type) {
		case *controlv1.DialRequest_Data:
			data := body.Data
			if err := p.toAgent.write(g.now, func() error {
				return agent.Send(&agentv1.DataResponse{Chunk: &agentv1.DataResponse_Data{Data: data}})
			}, len(data)); err != nil {
				return legError{scout: false, err: err}
			}
		case *controlv1.DialRequest_CloseWrite:
			return closeWrite()
		default:
			return legError{scout: true, err: status.Error(codes.InvalidArgument, "only data and close_write may follow open")}
		}
	}
}

// forwardToScout copies the agent's frames to Scout until the agent closes
// its side.
func (g *Gateway) forwardToScout(p *pair, agent agentv1.AgentTunnelService_DataServer, scout controlv1.AgentTunnelDialService_DialServer) error {
	closeWrite := func() error {
		return p.toScout.write(g.now, func() error {
			return scout.Send(&controlv1.DialResponse{Frame: &controlv1.DialResponse_CloseWrite{CloseWrite: true}})
		}, 0)
	}
	for {
		frame, err := agent.Recv()
		if errors.Is(err, io.EOF) {
			return closeWrite()
		}
		if err != nil {
			return legError{scout: false, err: err}
		}
		switch body := frame.GetChunk().(type) {
		case *agentv1.DataRequest_Data:
			data := body.Data
			if err := p.toScout.write(g.now, func() error {
				return scout.Send(&controlv1.DialResponse{Frame: &controlv1.DialResponse_Data{Data: data}})
			}, len(data)); err != nil {
				return legError{scout: true, err: err}
			}
		case *agentv1.DataRequest_CloseWrite:
			return closeWrite()
		default:
			return legError{scout: false, err: status.Error(codes.InvalidArgument, "only data and close_write are allowed")}
		}
	}
}

// legError is a failure of one leg: the other leg learns of it with a status.
type legError struct {
	scout bool
	err   error
}

func (e legError) Error() string { return e.err.Error() }
func (e legError) Unwrap() error { return e.err }

// pairOutcome turns why a pair ended into each leg's status. The leg that
// failed gets nothing it could use (its stream is gone already); the other
// leg is told the peer went away, or why the gateway ended the pair.
func pairOutcome(cause error) (scoutErr, agentErr error) {
	var leg legError
	switch {
	case errors.Is(cause, errStalledReader):
		stalled := tunnelwire.Error(codes.Aborted, tunnelwire.ReasonStalledReader, "the stream's reader took nothing for the stall bound")
		return stalled, stalled
	case errors.As(cause, &leg) && leg.scout:
		return status.Error(codes.Canceled, "scout stream ended"), status.Error(codes.Unavailable, "the hub side of the stream ended")
	case errors.As(cause, &leg):
		return status.Error(codes.Unavailable, "the agent side of the stream ended"), status.Error(codes.Canceled, "agent stream ended")
	case errors.Is(cause, errGatewayStopping):
		stopping := status.Error(codes.Unavailable, "the gateway replica stopped")
		return stopping, stopping
	default:
		// The agent connection or one of the streams' contexts ended.
		return status.Error(codes.Unavailable, "the agent connection ended"), status.Error(codes.Unavailable, "the stream ended")
	}
}
