// dial_trace.go lets a caller see how far a tunnel dial got.
//
// net/http detaches a dial from its request's cancellation (Transport.getConn:
// the connection may serve a later request), so when a request times out
// before its dial finishes, the caller gets a bare context.DeadlineExceeded and
// never the dial's own error. The leader's health check needs to know which
// hop was silent — the gateway, the agent, or the cluster's API after the
// connection was made — and reads it from a DialTrace it put into the request
// context: request context values survive context.WithoutCancel, so the trace
// reaches gatewayVersionDialer.DialContext.
//
// A trace records the stage of the latest transition of any dial made under
// it. The health check closes its idle connections before probing, so it
// dials exactly once per check and the stage is that dial's.
package remotecluster

import (
	"context"
	"sync/atomic"
)

// DialStage is how far a tunnel dial got.
type DialStage uint32

const (
	// DialStageNone: no tunnel dial started under the trace.
	DialStageNone DialStage = iota
	// DialStageGateway: opening the tunnel to the gateway (hub side).
	DialStageGateway
	// DialStageAgent: the tunnel is open and the dial was sent on to the agent,
	// which has not answered yet.
	DialStageAgent
	// DialStageConnected: the agent connected to the cluster's API endpoint.
	DialStageConnected
)

// DialTrace records the stage tunnel dials reached. The zero value is ready to
// use; it is safe for concurrent use.
type DialTrace struct {
	stage atomic.Uint32
}

// Stage is the stage of the latest transition.
func (t *DialTrace) Stage() DialStage { return DialStage(t.stage.Load()) }

func (t *DialTrace) enter(stage DialStage) {
	if t != nil {
		t.stage.Store(uint32(stage))
	}
}

type dialTraceKey struct{}

// WithDialTrace returns ctx carrying trace for the tunnel dials made under it.
func WithDialTrace(ctx context.Context, trace *DialTrace) context.Context {
	return context.WithValue(ctx, dialTraceKey{}, trace)
}

// dialTraceFrom returns the trace ctx carries, or nil (enter is nil-safe).
func dialTraceFrom(ctx context.Context) *DialTrace {
	trace, _ := ctx.Value(dialTraceKey{}).(*DialTrace)
	return trace
}
