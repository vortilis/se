// epoch_stream.go binds leader-only server streams to the leadership epoch
// they were opened in.
//
// The admission check (checkLeader) runs once, when a stream opens. Without a
// binding, a WatchClusters or WatchKubernetesApiDiscovery stream opened on the
// leader keeps running — heartbeats included — after that pod loses the lease,
// so the client never reconnects to the new leader. Here the handler's stream
// context is derived from the stream context AND the epoch context published by
// CurrentEpoch: when the epoch ends (leadership lost or re-acquired as a new
// tenure) the handler is cancelled, and the Canceled/nil it typically returns
// is reported as Unavailable, the code clients already treat as "reconnect
// through Envoy to the current leader".
//
// Scope: only leaderOnly methods and only with a LeaseManager. Every other
// stream, and every stream on a nil manager (Desktop, Server CE), is passed
// through untouched. Same shape as the port-forward authority's epoch
// interceptor (VorPilot Server, pfauthority/epoch.go).
package leadership

import (
	"context"
	"errors"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// epochEndedMessage is the Unavailable message of a stream whose epoch ended.
const epochEndedMessage = "leadership epoch ended; reconnect to the current leader"

// epochBoundStream overrides Context with the epoch-bound context.
type epochBoundStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s *epochBoundStream) Context() context.Context { return s.ctx }

// runInLeaderEpoch runs a leader-only stream handler inside the current
// epoch. CALLER guarantees lm != nil and that checkLeader admitted the call.
// A leader that has no current epoch (the instant between losing the lease and
// the isLeader flip) is rejected exactly like a follower.
func runInLeaderEpoch(lm *LeaseManager, srv any, stream grpc.ServerStream, method string, handler grpc.StreamHandler) error {
	_, epochCtx, ok := lm.CurrentEpoch()
	if !ok {
		return refuseNotLeader(lm, stream.Context(), method)
	}
	ctx, cancel := context.WithCancel(stream.Context())
	stop := context.AfterFunc(epochCtx, cancel)
	defer func() {
		stop()
		cancel()
	}()
	err := handler(srv, &epochBoundStream{ServerStream: stream, ctx: ctx})
	if epochCtx.Err() == nil {
		return err
	}
	return epochEndedStatus(err)
}

// epochEndedStatus maps the result of a handler whose epoch ended: nil and
// cancellation (the handler saw its context end) become Unavailable; any other
// error — e.g. ResourceExhausted, or an Unavailable the handler chose itself —
// is the handler's own verdict and is kept.
func epochEndedStatus(err error) error {
	if err == nil || errors.Is(err, context.Canceled) || status.Code(err) == codes.Canceled {
		return status.Error(codes.Unavailable, epochEndedMessage)
	}
	return err
}
