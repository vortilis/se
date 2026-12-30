// epoch.go contains leadership-epoch context plumbing shared by the private
// authority server interceptors and service handlers, and the "not leader"
// refusal both ends agree on (errNotLeader, IsNotLeader).
package pfauthority

import (
	"context"
	"strings"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	// notLeaderMessage is the refusal's text, kept from before the reason
	// existed: a scout-pf rolled out before its leader still recognizes it.
	notLeaderMessage = "port-forward authority is not leader"
	// notLeaderReason is the google.rpc.ErrorInfo reason of the refusal.
	notLeaderReason = "PF_AUTHORITY_NOT_LEADER"
	// errorDomain is the google.rpc.ErrorInfo domain of authority refusals.
	errorDomain = "pf-authority.vortilis.com"
)

// errNotLeader is the refusal a replica that does not hold leadership gives.
// Every Scout replica listens; only the leader serves. The reason tells the
// client to open a new connection: one already open stays pinned to this
// replica through the Service, and asking again over it never reaches the
// leader.
func errNotLeader() error {
	st := status.New(codes.Unavailable, notLeaderMessage)
	detailed, err := st.WithDetails(&errdetails.ErrorInfo{Reason: notLeaderReason, Domain: errorDomain})
	if err != nil {
		return st.Err()
	}
	return detailed.Err()
}

// IsNotLeader reports whether err is the refusal of a replica without
// leadership: Unavailable with notLeaderReason in errorDomain, or — from a
// leader of an older build, during a rollout — Unavailable with the refusal's
// text.
func IsNotLeader(err error) bool {
	// FromError also unwraps an error that wraps a status (fmt.Errorf %w).
	st, ok := status.FromError(err)
	if err == nil || !ok || st.Code() != codes.Unavailable {
		return false
	}
	for _, detail := range st.Details() {
		if info, ok := detail.(*errdetails.ErrorInfo); ok && info.GetDomain() == errorDomain && info.GetReason() == notLeaderReason {
			return true
		}
	}
	return strings.Contains(st.Message(), notLeaderMessage)
}

// EpochProvider exposes the current cancellable leadership tenure.
type EpochProvider interface {
	CurrentEpoch() (epoch string, ctx context.Context, ok bool)
}

type epochContextKey struct{}

type epochValue struct {
	id       string
	ctx      context.Context
	provider EpochProvider
}

func (e epochValue) current() bool {
	if e.ctx == nil || e.ctx.Err() != nil {
		return false
	}
	if e.provider == nil {
		return true
	}
	id, leaderCtx, ok := e.provider.CurrentEpoch()
	return ok && id == e.id && leaderCtx != nil && leaderCtx.Err() == nil
}

func epochFromContext(ctx context.Context) (epochValue, bool) {
	v, ok := ctx.Value(epochContextKey{}).(epochValue)
	return v, ok && v.id != "" && v.ctx != nil
}

func bindEpoch(parent context.Context, provider EpochProvider) (context.Context, context.CancelFunc, error) {
	if provider == nil {
		return nil, nil, errNotLeader()
	}
	epoch, leaderCtx, ok := provider.CurrentEpoch()
	if !ok {
		return nil, nil, errNotLeader()
	}
	ctx, cancel := context.WithCancel(parent)
	stop := context.AfterFunc(leaderCtx, cancel)
	ctx = context.WithValue(ctx, epochContextKey{}, epochValue{id: epoch, ctx: leaderCtx, provider: provider})
	return ctx, func() {
		stop()
		cancel()
	}, nil
}

// EpochUnaryInterceptor rejects followers and binds every RPC to the current
// leadership epoch so loss of leadership cancels in-flight handlers.
func EpochUnaryInterceptor(provider EpochProvider) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		bound, cancel, err := bindEpoch(ctx, provider)
		if err != nil {
			return nil, err
		}
		defer cancel()
		return handler(bound, req)
	}
}

type contextServerStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s *contextServerStream) Context() context.Context { return s.ctx }

// EpochStreamInterceptor applies the same epoch guard to policy feeds.
func EpochStreamInterceptor(provider EpochProvider) grpc.StreamServerInterceptor {
	return func(srv any, stream grpc.ServerStream, _ *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		bound, cancel, err := bindEpoch(stream.Context(), provider)
		if err != nil {
			return err
		}
		defer cancel()
		return handler(srv, &contextServerStream{ServerStream: stream, ctx: bound})
	}
}
