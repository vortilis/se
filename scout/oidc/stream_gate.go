// stream_gate.go provides StreamGate: the single authority for tearing down
// in-flight server streams, plus the post-OIDC "session enforcement" interceptors
// that register each open stream and reject requests from blocked users.
//
// Why it lives here: teardown must be keyed by user, and the user identity only
// exists AFTER the OIDC interceptor has run (guard.go wraps the stream context
// with the user). The licensing interceptor runs BEFORE OIDC and therefore
// cannot key by user. So the gate + its interceptors are mounted one layer below
// OIDC.
//
// Three triggers drive the gate:
//   - deployment block   → CancelAll             (server wiring:
//     DeploymentPolicy.OnBlocked → CancelAll on entitled→blocked)
//   - a user kept out    → RecheckWhereWith      (blocked, or their seat freed:
//     the hub's accessEnforcer, on every replica, with the reason as the status)
//   - token revoke       → CancelUser            (SessionRegistry.CheckAndCancel)
//
// A fourth trigger, cluster visibility, closes only the
// streams a handler scoped to a cluster — see stream_gate_scope.go (CancelWhere).
// A fifth, a caller's groups or sign-in changing, closes the
// streams opened with an identity that no longer holds — see
// stream_gate_identity.go (RecheckUser, RecheckAll).
//
// The gate holds no policy and imports no licensing/config: the interceptor
// factories take plain closures so package oidc stays free of a licensing import
// (the server layer, which imports both, supplies the closures).
package oidc

import (
	"context"
	"strings"
	"sync"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"vortilis.com/vorpilot/internal/identity"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// gateEntry is one tracked in-flight stream: its cancel func and the owning user
// (empty for OIDC-exempt/no-identity streams, e.g. reflection — those are still
// tracked so CancelAll can tear them down, but CancelUser never matches them).
//
// identity is what the stream was opened with (user is identity.User).
//
// scope / refusal are set by the handler through clusteraccess.ScopeStream; closeErr
// is set by CancelWhere or a recheck before it cancels, and becomes the stream's
// status. All three are guarded by StreamGate.mu.
type gateEntry struct {
	cancel   context.CancelFunc
	user     string
	identity StreamIdentity
	scope    *StreamScope
	refusal  func() error
	closeErr error
}

// StreamGate tracks the cancel func of every in-flight server stream so a
// deployment-level block (CancelAll), a token revoke (CancelUser), a user kept
// out (RecheckWhereWith), a cluster visibility change (CancelWhere) or a
// caller's changed identity (RecheckUser, RecheckAll) can tear them down.
// Nil-safe: a nil *StreamGate makes every method a no-op.
type StreamGate struct {
	mu            sync.Mutex
	nextID        uint64
	entries       map[uint64]*gateEntry
	isAdmin       func(context.Context) bool // SetAdminResolver; nil = nobody is admin
	identityCheck func(StreamIdentity) error // SetIdentityCheck; nil = nothing is rechecked
}

// NewStreamGate returns an empty gate.
func NewStreamGate() *StreamGate {
	return &StreamGate{entries: make(map[uint64]*gateEntry)}
}

// Add registers a stream's cancel func under the given user and returns an id
// for Remove. Nil gate → returns 0 (Remove is then a no-op).
func (g *StreamGate) Add(cancel context.CancelFunc, user string) uint64 {
	return g.add(cancel, StreamIdentity{User: user})
}

// add registers a stream with the identity it was opened with.
func (g *StreamGate) add(cancel context.CancelFunc, ident StreamIdentity) uint64 {
	if g == nil || cancel == nil {
		return 0
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.nextID++
	id := g.nextID
	g.entries[id] = &gateEntry{cancel: cancel, user: ident.User, identity: ident}
	return id
}

// Remove drops a tracked stream (called from the interceptor's defer when the
// stream ends). Idempotent; nil-safe.
func (g *StreamGate) Remove(id uint64) {
	if g == nil || id == 0 {
		return
	}
	g.mu.Lock()
	delete(g.entries, id)
	g.mu.Unlock()
}

// CancelAll cancels every tracked stream and returns how many were cancelled.
// Snapshot-then-call outside the lock so a handler's teardown (which calls
// Remove) can't deadlock against CancelAll. Nil-safe.
func (g *StreamGate) CancelAll() int {
	if g == nil {
		return 0
	}
	g.mu.Lock()
	snapshot := make([]context.CancelFunc, 0, len(g.entries))
	for _, e := range g.entries {
		snapshot = append(snapshot, e.cancel)
	}
	g.mu.Unlock()

	for _, cancel := range snapshot {
		cancel()
	}
	return len(snapshot)
}

// CancelUser cancels every tracked stream owned by email (case-insensitive,
// mirroring cancelAllUserStreams) and returns how many were cancelled. Cancel
// funcs are called outside the lock. Nil-safe; empty email matches nothing.
func (g *StreamGate) CancelUser(email string) int {
	if g == nil || email == "" {
		return 0
	}
	g.mu.Lock()
	var snapshot []context.CancelFunc
	for _, e := range g.entries {
		if e.user != "" && strings.EqualFold(e.user, email) {
			snapshot = append(snapshot, e.cancel)
		}
	}
	g.mu.Unlock()

	for _, cancel := range snapshot {
		cancel()
	}
	return len(snapshot)
}

// --- post-OIDC session-enforcement interceptors ---
//
// These sit AFTER the OIDC interceptor (which populates the user into the stream
// context). They reject requests from people kept out and, for streams, register
// the stream with the gate so it can be torn down out-of-band.
//
// All policy is injected as closures so package oidc does not import licensing:
//   - refuse(ctx)             → SessionRegistry.AccessRefusal  (blocked, or seat freed)
//   - deploymentBlocked()     → Resolver.IsDeploymentBlocked   (asked again once registered)
//   - enforced(method)        → !rpcpolicy.IsAlwaysAllowed     (skip diagnostics)
// Note: enforced() uses rpcpolicy's alwaysAllowed set, which differs on purpose
// from oidcAllowList (guard.go) — OIDC-exempt methods carry no user, so
// refuse has nobody to refuse and they pass regardless.

// StreamGateStreamInterceptor rejects the callers refuse names and registers
// every passing stream with the gate. A nil gate short-circuits to a plain
// pass-through: nothing to enforce or cancel.
func StreamGateStreamInterceptor(
	gate *StreamGate,
	refuse func(ctx context.Context) error,
	deploymentBlocked func() bool,
	enforced func(method string) bool,
	log *logpkg.Logger,
) grpc.StreamServerInterceptor {
	return func(srv interface{}, stream grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		if gate == nil {
			return handler(srv, stream)
		}

		user := identity.UserFromContext(stream.Context())
		ident := StreamIdentity{
			Method: info.FullMethod, User: user,
			Groups: identity.GroupsFromContext(stream.Context()), GroupsFromObject: GroupsFromObject(stream.Context()),
		}
		gated := enforced != nil && enforced(info.FullMethod)

		if gated && refuse != nil {
			if err := refuse(stream.Context()); err != nil {
				logRefusal(log, info.FullMethod, user, err)
				return err
			}
		}

		ctx, cancel := context.WithCancel(stream.Context())
		defer cancel()
		id := gate.add(cancel, ident)
		defer gate.Remove(id)

		// TOCTOU: the block, kick or freed seat may have come between the check
		// above and Add(), racing CancelAll/CancelUser. Re-check so a stream that
		// slipped in during the transition self-rejects instead of streaming on.
		if gated && refuse != nil {
			if err := refuse(stream.Context()); err != nil {
				return err
			}
		}
		if gated && deploymentBlocked != nil && deploymentBlocked() {
			// The licensing interceptor's words: it is the hub, not the person.
			return status.Error(codes.PermissionDenied, "deployment not licensed")
		}
		// The same for the caller's groups: a change between the guard's read
		// and the registration was rechecked against no stream of this one.
		if err := gate.checkIdentity(ident); err != nil {
			return err
		}

		// The stream scope lets the handler bind this stream to a cluster
		// (clusteraccess.ScopeStream) without knowing the gate.
		err := handler(srv, &wrappedStream{ServerStream: stream, ctx: withStreamHandle(ctx, gate, id)})
		// A stream closed by CancelWhere answers with the refusal its handler
		// registered, not with whatever the handler made of the cancellation:
		// the client must see the same status as a request that never got in.
		if closeErr := gate.closeError(id); closeErr != nil {
			return closeErr
		}
		return err
	}
}

// StreamGateUnaryInterceptor rejects the callers refuse names on unary RPCs, so a
// person who is kept out gets no data over them either. alwaysAllowed
// methods pass so diagnostics / license recovery / the blocked-state UX survive.
func StreamGateUnaryInterceptor(
	refuse func(ctx context.Context) error,
	enforced func(method string) bool,
	log *logpkg.Logger,
) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req interface{}, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (interface{}, error) {
		if enforced != nil && enforced(info.FullMethod) && refuse != nil {
			if err := refuse(ctx); err != nil {
				logRefusal(log, info.FullMethod, identity.UserFromContext(ctx), err)
				return nil, err
			}
		}
		return handler(ctx, req)
	}
}

func logRefusal(log *logpkg.Logger, method, user string, err error) {
	if log != nil {
		log.TypedWarnf(logpkg.LogTypeAuth, "blocked %s: user %q: %s", method, user, status.Convert(err).Message())
	}
}
