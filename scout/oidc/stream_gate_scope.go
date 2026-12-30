// stream_gate_scope.go adds cluster-scoped teardown to StreamGate: when the
// cluster visibility policy changes, the watching streams of a cluster that
// became invisible to their caller — discovery, resources, logs, events and a
// terminal's output — end with the status the caller would get for a cluster
// that does not exist. A stream that carries out one started operation (a file
// download, a bulk or workload action, a Helm operation) is not scoped and
// runs to its end. A blocked user is another matter: all their streams end.
//
// The handler of a cluster-bound stream scopes it (clusteraccess.ScopeStream)
// BEFORE its entry visibility check, so a policy change racing the request is
// caught either by the check (the new policy is published before anyone is
// told) or by CancelWhere (the stream is already scoped when the closure runs).
// The gate interceptor hands the handler the scope function through the stream
// context (clusteraccess.WithStreamScope), so the core needs no oidc.
//
// Package oidc does not decide visibility and does not import
// internal/kubernetes: the predicate and the refusal status come from the
// callers — the predicate from the visibility dispatcher (internal/app), the
// refusal from the handler, which knows its RPC's answer for an absent cluster.
package oidc

import (
	"context"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"vortilis.com/vorpilot/internal/clusteraccess"
	"vortilis.com/vorpilot/internal/identity"
)

// StreamScope is what a CancelWhere predicate sees of one scoped stream: the
// cluster the handler bound it to and the caller's verified identity, captured
// from the stream context when the handler scoped it.
//
// Groups is the slice from the stream context: read-only, never mutate it.
type StreamScope struct {
	ClusterID string
	User      string
	Groups    []string
	Admin     bool
}

// withStreamHandle gives the stream's context the scope function of its gate
// entry (clusteraccess.ScopeStream calls it).
func withStreamHandle(ctx context.Context, gate *StreamGate, id uint64) context.Context {
	if gate == nil || id == 0 {
		return ctx
	}
	return clusteraccess.WithStreamScope(ctx, func(scopeCtx context.Context, clusterID string, refusal func() error) bool {
		return gate.scope(scopeCtx, id, clusterID, refusal)
	})
}

// SetAdminResolver installs the admin decision applied to the identity of a
// scoped stream (the OIDC admin groups live in config, which this package's
// gate does not hold). Without a resolver no stream is scoped as admin — the
// fail-closed direction. Nil-safe; may be called while streams are served.
func (g *StreamGate) SetAdminResolver(isAdmin func(context.Context) bool) {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.isAdmin = isAdmin
	g.mu.Unlock()
}

// scope binds stream id to clusterID for CancelWhere, with the caller's
// identity read from the handler's ctx; refusal builds the status the stream
// ends with when it is closed that way (nil: a generic NotFound).
func (g *StreamGate) scope(ctx context.Context, id uint64, clusterID string, refusal func() error) bool {
	g.mu.Lock()
	isAdmin := g.isAdmin
	g.mu.Unlock()

	scope := &StreamScope{ClusterID: clusterID, User: identity.UserFromContext(ctx), Groups: identity.GroupsFromContext(ctx)}
	if isAdmin != nil && scope.User != "" {
		scope.Admin = isAdmin(ctx) // outside g.mu: the resolver is caller code
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	entry, ok := g.entries[id]
	if !ok {
		return false
	}
	entry.scope = scope
	entry.refusal = refusal
	return true
}

// CancelWhere closes every scoped stream whose scope matches and returns how
// many it closed. Each closed stream ends with the refusal its handler
// registered (clusteraccess.ScopeStream) instead of a cancellation status.
//
// Never matched: streams no handler scoped, streams without an OIDC user
// (system / OIDC-exempt), and streams already closed by an earlier call.
// match runs outside the gate lock (it may consult other components) and must
// not mutate the scope's Groups. Nil-safe.
func (g *StreamGate) CancelWhere(match func(StreamScope) bool) int {
	if g == nil || match == nil {
		return 0
	}
	matched := make([]scopedStream, 0)
	for _, c := range g.scopedStreams() {
		if !match(c.scope) {
			continue
		}
		c.closeErr = refusalStatus(c.refusal, c.scope.ClusterID)
		matched = append(matched, c)
	}
	if len(matched) == 0 {
		return 0
	}
	cancels := g.markClosed(matched)
	for _, cancel := range cancels {
		cancel()
	}
	return len(cancels)
}

// scopedStream is a CancelWhere candidate detached from the gate lock.
type scopedStream struct {
	id       uint64
	entry    *gateEntry
	scope    StreamScope
	refusal  func() error
	closeErr error
}

// scopedStreams snapshots the streams CancelWhere may match: scoped, with an
// OIDC user, not closed yet.
func (g *StreamGate) scopedStreams() []scopedStream {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]scopedStream, 0, len(g.entries))
	for id, entry := range g.entries {
		if entry.scope == nil || entry.scope.User == "" || entry.closeErr != nil {
			continue
		}
		out = append(out, scopedStream{id: id, entry: entry, scope: *entry.scope, refusal: entry.refusal})
	}
	return out
}

// markClosed assigns the close status to every matched stream that is still
// the one that matched and returns their cancel funcs (called by the caller,
// outside the lock).
func (g *StreamGate) markClosed(matched []scopedStream) []context.CancelFunc {
	g.mu.Lock()
	defer g.mu.Unlock()
	cancels := make([]context.CancelFunc, 0, len(matched))
	for _, c := range matched {
		// Skip a stream that ended (or was re-scoped to another cluster)
		// while match ran: its scope no longer is the one that matched.
		current := c.entry.scope
		if g.entries[c.id] != c.entry || c.entry.closeErr != nil || current == nil || current.ClusterID != c.scope.ClusterID {
			continue
		}
		// closeErr is published before cancel, so the interceptor that sees the
		// cancellation also sees the status.
		c.entry.closeErr = c.closeErr
		cancels = append(cancels, c.entry.cancel)
	}
	return cancels
}

// refusalStatus builds the status of a stream closed by CancelWhere.
func refusalStatus(build func() error, clusterID string) error {
	if build != nil {
		if err := build(); err != nil {
			return err
		}
	}
	return status.Errorf(codes.NotFound, "cluster %q not found", clusterID)
}

// closeError returns the status CancelWhere assigned to stream id, if any.
func (g *StreamGate) closeError(id uint64) error {
	if g == nil || id == 0 {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if entry, ok := g.entries[id]; ok {
		return entry.closeErr
	}
	return nil
}
