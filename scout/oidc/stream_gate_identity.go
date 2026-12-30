// stream_gate_identity.go closes the streams whose caller's identity no longer
// holds. A stream keeps the groups the guard gave it when it
// opened; when the caller's UserGroups object changes, or the sign-in policy
// stops letting the caller in, the streams opened with the old answer end —
// with Unavailable for new groups (the client opens them again), with the
// guard's own refusal for a caller it now refuses.
//
// The gate holds no policy: the caller of SetIdentityCheck (the hub) decides
// whether an identity still holds, by asking the same source the guard asks.
// Each stream records what it was opened with (StreamIdentity), so a recheck
// compares every stream with the source as it is now: a change undone before
// the recheck ran closes only the streams opened in between, and a stream
// that registered after the change but with the old groups is caught by the
// check the interceptor runs right after registering it (checkIdentity).
//
// Every stream with a user is rechecked, scoped to a cluster or not: a
// catalog or action stream carries the caller's groups as much as a watch.
// Which streams a check spares is the check's decision. RecheckWhereWith runs
// a check of the caller's own instead (an exec terminal's
// stream closed with the reason its session ends for).
package oidc

import (
	"context"
	"strings"
)

// StreamIdentity is what a stream was opened with: its method and the
// caller's verified identity as the guard put it in the stream context.
// Groups is shared with the context: read-only, never mutate it.
type StreamIdentity struct {
	Method           string
	User             string
	Groups           []string
	GroupsFromObject bool
}

// SetIdentityCheck installs check: nil while the identity a stream was opened
// with still holds, else the status the stream ends with. Without a check
// nothing is rechecked. Nil-safe; may be called while streams are served.
// check runs outside the gate lock and must not block.
func (g *StreamGate) SetIdentityCheck(check func(StreamIdentity) error) {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.identityCheck = check
	g.mu.Unlock()
}

// checkIdentity is the check for a stream that just registered; nil without
// a check or a user.
func (g *StreamGate) checkIdentity(ident StreamIdentity) error {
	if g == nil || ident.User == "" {
		return nil
	}
	g.mu.Lock()
	check := g.identityCheck
	g.mu.Unlock()
	if check == nil {
		return nil
	}
	return check(ident)
}

// RecheckUser closes the streams of user (case-insensitive, as CancelUser)
// whose identity no longer holds and returns how many it closed. Nil-safe.
func (g *StreamGate) RecheckUser(user string) int {
	if user == "" {
		return 0
	}
	return g.RecheckWhere(func(streamUser string) bool { return strings.EqualFold(streamUser, user) })
}

// RecheckAll closes every stream whose identity no longer holds and returns
// how many it closed: the sign-in policy changed, for any user. Nil-safe.
func (g *StreamGate) RecheckAll() int {
	return g.RecheckWhere(func(string) bool { return true })
}

// RecheckWhere closes the streams of the users match picks whose identity no
// longer holds and returns how many it closed. match runs under the gate
// lock: it must be quick and must not call the gate. Nil-safe.
func (g *StreamGate) RecheckWhere(match func(user string) bool) int {
	if g == nil {
		return 0
	}
	g.mu.Lock()
	check := g.identityCheck
	g.mu.Unlock()
	return g.recheck(match, check)
}

// RecheckWhereWith is RecheckWhere with check instead of the installed one:
// nil while the stream may go on, else the status it ends with. check runs
// outside the gate lock and must not block. Nil-safe; nothing is closed
// without a check.
func (g *StreamGate) RecheckWhereWith(match func(user string) bool, check func(StreamIdentity) error) int {
	return g.recheck(match, check)
}

// identityCandidate is a recheck candidate detached from the gate lock.
type identityCandidate struct {
	id    uint64
	entry *gateEntry
	ident StreamIdentity
}

func (g *StreamGate) recheck(match func(user string) bool, check func(StreamIdentity) error) int {
	if g == nil || match == nil || check == nil {
		return 0
	}
	g.mu.Lock()
	candidates := make([]identityCandidate, 0)
	for id, entry := range g.entries {
		if entry.identity.User == "" || entry.closeErr != nil || !match(entry.identity.User) {
			continue
		}
		candidates = append(candidates, identityCandidate{id: id, entry: entry, ident: entry.identity})
	}
	g.mu.Unlock()

	cancels := make([]context.CancelFunc, 0)
	for _, c := range candidates {
		closeErr := check(c.ident)
		if closeErr == nil {
			continue
		}
		g.mu.Lock()
		// closeErr is published before cancel, so the interceptor that sees the
		// cancellation also sees the status; a stream that ended or was closed
		// meanwhile is left alone.
		if g.entries[c.id] == c.entry && c.entry.closeErr == nil {
			c.entry.closeErr = closeErr
			cancels = append(cancels, c.entry.cancel)
		}
		g.mu.Unlock()
	}
	for _, cancel := range cancels {
		cancel()
	}
	return len(cancels)
}
