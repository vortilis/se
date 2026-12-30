// access.go closes what the users an administrator keeps out have open in this
// process: blocked users, and users whose seat was freed. Who
// they are is the "access" section of the policy document (visibility/access.go),
// so every replica of the main Scout and scout-pf close their own part when the
// document changes, whichever replica the administrator's call reached; the
// kube-proxy does the same for kubectl by itself (kubeaccess/proxy.go). New
// calls are refused before that, by the stream gate's AccessRefusal over the
// same snapshot.
//
// accessEnforcer.apply runs from two places: the policy dispatcher, for every
// change of the document, and the admin's RPC after its own write, so that the
// answer comes with the access closed. One mutex orders them, and each round
// works from the snapshot current then — never from what the request said — so
// a block and an unblock that cross end as the document does.
//
// Closing is by predicate: a blocked user has nothing open after any round. An
// administrator whose own seat was freed goes on in the UI without one
// (oidc/access.go), so theirs is closed only by the round that first sees the
// hold, or every later change of the document would close it again.
//
// The port-forward authority and the ledger of seats are the leader's. Only a
// process that leads tells the authority; a new leader needs no telling, as it
// checks every session against the document when scout-pf reconciles.
package hub

import (
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	scoutv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/core/session"
	"vortilis.com/vorpilot/internal/enterprise/oidc"
	"vortilis.com/vorpilot/internal/enterprise/visibility"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// What an administrator's streams end with when their own seat was freed: they
// may open them again, but for a terminal, whose session ended.
var (
	seatFreedStatus         = status.Error(codes.Unavailable, "an administrator freed your seat; reconnecting")
	terminalSeatFreedStatus = status.Error(codes.Aborted, "an administrator freed your seat; this terminal is closed, open a new one")
)

// accessLedger is the slice of *oidc.SessionRegistry the enforcer tells.
type accessLedger interface {
	DropKeptOut()
	NotifyBlockChange(user string, blocked bool)
	NotifySeatRelease(user string)
}

// accessStreams is the slice of *oidc.StreamGate it closes streams through.
type accessStreams interface {
	RecheckWhereWith(match func(user string) bool, check func(oidc.StreamIdentity) error) int
}

// accessEnforcer applies the section to one process. Nil-safe.
type accessEnforcer struct {
	source   policySource
	ledger   accessLedger
	streams  accessStreams
	sessions scopedSessionCloser
	isAdmin  func(groups []string) bool
	leads    func() bool
	log      *logpkg.Logger
	now      func() time.Time

	mu sync.Mutex
	// blocked and held are what the last round saw: a round tells the
	// authority only what changed since.
	blocked map[string]bool
	held    map[string]time.Time
}

// keptOut is one round's view of the section.
type keptOut struct {
	snapshot *visibility.Snapshot
	now      time.Time
	// fresh are the users whose hold, or whose release again, is new.
	fresh   map[string]bool
	isAdmin func(groups []string) bool
}

// closes reports whether what user has open with groups ends.
func (k keptOut) closes(user string, groups []string) bool {
	return k.fresh[visibility.NormalizeSignInUser(user)] ||
		oidc.KeptOut(k.snapshot, user, k.isAdmin(groups), k.now) != nil
}

// streamStatus is what a stream ends with, nil when it goes on.
func (k keptOut) streamStatus(stream oidc.StreamIdentity) error {
	if err := oidc.KeptOut(k.snapshot, stream.User, k.isAdmin(stream.Groups), k.now); err != nil {
		return err
	}
	if !k.fresh[visibility.NormalizeSignInUser(stream.User)] {
		return nil
	}
	if stream.Method == scoutv1.SessionService_WatchExecOutput_FullMethodName {
		return terminalSeatFreedStatus
	}
	return seatFreedStatus
}

// apply closes what the current policy keeps out. again names a user the
// administrator just acted on: they are closed anew even when the document says
// about them what it said before (a repeated block); empty for none.
func (e *accessEnforcer) apply(again string) {
	if e == nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	snapshot := e.source.Snapshot()
	if !snapshot.Loaded() {
		return
	}
	round := keptOut{snapshot: snapshot, now: e.now(), fresh: map[string]bool{}, isAdmin: e.isAdmin}
	again = visibility.NormalizeSignInUser(again)
	e.tell(&round, again)
	if len(e.blocked) == 0 && len(e.held) == 0 {
		return
	}
	e.ledger.DropKeptOut()
	streams := e.streams.RecheckWhereWith(func(string) bool { return true }, round.streamStatus)
	closes := func(scope session.SessionScope) bool {
		return scope.Owner.User != "" && round.closes(scope.Owner.User, scope.Owner.Groups)
	}
	execs := e.sessions.CloseExecSessionsWhere(closes)
	portForwards := e.sessions.CloseRemotePortForwardsWhere(closes)
	if e.log != nil && streams+execs+portForwards > 0 {
		e.log.TypedWithFields(logpkg.LogTypeAuth, map[string]any{
			"revision": snapshot.Revision(), "streams": streams, "exec_sessions": execs, "port_forwards": portForwards,
		}).Info("Closed what blocked users and users with a freed seat had open")
	}
}

// tell compares the section with the last round's, passes the difference to
// the port-forward authority where this process leads — before anything is
// closed here, so its generation is ahead of the sessions that end — and marks
// the new holds in round.
func (e *accessEnforcer) tell(round *keptOut, again string) {
	leads := e.leads()
	blocked := map[string]bool{}
	for _, block := range round.snapshot.Blocks() {
		blocked[block.User] = true
		if leads && (!e.blocked[block.User] || block.User == again) {
			e.ledger.NotifyBlockChange(block.User, true)
		}
	}
	for user := range e.blocked {
		if leads && !blocked[user] {
			e.ledger.NotifyBlockChange(user, false)
		}
	}
	held := map[string]time.Time{}
	for _, release := range round.snapshot.Releases(round.now) {
		held[release.User] = release.Until
		if e.held[release.User].Equal(release.Until) && release.User != again {
			continue
		}
		round.fresh[release.User] = true
		if leads {
			e.ledger.NotifySeatRelease(release.User)
		}
	}
	e.blocked, e.held = blocked, held
}
