// sessiongroups.go closes the exec sessions and remote port-forwards of a user
// who lost a group. A session keeps the groups and the
// impersonation it was opened with: an exec terminal cannot change them, a
// port-forward opens every connection with them. The rule: any
// group the user no longer has closes all of the user's sessions; groups only
// added close nothing (cluster visibility and Kubernetes RBAC only grow with
// groups). Nothing is reopened.
//
// It runs wherever the OIDC guard does (a licensed main Scout or scout-pf),
// with UserGroups on or off. Each process closes its own sessions — exec
// sessions live on the main replica of their cluster, remote port-forwards
// on scout-pf — on what it hears itself:
//   - a UserGroups object changed (objectChanged, from the runtime's
//     listener): the user's groups now, a refusal, or an object gone — then
//     the user's groups are not known and everything closes;
//   - a new sign-in policy (policyChanged): users it now refuses lose
//     everything;
//   - a request let in with the token's groups (observeToken, from the
//     guard): the identity provider's groups now. A tracker keeps the set of
//     the newest token per user (by its iat), bounded; a user it does not
//     know (new, or dropped) is swept too, so dropping an entry loses
//     nothing. An older token — another browser that has not refreshed yet —
//     never replaces the newest set: it closes nothing for groups only
//     added, and the sessions it opens with a group the newest set lacks
//     are swept with the newest set.
//
// The sweeps run on one worker per process with a coalescing queue: closing a
// port-forward waits up to TerminalNotifyTimeout for its helper to hear why,
// which must hold neither an informer's goroutine nor a request. A sweep
// first closes the user's terminal streams (WatchExecOutput) with the reason —
// a refused user gets the guard's refusal — and the core ends each session
// with its stream; then the exec sessions without one; then the
// port-forwards, whose helper is told cluster access changed.
//
// A session created while its owner's groups changed may register after the
// sweep: CreateExecSession's interceptor (auth.go) and remote Create's owner
// check take it back with "try again" (checkCreated) — by the object now, or
// by a newer token's groups than the request's.
package hub

import (
	"context"
	"slices"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	scoutv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/core/session"
	"vortilis.com/vorpilot/internal/enterprise/oidc"
	"vortilis.com/vorpilot/internal/identity"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// The statuses of a session its owner's groups no longer allow.
var (
	terminalGroupsChangedStatus = status.Error(codes.Aborted, "your groups changed; this terminal is closed, open a new one")
	createGroupsChangedStatus   = status.Error(codes.Aborted, "your groups changed; try again")
)

// The tracker of the token's groups: how many users it keeps (an overflow
// drops a tenth at once), for how long an entry stands for the user's groups,
// and how often an older token's requests may queue a sweep.
const (
	maxTrackedTokenUsers   = 10000
	trackedTokenUsersAfter = maxTrackedTokenUsers * 9 / 10
	tokenGroupsTTL         = 30 * time.Minute
	staleTokenSweepEvery   = 10 * time.Second
)

// verdictKind is what a user's groups are now, for sessions opened earlier.
type verdictKind uint8

const (
	// verdictHold: nothing is known (a source not synced yet, no object
	// asked about): nothing closes.
	verdictHold verdictKind = iota
	// verdictGroups: the user's groups now.
	verdictGroups
	// verdictRefused: the guard refuses the user now.
	verdictRefused
	// verdictGone: the user's object went away; the groups now are not
	// known.
	verdictGone
)

type verdict struct {
	kind    verdictKind
	groups  []string // verdictGroups
	refusal error    // verdictRefused: the guard's status
}

// closes reports whether a session opened with opened ends by v: refused or
// gone always, new groups when one of opened is not among them.
func (v verdict) closes(opened []string) bool {
	switch v.kind {
	case verdictRefused, verdictGone:
		return true
	case verdictGroups:
		return !subsetOf(opened, v.groups)
	}
	return false
}

// subsetOf reports whether every group of a is in b.
func subsetOf(a, b []string) bool {
	for _, group := range a {
		if !slices.Contains(b, group) {
			return false
		}
	}
	return true
}

// status is what a terminal stream or a Create ends with by v.
func (v verdict) status(groupsChanged error) error {
	if v.kind == verdictRefused && v.refusal != nil {
		return v.refusal
	}
	return groupsChanged
}

// sweep closes the sessions of the owners it owns by their verdict.
type sweep struct {
	source  string // object, sign-in or idp: what the log says changed
	label   string // the user or object the log names
	owns    func(owner string) bool
	verdict func(owner string) verdict
}

// execWithdrawer is what checkCreated's caller takes an exec session back
// through (*session.SessionManager).
type execWithdrawer interface {
	FindExec(sessionID string) (*session.ExecSession, error)
	WithdrawExec(exec *session.ExecSession) error
}

var _ execWithdrawer = (*session.SessionManager)(nil)

// tokenGroups is what the tracker holds of the newest token it saw for a user.
type tokenGroups struct {
	raw        []string  // its groups as it sent them: what a request compares first
	groups     []string  // the same, sorted, unique
	issued     time.Time // its iat; zero: unknown
	seen       time.Time // the user's last request
	staleSwept time.Time // when an older token last queued a sweep
}

// sessionGroups is the worker and the tracker. Nil-safe.
type sessionGroups struct {
	streams *oidc.StreamGate
	closers scopedSessionCloser
	execs   execWithdrawer
	// groups is the guard's UserGroups answer; nil with UserGroups off.
	groups *signInGroups
	log    *logpkg.Logger
	now    func() time.Time

	mu      sync.Mutex
	pending map[string]sweep // by key: a newer sweep of the same key replaces an older one
	order   []string
	tokens  map[string]tokenGroups // by lower-case user
	stopped bool
	wake    chan struct{}
	cancel  context.CancelFunc
	done    chan struct{}
}

// newSessionGroups builds the worker (not started) over the pod's stream gate,
// closers and exec sessions; groups is nil with UserGroups off.
func newSessionGroups(streams *oidc.StreamGate, closers scopedSessionCloser, execs execWithdrawer, groups *signInGroups, log *logpkg.Logger) *sessionGroups {
	return &sessionGroups{
		streams: streams, closers: closers, execs: execs, groups: groups, log: log, now: time.Now,
		pending: make(map[string]sweep), tokens: make(map[string]tokenGroups), wake: make(chan struct{}, 1),
	}
}

// Start runs the worker until ctx ends or Stop. Idempotent.
func (s *sessionGroups) Start(parent context.Context) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cancel != nil || s.stopped {
		return
	}
	ctx, cancel := context.WithCancel(parent)
	s.cancel, s.done = cancel, make(chan struct{})
	go s.run(ctx, s.done)
}

// Stop ends the worker and waits for it; later events are dropped.
// Idempotent, safe without Start.
func (s *sessionGroups) Stop() {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.stopped = true
	cancel, done := s.cancel, s.done
	s.mu.Unlock()
	if cancel != nil {
		cancel()
		<-done
	}
}

func (s *sessionGroups) run(ctx context.Context, done chan struct{}) {
	defer close(done)
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.wake:
		}
		for _, next := range s.take() {
			if ctx.Err() != nil {
				return
			}
			s.close(next)
		}
	}
}

// enqueue queues sweep under key and wakes the worker.
func (s *sessionGroups) enqueue(key string, next sweep) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.enqueueLocked(key, next)
}

func (s *sessionGroups) enqueueLocked(key string, next sweep) {
	if s.stopped {
		return
	}
	if _, queued := s.pending[key]; !queued {
		s.order = append(s.order, key)
	}
	s.pending[key] = next
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// take empties the queue in the order the keys were first queued.
func (s *sessionGroups) take() []sweep {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]sweep, 0, len(s.order))
	for _, key := range s.order {
		out = append(out, s.pending[key])
		delete(s.pending, key)
	}
	s.order = s.order[:0]
	return out
}

// close runs one sweep: the terminal streams with the reason, then the exec
// sessions, then the port-forwards. A verdict is asked once per owner.
func (s *sessionGroups) close(next sweep) {
	verdicts := make(map[string]verdict)
	verdictOf := func(owner string) verdict {
		v, ok := verdicts[owner]
		if !ok {
			v = next.verdict(owner)
			verdicts[owner] = v
		}
		return v
	}
	terminals := s.streams.RecheckWhereWith(next.owns, func(stream oidc.StreamIdentity) error {
		if stream.Method != scoutv1.SessionService_WatchExecOutput_FullMethodName {
			return nil
		}
		if v := verdictOf(stream.User); v.closes(stream.Groups) {
			return v.status(terminalGroupsChangedStatus)
		}
		return nil
	})
	closes := func(scope session.SessionScope) bool {
		return next.owns(scope.Owner.User) && verdictOf(scope.Owner.User).closes(scope.Owner.Groups)
	}
	execs := s.closers.CloseExecSessionsWhere(closes)
	portForwards := s.closers.CloseRemotePortForwardsWhere(closes)
	if s.log != nil && terminals+execs+portForwards > 0 {
		s.log.TypedWithFields(logpkg.LogTypeAuth, map[string]any{
			"source": next.source, "subject": next.label,
			"terminal_streams": terminals, "exec_sessions": execs, "port_forwards": portForwards,
		}).Info("Closed the sessions of users who lost a group")
	}
}

// objectChanged sweeps the users an event of the UserGroups object name (for
// user) concerns: the user it names and the user its name belongs to.
func (s *sessionGroups) objectChanged(name, user string) {
	if s == nil || s.groups == nil {
		return
	}
	// By user too: a relist may bring the object under one name back with
	// another user, and both events must sweep.
	s.enqueue("object/"+name+"/"+strings.ToLower(user), sweep{
		source: "object", label: user + " (" + name + ")", owns: objectConcerns(name, user), verdict: s.objectVerdict,
	})
}

// objectVerdict is a user's groups now by the guard's answer: an object gone
// leaves them unknown.
func (s *sessionGroups) objectVerdict(owner string) verdict {
	groups, found, err := s.groups.GroupsOf(owner)
	switch {
	case err != nil:
		if refusal := oidc.GroupsRefusal(err); refusal != nil {
			return verdict{kind: verdictRefused, refusal: refusal}
		}
		return verdict{kind: verdictHold}
	case found:
		return verdict{kind: verdictGroups, groups: groups}
	}
	return verdict{kind: verdictGone}
}

// policyChanged sweeps every user the sign-in policy may now refuse.
func (s *sessionGroups) policyChanged() {
	if s == nil || s.groups == nil {
		return
	}
	s.enqueue("sign-in", sweep{source: "sign-in", label: "policy", owns: func(string) bool { return true }, verdict: s.policyVerdict})
}

// policyVerdict closes only for a refusal: a policy changes no one's groups.
func (s *sessionGroups) policyVerdict(owner string) verdict {
	_, _, err := s.groups.GroupsOf(owner)
	if refusal := oidc.GroupsRefusal(err); refusal != nil {
		return verdict{kind: verdictRefused, refusal: refusal}
	}
	return verdict{kind: verdictHold}
}

// observeToken is the guard's hook: user was let in with the token's groups,
// issued at issued (zero: unknown). A set the tracker does not have for the
// user queues a sweep with it, unless an older token than the newest it saw
// brings it. On the request path: the newest token's own groups cost a map
// lookup and a comparison, without allocating.
func (s *sessionGroups) observeToken(user string, groups []string, issued time.Time) {
	if s == nil || user == "" {
		return
	}
	key := strings.ToLower(user) // the guard's names are lower case already: no copy
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, known := s.tokens[key]
	known = known && now.Sub(entry.seen) < tokenGroupsTTL
	if known && slices.Equal(entry.raw, groups) {
		s.touchTokenLocked(key, entry, issued, now)
		return
	}
	set := sortedSet(groups)
	switch {
	case known && slices.Equal(entry.groups, set):
		entry.raw = slices.Clone(groups)
		s.touchTokenLocked(key, entry, issued, now)
		return
	case known && olderToken(issued, entry.issued):
		// Another browser's sign-in, not refreshed yet: what it lost the
		// newest set has not, so nothing closes for groups only added; what
		// it opens with a group the newest set lacks is swept with that set.
		if !subsetOf(set, entry.groups) && now.Sub(entry.staleSwept) >= staleTokenSweepEvery {
			entry.staleSwept = now
			s.tokens[key] = entry
			s.enqueueLocked("idp/"+key, s.tokenSweep(user, entry.groups))
		}
		return
	}
	s.tokens[key] = tokenGroups{raw: slices.Clone(groups), groups: set, issued: issued, seen: now}
	s.pruneTokensLocked(now)
	s.enqueueLocked("idp/"+key, s.tokenSweep(user, set))
}

// touchTokenLocked records a request with the newest set: a newer iat, and the
// time of the request now and then.
func (s *sessionGroups) touchTokenLocked(key string, entry tokenGroups, issued, now time.Time) {
	changed := false
	if olderToken(entry.issued, issued) || (entry.issued.IsZero() && !issued.IsZero()) {
		entry.issued, changed = issued, true
	}
	if now.Sub(entry.seen) > tokenGroupsTTL/4 {
		entry.seen, changed = now, true
	}
	if changed {
		s.tokens[key] = entry
	}
}

// olderToken reports whether a token issued at a is older than one issued at
// b; an unknown iat is never older.
func olderToken(a, b time.Time) bool {
	return !a.IsZero() && !b.IsZero() && a.Before(b)
}

// tokenSweep sweeps user's sessions with the token's groups.
func (s *sessionGroups) tokenSweep(user string, groups []string) sweep {
	owns := func(owner string) bool { return strings.EqualFold(owner, user) }
	return sweep{source: "idp", label: user, owns: owns, verdict: s.tokenVerdict(groups)}
}

// newerTokenGroups is the set of the newest token the tracker has for user
// when that token is newer than one issued at issued.
func (s *sessionGroups) newerTokenGroups(user string, issued time.Time) ([]string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.tokens[strings.ToLower(user)]
	if !ok || s.now().Sub(entry.seen) >= tokenGroupsTTL || !olderToken(issued, entry.issued) {
		return nil, false
	}
	return entry.groups, true
}

// tokenVerdict is the token's groups, unless the user has an object now: its
// groups are the user's then, and its own events close what they must.
func (s *sessionGroups) tokenVerdict(groups []string) func(owner string) verdict {
	return func(owner string) verdict {
		if s.groups != nil {
			if _, found, err := s.groups.source.GroupsOf(owner); err != nil || found {
				return verdict{kind: verdictHold}
			}
		}
		return verdict{kind: verdictGroups, groups: groups}
	}
}

// pruneTokensLocked keeps the tracker bounded: past the limit it drops the
// expired entries, then any, down to nine tenths of it, so the next overflow
// is far. A dropped user is swept again on the next request, so nothing is
// lost.
func (s *sessionGroups) pruneTokensLocked(now time.Time) {
	if len(s.tokens) <= maxTrackedTokenUsers {
		return
	}
	for key, entry := range s.tokens {
		if now.Sub(entry.seen) >= tokenGroupsTTL {
			delete(s.tokens, key)
		}
	}
	for key := range s.tokens {
		if len(s.tokens) <= trackedTokenUsersAfter {
			return
		}
		delete(s.tokens, key)
	}
}

// sortedSet is groups sorted without repeats, a new slice.
func sortedSet(groups []string) []string {
	set := slices.Clone(groups)
	slices.Sort(set)
	return slices.Compact(set)
}

// checkCreated is the check after a session (what: "exec session",
// "port-forward") registered: nil while the caller of ctx still has the
// groups it created the session with, else the status Create answers with,
// logged — the access log shows only Create's own answer.
func (s *sessionGroups) checkCreated(ctx context.Context, what string) error {
	user := identity.UserFromContext(ctx)
	refusal := s.checkCreatedBy(user, identity.GroupsFromContext(ctx), oidc.GroupsFromObject(ctx), identity.IssuedAtFromContext(ctx))
	if refusal != nil && s.log != nil {
		s.log.TypedWithFields(logpkg.LogTypeAuth, map[string]any{
			"user": user, "session": what, "answer": status.Convert(refusal).Message(),
		}).Info("Took back a new session created with groups its user no longer has")
	}
	return refusal
}

// checkCreatedBy is checkCreated for user, who created the session with
// groups — an object's when fromObject — by a token issued at issued: the
// object's answer now decides for its groups, a newer token's groups than
// the request's for the token's.
func (s *sessionGroups) checkCreatedBy(user string, groups []string, fromObject bool, issued time.Time) error {
	if s == nil || user == "" {
		return nil
	}
	if s.groups != nil {
		switch v := s.objectVerdict(user); {
		case v.kind == verdictGone && !fromObject:
			// No object then either: the token's groups, below.
		case v.closes(groups):
			return v.status(createGroupsChangedStatus)
		case fromObject || v.kind == verdictGroups:
			return nil
		}
	}
	if newest, ok := s.newerTokenGroups(user, issued); ok && !subsetOf(groups, newest) {
		return createGroupsChangedStatus
	}
	return nil
}

// withdrawExec takes back the exec session Create registered; bounded by the
// credential session close timeout (WithdrawExec).
func (s *sessionGroups) withdrawExec(sessionID string) {
	if s == nil || s.execs == nil || sessionID == "" {
		return
	}
	exec, err := s.execs.FindExec(sessionID)
	if err != nil {
		return
	}
	if err := s.execs.WithdrawExec(exec); err != nil && s.log != nil {
		s.log.TypedWithFields(logpkg.LogTypeSession, map[string]any{
			"session_id": sessionID, "error": err.Error(),
		}).Warn("Exec session created with groups its owner lost did not stop in time")
	}
}
