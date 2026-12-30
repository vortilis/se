// kube_access_session.go keeps kubectl leases in step with the UI
// and runs the leader's GC.
//
// Every successful GetSession (the SPA polls it about once a minute, on the
// leader) hands the caller to ObserveSession, which only queues work: a full
// queue drops it and the next poll tries again, so GetSession is never slowed
// or failed. The worker renews the user's grant when the lease is not live,
// the session's groups changed, or less than half the lease is left — and
// only from a fresh ID token, not older than one already seen of the user —
// and otherwise records UI activity at most every min(24 h, idle/2). A user
// without tokens is skipped: a grant is only ever created with a token. While
// the user has a UserGroups object the session's groups are its groups (the
// guard), and an object that turns kubectl off renews nothing.
//
// A renewal that is due but the sign-in is too old for is logged, at most once
// per DiagnosticLogInterval per user: it is the state in
// which the UI keeps working while kubectl access runs out — a session whose
// refresh with the IdP fails keeps an old ID token for as long as that token
// is valid. So is one the hub's seats do not allow.
package rpc

import (
	"context"
	"strings"
	"sync"
	"time"

	"vortilis.com/vorpilot/internal/enterprise/groupshash"
	"vortilis.com/vorpilot/internal/enterprise/kubeaccess"
	"vortilis.com/vorpilot/internal/enterprise/visibility"
	"vortilis.com/vorpilot/internal/identity"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

const (
	sessionHookQueueSize = 64
	sessionHookTimeout   = 5 * time.Second
)

type sessionWork struct {
	identity kubeaccess.Identity
	// fresh: the session's ID token is young enough to renew a lease.
	fresh bool
	// issuedAt: when the session's ID token was issued; zero when unknown.
	issuedAt time.Time
}

type sessionHook struct {
	svc   *KubeAccessService
	queue chan sessionWork
	// blocked throttles the "cannot renew" line per user.
	blocked *kubeaccess.LogThrottle

	mu      sync.Mutex
	pending map[string]bool

	// newest is when the newest ID token seen of a user was issued; only the
	// worker uses it.
	newest map[string]time.Time
}

func newSessionHook(svc *KubeAccessService) *sessionHook {
	return &sessionHook{
		svc: svc, queue: make(chan sessionWork, sessionHookQueueSize), pending: map[string]bool{},
		blocked: kubeaccess.NewLogThrottle(svc.cfg.DiagnosticLogInterval), newest: map[string]time.Time{},
	}
}

// outdated reports whether a newer ID token of the user was seen. A second
// browser that has not refreshed its token yet still carries the groups the user
// had: renewing with them would give a lost group back for a whole lease. A token
// too old to renew is not worth remembering, and none seen before it either.
func (h *sessionHook) outdated(work sessionWork, now time.Time) bool {
	for user, issued := range h.newest {
		if now.Sub(issued) > h.svc.cfg.IDTokenMaxAge {
			delete(h.newest, user)
		}
	}
	if !work.fresh {
		return false
	}
	user := strings.ToLower(work.identity.User)
	if work.issuedAt.Before(h.newest[user]) {
		return true
	}
	h.newest[user] = work.issuedAt
	return false
}

// ObserveSession is HubSessionService's session observer. It never blocks.
func (s *KubeAccessService) ObserveSession(ctx context.Context) {
	if s.hook == nil || !s.cfg.Enabled {
		return
	}
	user := identity.UserFromContext(ctx)
	if user == "" {
		return
	}
	groups := append([]string{}, identity.GroupsFromContext(ctx)...)
	issuedAt := identity.IssuedAtFromContext(ctx)
	work := sessionWork{
		identity: kubeaccess.Identity{User: user, Groups: groups, GroupsHash: groupshash.Hash(groups)},
		fresh:    !issuedAt.IsZero() && s.now().Sub(issuedAt) <= s.cfg.IDTokenMaxAge,
		issuedAt: issuedAt,
	}
	s.hook.enqueue(work)
}

func (h *sessionHook) enqueue(work sessionWork) {
	h.mu.Lock()
	if h.pending[work.identity.User] {
		h.mu.Unlock()
		return
	}
	h.pending[work.identity.User] = true
	h.mu.Unlock()
	select {
	case h.queue <- work:
	default:
		h.done(work.identity.User)
	}
}

func (h *sessionHook) done(user string) {
	h.mu.Lock()
	delete(h.pending, user)
	h.mu.Unlock()
}

// RunSessionHook works the session queue until ctx ends.
func (s *KubeAccessService) RunSessionHook(ctx context.Context) {
	if s.hook == nil {
		return
	}
	for {
		select {
		case <-ctx.Done():
			return
		case work := <-s.hook.queue:
			callCtx, cancel := context.WithTimeout(ctx, sessionHookTimeout)
			s.observe(callCtx, work)
			cancel()
			s.hook.done(work.identity.User)
		}
	}
}

func (s *KubeAccessService) observe(ctx context.Context, work sessionWork) {
	user := work.identity.User
	if len(s.backend.Reader.TokensOf(user)) == 0 {
		return
	}
	settings, err := s.backend.Policy.Snapshot().Kubectl()
	if err != nil {
		return
	}
	grant, err := s.backend.Reader.Grant(ctx, user)
	if err != nil || grant == nil {
		return
	}
	// The session's groups are already the user's UserGroups object's while
	// it exists (the guard); an object that turns kubectl
	// off renews nothing.
	disabled := false
	if s.backend.UserGroups != nil {
		ug, err := s.backend.UserGroups.Of(user)
		if err != nil {
			return
		}
		disabled = ug != nil && ug.KubectlDisabled
	}
	now := s.now()
	granted := s.backend.Rules.Settings(settings)
	due := !s.hook.outdated(work, now) && !disabled && kubeaccess.RenewalDue(grant, work.identity.GroupsHash, granted, now)
	renewed := false
	if due && work.fresh {
		renewed, err = s.backend.Writer.Renew(ctx, work.identity, granted)
		if seatRefused(err) {
			// Too many people for the seats: nobody's lease is renewed. The
			// next poll asks again.
			if ok, _ := s.hook.blocked.Allow(user, now); ok && s.log != nil {
				s.log.TypedWarnf(logpkg.LogTypeAuth, "kubectl access: the lease of %s is not renewed from the UI: %v", user, err)
			}
			err = nil
		}
	}
	if err == nil && !renewed && kubeaccess.ActivityDue(grant, settings, now) {
		err = s.backend.Writer.RecordActivity(ctx, user)
	}
	if err != nil {
		s.log.TypedWarnf(logpkg.LogTypeAuth, "kubectl access: updating the lease of %s from the UI failed: %v", user, err)
	}
	if due && !work.fresh {
		s.noteRenewalBlocked(work, grant, settings, now)
	}
}

// noteRenewalBlocked logs, throttled per user, a renewal the sign-in is too
// old for, with what it takes to tell why: the sign-in's age against the
// limit and when the lease ends (or ended).
func (s *KubeAccessService) noteRenewalBlocked(work sessionWork, grant *kubeaccess.Grant, settings visibility.KubectlSettings, now time.Time) {
	if s.log == nil {
		return
	}
	if ok, _ := s.hook.blocked.Allow(work.identity.User, now); !ok {
		return
	}
	age := "of unknown age"
	if !work.issuedAt.IsZero() {
		age = now.Sub(work.issuedAt).Round(time.Minute).String() + " old"
	}
	end := "no live lease"
	if leaseEnd, ok := kubeaccess.LeaseEnd(grant, settings); ok {
		verb := "ends"
		if !now.Before(leaseEnd) {
			verb = "ended"
		}
		end = "lease " + verb + " " + leaseEnd.UTC().Format(time.RFC3339)
	}
	s.log.TypedWarnf(logpkg.LogTypeAuth,
		"kubectl access: cannot renew the lease of %s from the UI: the sign-in is %s, renewal needs one at most %s old; %s",
		work.identity.User, age, s.cfg.IDTokenMaxAge, end)
}

// RunGC removes expired and idle tokens and empty grants every GC interval
// until ctx ends. Run it on the leader only (RunWhenLeader).
func (s *KubeAccessService) RunGC(ctx context.Context) {
	if s.backend == nil || !s.cfg.Enabled {
		return
	}
	ticker := time.NewTicker(s.cfg.GCInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			settings, err := s.backend.Policy.Snapshot().Kubectl()
			if err != nil {
				continue
			}
			if _, _, err := s.backend.Writer.Collect(ctx, settings); err != nil && ctx.Err() == nil {
				s.log.TypedWarnf(logpkg.LogTypeAuth, "kubectl access: GC failed: %v", err)
			}
		}
	}
}
