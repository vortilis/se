// registry.go keeps who is signed in to the UI: when each user last asked for
// their session (GetSession, about once a minute while a browser is open). A
// user not seen for the session TTL is forgotten. GetSession also has the
// identity provider asked here whether the token still holds (CheckAndCancel).
// The seats are counted and given in seats.go; open streams are StreamGate's.
package oidc

import (
	"context"
	"maps"
	"sync"
	"time"

	"vortilis.com/vorpilot/internal/enterprise/oidcconfig"
	"vortilis.com/vorpilot/internal/identity"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// minCleanupInterval is the floor for the TTL cleanup goroutine interval.
// Prevents overly frequent cleanup even if SessionTTL / 2 computes below this.
// With validated SessionTTL >= 1m, this floor is purely defensive.
const minCleanupInterval = 30 * time.Second

// SessionRegistry is who is signed in and what holds their seats.
// Nil-safe: nil registry = all methods are no-ops.
type SessionRegistry struct {
	mu               sync.RWMutex
	sessions         map[string]time.Time   // normalized user -> when last seen in the UI
	portForwardSeats map[string]string      // authority lease ID -> normalized owner
	kubectlAdmitted  map[string][]time.Time // user -> when tokens and leases were given here, oldest first (seats.go)
	releasing        map[string]int         // user -> seats being freed now, still counted as theirs (seats.go)
	client           *IntrospectionClient   // nil = introspection disabled
	access           AccessSource           // who is blocked or held out (access.go); nil = nobody. Set via SetAccessSource
	gate             *StreamGate            // the open streams, closed for a revoked token (nil-safe); set via SetStreamGate
	oidcCfg          *oidcconfig.Config
	log              *logpkg.Logger

	// TTL cleanup
	stopCleanup chan struct{} // closed to stop cleanup goroutine
	stopOnce    sync.Once     // ensures Stop() is idempotent (close is not)

	policyMu         sync.RWMutex
	blockCallbacks   []func(normalizedOwner string, blocked bool)
	revokeCallbacks  []func(normalizedOwner string)
	releaseCallbacks []func(normalizedOwner string)
	kubectlUse       func(now time.Time) map[string]time.Time // SetKubectlUse; nil = kubectl access off
}

// OnBlockChange registers a process-lifetime observer for admin blocks being
// set and lifted. The hub notifies on the leader only (hub's accessEnforcer),
// and before local stream cancellation, so authority consumers can advance
// their owner generation first.
func (r *SessionRegistry) OnBlockChange(cb func(normalizedOwner string, blocked bool)) {
	if r == nil || cb == nil {
		return
	}
	r.policyMu.Lock()
	r.blockCallbacks = append(r.blockCallbacks, cb)
	r.policyMu.Unlock()
}

// NotifyBlockChange tells the observers that user was blocked or unblocked.
func (r *SessionRegistry) NotifyBlockChange(user string, blocked bool) {
	if r == nil {
		return
	}
	r.policyMu.RLock()
	callbacks := append([]func(string, bool){}, r.blockCallbacks...)
	r.policyMu.RUnlock()
	for _, cb := range callbacks {
		cb(normalizeUser(user), blocked)
	}
}

// OnSeatRelease registers a process-lifetime observer for a freed seat: what
// the user has open ends, and nothing is remembered against them — the hold is
// the policy document's. Notified on the leader only, like OnBlockChange.
func (r *SessionRegistry) OnSeatRelease(cb func(normalizedOwner string)) {
	if r == nil || cb == nil {
		return
	}
	r.policyMu.Lock()
	r.releaseCallbacks = append(r.releaseCallbacks, cb)
	r.policyMu.Unlock()
}

// NotifySeatRelease tells the observers that user's seat was freed.
func (r *SessionRegistry) NotifySeatRelease(user string) {
	if r == nil {
		return
	}
	r.policyMu.RLock()
	callbacks := append([]func(string){}, r.releaseCallbacks...)
	r.policyMu.RUnlock()
	for _, cb := range callbacks {
		cb(normalizeUser(user))
	}
}

// OnOwnerRevoke registers a process-lifetime observer for confirmed credential
// revocation. Unlike an admin block, revocation advances the owner's authority
// generation without persistently denying a future authenticated admission.
func (r *SessionRegistry) OnOwnerRevoke(cb func(normalizedOwner string)) {
	if r == nil || cb == nil {
		return
	}
	r.policyMu.Lock()
	r.revokeCallbacks = append(r.revokeCallbacks, cb)
	r.policyMu.Unlock()
}

func (r *SessionRegistry) notifyOwnerRevoke(normalizedOwner string) {
	r.policyMu.RLock()
	callbacks := append([]func(string){}, r.revokeCallbacks...)
	r.policyMu.RUnlock()
	for _, cb := range callbacks {
		cb(normalizedOwner)
	}
}

// NewSessionRegistry creates a new registry. Pass nil IntrospectionClient to disable introspection.
// Returns nil if oidcCfg is nil.
// Starts a background cleanup goroutine that removes expired sessions.
// Call Stop() during shutdown to terminate the goroutine.
func NewSessionRegistry(oidcCfg *oidcconfig.Config, client *IntrospectionClient, log *logpkg.Logger) *SessionRegistry {
	if oidcCfg == nil {
		return nil
	}
	r := &SessionRegistry{
		sessions:         make(map[string]time.Time),
		portForwardSeats: make(map[string]string),
		kubectlAdmitted:  make(map[string][]time.Time),
		releasing:        make(map[string]int),
		client:           client,
		oidcCfg:          oidcCfg,
		log:              log,
		stopCleanup:      make(chan struct{}),
	}
	go r.cleanupLoop()
	return r
}

// SetStreamGate wires the StreamGate that closes a user's open streams. Called
// once at construction (package hub) before the gRPC server accepts traffic.
// Nil-safe on the receiver; without a gate CheckAndCancel only frees the seat.
func (r *SessionRegistry) SetStreamGate(gate *StreamGate) {
	if r == nil {
		return
	}
	r.gate = gate
}

// CheckAndCancel asks the identity provider whether the caller's access token
// is still active (introspection). HandleGetSession calls it with the token of
// the current request. True: it is not, and the user's session and open streams
// were ended. False: it is, or there is nothing to ask with, or the provider did
// not answer (fail-open: its outage must not sign everyone out).
func (r *SessionRegistry) CheckAndCancel(ctx context.Context) bool {
	if r == nil || r.client == nil {
		return false
	}

	token := identity.AccessTokenFromContext(ctx)
	if token == "" {
		return false // no token = skip introspection
	}

	user := identity.UserFromContext(ctx)
	if user == "" {
		return false
	}

	introspectCtx, cancel := context.WithTimeout(ctx, r.oidcCfg.IntrospectionTimeout)
	result, err := r.client.Introspect(introspectCtx, token)
	cancel()

	if err != nil {
		r.log.TypedWithFields(logpkg.LogTypeAuth, map[string]any{
			"user":  user,
			"error": err.Error(),
		}).Warn("Introspection failed, allowing session (fail-open)")
		return false
	}

	if !result.Active {
		r.log.TypedWithFields(logpkg.LogTypeAuth, map[string]any{
			"user": user,
		}).Info("Token inactive, cancelling user streams")
		// The authority hears of it before the streams close: a port-forward
		// must not be asked for again in between.
		r.notifyOwnerRevoke(normalizeUser(user))
		r.mu.Lock()
		delete(r.sessions, normalizeUser(user))
		r.mu.Unlock()
		r.gate.CancelUser(user) // nil-safe
		return true
	}

	return false
}

// cleanupLoop periodically forgets the users not seen for SessionTTL.
func (r *SessionRegistry) cleanupLoop() {
	// Cleanup interval = TTL / 2 (check twice per TTL period)
	interval := r.oidcCfg.SessionTTL / 2
	if interval < minCleanupInterval {
		interval = minCleanupInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-r.stopCleanup:
			return
		case <-ticker.C:
			r.cleanupExpired()
		}
	}
}

// cleanupExpired forgets the users not seen for SessionTTL: their seats are
// free. It closes no stream: one still open ends with its client, or by the
// StreamGate (a user kept out, a revoked token, a blocked deployment).
func (r *SessionRegistry) cleanupExpired() {
	cutoff := time.Now().Add(-r.oidcCfg.SessionTTL)

	r.mu.Lock()
	before := len(r.sessions)
	maps.DeleteFunc(r.sessions, func(_ string, seen time.Time) bool { return seen.Before(cutoff) })
	deleted := before - len(r.sessions)
	r.mu.Unlock()
	r.cleanupSeats(time.Now(), r.oidcCfg.SessionTTL)

	if r.log != nil {
		r.mu.RLock()
		// One line per live session on every cleanup is a dump, not an event:
		// DEBUG only, and the walk is skipped below it. The summary stays INFO.
		if r.log.GetLevel() == logpkg.LevelDebug {
			for user, seen := range r.sessions {
				r.log.TypedDebugf(logpkg.LogTypeAuth, "Session: user=%q seen %s ago", user, time.Since(seen).Round(time.Second))
			}
		}
		remaining := len(r.sessions)
		r.mu.RUnlock()

		r.log.TypedInfof(logpkg.LogTypeAuth,
			"Session cleanup: deleted=%d remaining=%d ttl=%s", deleted, remaining, r.oidcCfg.SessionTTL)
	}
}

// Stop terminates the cleanup goroutine. Called during graceful shutdown.
// Idempotent via sync.Once: safe to call multiple times or on nil registry.
func (r *SessionRegistry) Stop() {
	if r == nil {
		return
	}
	r.stopOnce.Do(func() {
		close(r.stopCleanup)
	})
}

// Len returns current session count (for debug/metrics).
func (r *SessionRegistry) Len() int {
	if r == nil {
		return 0
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.sessions)
}
