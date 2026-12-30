// request.go — idempotent remote port-forward creation. A browser
// may resend CreatePortForward on a new connection when the first one died
// before the response arrived; the client marks each attempt with a key, and
// the manager finds the session that attempt already created while it still
// waits for its helper.
package remotepf

import (
	"strings"
	"time"

	"vortilis.com/vorpilot/internal/core/session"
)

// Request identifies the CreatePortForward attempt that made a remote session.
// Key is the client's idempotency key; Fingerprint is the request's target, so
// a key replayed with another target is told apart.
type Request struct {
	Key         string
	Fingerprint string
}

// Pending is a remote session found by its request key.
type Pending struct {
	Session     *session.PortForwardSession
	Fingerprint string
	// Remaining is how long the session still waits for its helper — the
	// lifetime a capability for it may have.
	Remaining time.Duration
}

// minRepeatRemaining is the shortest wait a repeat may be handed: the response
// carries whole seconds, and a token with expires_in=0 is dropped by the client.
const minRepeatRemaining = time.Second

// PendingByRequest returns the owner's remote session created for key, only
// while it still waits for its helper: once a helper claimed it (or it is
// closing) a repeat is a new attempt. A session that
// shutdown or a credential rotation is about to finalize — it is still
// published between their snapshot and the Finalize — is not handed out either
// (session.SessionManager.ExternalAdmissionLive): the repeat then creates and
// gets their usual answer. The scan is bounded by MaxRemoteSessions, like the
// owner count at registration.
func (m *Manager) PendingByRequest(owner, key string) (Pending, bool) {
	owner = strings.ToLower(strings.TrimSpace(owner))
	if owner == "" || key == "" {
		return Pending{}, false
	}
	now := time.Now()
	m.mu.RLock()
	defer m.mu.RUnlock()
	for id, record := range m.records {
		if record.owner != owner || record.request.Key != key {
			continue
		}
		record.mu.RLock()
		pending := record.state == StatePending && record.attachment == nil
		record.mu.RUnlock()
		remaining := record.pendingDeadline.Sub(now)
		if !pending || record.pendingDeadline.IsZero() || remaining < minRepeatRemaining {
			continue
		}
		// Lock order Manager.mu → sm.mu (session.ExternalSessions).
		if !m.sessions.ExternalAdmissionLive(id) {
			continue
		}
		return Pending{Session: record.session, Fingerprint: record.request.Fingerprint, Remaining: remaining}, true
	}
	return Pending{}, false
}
