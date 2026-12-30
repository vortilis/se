// lease.go decides whether a token may be used now and until when. Every
// expiry is computed at check time from stored instants and the current
// policy, never written as a deadline of its own, so a policy change applies
// at once without touching any object:
//
//   - lease: the grant was renewed after leaseResetBefore, and now is before
//     min(leaseExpiresAt, renewedAt + current lease). leaseExpiresAt is the
//     end written at renewal with the lease of that time, so lengthening the
//     lease applies from the next renewal and never revives an expired one;
//     shortening it cuts current leases at once;
//   - idle: now is before the user's last activity + idle days, the activity
//     being the latest of the grant's (UI) and of any of the user's tokens'
//     last use (kubectl), and the token's own creation;
//   - absolute: now is before min(the expiry stamped at issue, creation + the
//     current maximum lifetime). Enabling or tightening the maximum applies to
//     every token; loosening it cannot revive one, because the policy write
//     removes the tokens expired under the old values first (writer.go);
//   - disabled: the user's UserGroups object did not turn kubectl
//     off (the grant's disabled, usergroups.go). It is checked after the
//     expiries, so GC still removes an expired or idle token of a disabled
//     user, and before the lease, which a disabled user never has.
package kubeaccess

import (
	"time"

	"vortilis.com/vorpilot/internal/enterprise/visibility"
)

// Reason says why a token may not be used.
type Reason int

const (
	// ReasonNone: the token may be used.
	ReasonNone Reason = iota
	// ReasonExpired: past the absolute lifetime.
	ReasonExpired
	// ReasonIdle: the user has used neither VorPilot nor kubectl for the
	// idle period.
	ReasonIdle
	// ReasonLeaseExpired: the group snapshot must be renewed through the UI.
	ReasonLeaseExpired
	// ReasonDisabled: the user's UserGroups object turned kubectl
	// off; no sign-in brings it back.
	ReasonDisabled
)

// Verdict is the decision for one token at one instant.
type Verdict struct {
	Reason Reason
	// Deadline is the first instant at which the verdict turns negative —
	// what a stream opened now must be closed at, unless something renews it.
	// Zero when the verdict is already negative.
	Deadline time.Time
}

// Allowed reports whether the token may be used.
func (v Verdict) Allowed() bool { return v.Reason == ReasonNone }

// Evaluate decides token's use at now. grant is the user's grant (nil when
// missing: the lease is then expired); userLastUsed is the latest last-use of
// any of the user's tokens.
func Evaluate(token Token, grant *Grant, userLastUsed time.Time, settings visibility.KubectlSettings, now time.Time) Verdict {
	deadline := absoluteDeadline(token, settings)
	if !deadline.IsZero() && !now.Before(deadline) {
		return Verdict{Reason: ReasonExpired}
	}
	if idle := settings.Idle(); idle > 0 {
		end := lastActivity(token, grant, userLastUsed).Add(idle)
		if !now.Before(end) {
			return Verdict{Reason: ReasonIdle}
		}
		deadline = earliest(deadline, end)
	}
	if grant != nil && grant.Disabled {
		return Verdict{Reason: ReasonDisabled}
	}
	leaseEnd, ok := leaseEnd(grant, settings)
	if !ok || !now.Before(leaseEnd) {
		return Verdict{Reason: ReasonLeaseExpired}
	}
	return Verdict{Deadline: earliest(deadline, leaseEnd)}
}

// absoluteDeadline is the token's absolute expiry under the current policy,
// zero when it has none.
func absoluteDeadline(token Token, settings visibility.KubectlSettings) time.Time {
	deadline := token.ExpiresAt
	if lifetime := settings.MaxLifetime(); lifetime > 0 && !token.CreatedAt.IsZero() {
		deadline = earliest(deadline, token.CreatedAt.Add(lifetime))
	}
	return deadline
}

// lastActivity is the latest sign of the user: UI (the grant), kubectl (any
// of the user's tokens) or this token's creation.
func lastActivity(token Token, grant *Grant, userLastUsed time.Time) time.Time {
	latest := token.CreatedAt
	if userLastUsed.After(latest) {
		latest = userLastUsed
	}
	if grant != nil && grant.LastActivityAt.After(latest) {
		latest = grant.LastActivityAt
	}
	return latest
}

// leaseEnd is the end of grant's lease under the current policy; ok is false
// when there is no live lease at all (no grant, never renewed, or renewed
// before the last reset).
func leaseEnd(grant *Grant, settings visibility.KubectlSettings) (time.Time, bool) {
	if grant == nil || grant.RenewedAt.IsZero() || grant.LeaseExpiresAt.IsZero() {
		return time.Time{}, false
	}
	if !settings.LeaseResetBefore.IsZero() && !grant.RenewedAt.After(settings.LeaseResetBefore) {
		return time.Time{}, false
	}
	return earliest(grant.LeaseExpiresAt, grant.RenewedAt.Add(settings.Lease())), true
}

// LeaseEnd is the end of grant's live lease under settings; ok is false when
// there is none (the token list shows "renewal needed").
func LeaseEnd(grant *Grant, settings visibility.KubectlSettings) (time.Time, bool) {
	return leaseEnd(grant, settings)
}

// RenewalDue reports whether the GetSession hook should renew grant now: the
// lease is not live (expired or reset), the session's groups changed, or less
// than half the lease is left.
func RenewalDue(grant *Grant, groupsHash string, settings visibility.KubectlSettings, now time.Time) bool {
	end, ok := leaseEnd(grant, settings)
	if !ok || !now.Before(end) || grant.GroupsHash != groupsHash {
		return true
	}
	return end.Sub(now) < settings.Lease()/2
}

// ActivityDue reports whether the GetSession hook should record UI activity:
// the stored one is older than min(24 h, idle/2). Without an idle expiry
// activity is still recorded daily, for the token list.
func ActivityDue(grant *Grant, settings visibility.KubectlSettings, now time.Time) bool {
	interval := 24 * time.Hour
	if idle := settings.Idle(); idle > 0 && idle/2 < interval {
		interval = idle / 2
	}
	return grant == nil || now.Sub(grant.LastActivityAt) >= interval
}

// earliest is the earlier of two instants, a zero instant meaning "none".
func earliest(a, b time.Time) time.Time {
	switch {
	case a.IsZero():
		return b
	case b.IsZero():
		return a
	case b.Before(a):
		return b
	default:
		return a
	}
}
