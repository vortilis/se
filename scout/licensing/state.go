// state.go provides pure functions for computing license state.
// No side effects, no I/O — all inputs are explicit parameters.
// Signature validation happens at the provider parse layer (LicenseParser.Parse), not here.
package licensing

import (
	"time"
)

const (
	// endedGrace is how long a license keeps its users after its last day, whatever its term.
	// The platform goes on confirming it for the same time: it is a contract of both.
	endedGrace       = 14 * 24 * time.Hour
	expiringSoonDays = 14 // "expiring soon" threshold in days
)

// computeState determines the license state from parsed data.
// Priority: expired (endedGrace, then invalid) → expiring-soon → active.
// Signature validation is handled by the provider (LicenseParser.Parse) before this function is called.
func computeState(data *LicenseData, now time.Time) LicenseState {
	// 0. No end date → always active
	if data.Expiry.IsZero() {
		return StateActive
	}

	// 1. License expired?
	if now.After(data.Expiry) {
		if now.After(data.Expiry.Add(endedGrace)) {
			return StateInvalid
		}
		return StateExpired // warning: grace still active
	}

	// 2. License expiring soon?
	threshold := time.Duration(expiringSoonDays) * 24 * time.Hour
	if data.Expiry.Sub(now) < threshold {
		return StateExpiringSoon
	}

	// 3. All good
	return StateActive
}

// Over reports whether a license ended more than endedGrace ago, so that it gives nothing any
// more.
func Over(data *LicenseData, now time.Time) bool {
	return computeState(data, now) == StateInvalid
}

// offlineCeilingExceeded reports whether this license has gone unconfirmed by the platform
// for longer than the offline grace window allows.
//
// THE single implementation of the ceiling. Both callers — applyState, which enforces it on
// every state write, and the validators, which want to know the moment a round-trip fails —
// come through here. Two implementations would drift, and the drift would land exactly on
// the interesting inputs: a zero anchor and a zero grace.
//
// The anchor is data.IssuedAt: the platform re-signs a fresh certificate on every successful
// validation, so the issue time of the certificate we hold IS the moment it last said yes.
// That anchor cannot be deleted (no certificate, no
// entitlement), cannot be forged (Ed25519, and the key is not on the machine), and cannot be
// rolled back (an older certificate carries an older anchor).
//
// Three cases return false, each deliberate:
//
//   - data == nil — there is no license to judge. NOT the same as an unconfirmed one.
//   - TTL == 0 — air-gapped (bound to a quoted HWID). It has no online path at
//     all, so "unconfirmed" is its permanent and intended condition.
//   - graceDays <= 0 — a caller that has not been configured. The manager defaults to the
//     same 14 days as the config rather than relying on this, so reaching it means a wiring
//     mistake, and refusing to guess is better than inventing a window.
//
// A ZERO anchor, by contrast, returns true: never confirmed is not the same as recently
// confirmed. No genuine certificate has one — the platform always stamps issuedAt — so a
// zero anchor means a payload nobody signed.
//
// The window itself comes from graceWindow (grace_window.go).
func offlineCeilingExceeded(data *LicenseData, graceDays int, now time.Time) bool {
	if data == nil || data.TTL == 0 || graceDays <= 0 {
		return false
	}
	if data.IssuedAt.IsZero() {
		return true
	}
	return now.Sub(data.IssuedAt) > graceWindow(graceDays)
}

// computeOnlineState is the validators' view of the same rule: StateInvalid once the ceiling
// is exceeded, "" while it is not (the caller then uses computeState's result).
func computeOnlineState(data *LicenseData, offlineGraceDays int, now time.Time) LicenseState {
	if offlineCeilingExceeded(data, offlineGraceDays, now) {
		return StateInvalid
	}
	return ""
}
