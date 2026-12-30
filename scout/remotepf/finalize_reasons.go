// finalize_reasons.go declares the terminal reasons only remote port-forward
// has. The core keeps the session manager's own reasons (user close, reaper,
// shutdown, credential rotation) and leaves the values from
// session.FinalizeReasonExtension up to the owner of external sessions, so the
// two sets never collide.
package remotepf

import "vortilis.com/vorpilot/internal/core/session"

const (
	// FinalizeReasonPendingTimeout: no helper attached within the pending
	// window.
	FinalizeReasonPendingTimeout = session.FinalizeReasonExtension + iota
	// FinalizeReasonHelperDisconnect: the helper's stream ended or stopped
	// consuming (writer stall).
	FinalizeReasonHelperDisconnect
	// FinalizeReasonAuthorityDeny: the port-forward authority refused or
	// revoked the session.
	FinalizeReasonAuthorityDeny
	// FinalizeReasonLinkReused: the single-use link of an attached session was
	// presented again, so one of the two holders is not its owner.
	FinalizeReasonLinkReused
	// FinalizeReasonAuthorityLost: the authority has not answered for longer
	// than the disconnect grace, so whether the session is still allowed is
	// unknown.
	FinalizeReasonAuthorityLost
)
