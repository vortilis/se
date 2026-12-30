// manager_statusmessage_test.go covers the lifecycle of the platform's verdict text:
// who may set it, who may clear it, and — the part that is easy to get
// wrong — who must leave it alone.
//
// The message exists because a background revalidation has no other channel to the
// user: when the platform answers that the key is in use elsewhere, the state alone
// says no more than "invalid".
package licensing

import (
	"testing"
	"time"
)

const refusalMsg = "This license is in use on another hub."

// The refusal must survive the ticker, not just its text.
//
// computeState reads the CERTIFICATE and the wall clock, and a license revoked at the
// platform is still a perfectly valid document until its own expiry, routinely a year out.
func TestForcedRefusal_SurvivesRecomputeStateTicks(t *testing.T) {
	mgr := newTestManager(t)
	data := activeLicense() // certificate itself is valid and unexpired

	mgr.ForceStateWithMessage(data, StateInvalid, refusalMsg)

	for i := 0; i < 5; i++ {
		mgr.RecomputeState(time.Now())
		if got := mgr.State(); got != StateInvalid {
			t.Fatalf("tick %d restored entitlement the platform had refused: State() = %q, want %q",
				i, got, StateInvalid)
		}
	}
}

// The refusal must survive a reload of the file as well. This drives the REAL path — Load,
// then Reload through loadAndUpdate — rather than ForceState.
func TestForcedRefusal_SurvivesAFileReload(t *testing.T) {
	mgr := newTestManager(t)
	if err := mgr.Load(); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := mgr.State(); got != StateActive {
		t.Fatalf("precondition: State() = %q, want %q", got, StateActive)
	}

	mgr.ForceStateWithMessage(mgr.Data(), StateInvalid, refusalMsg)

	// The watcher re-reads on a ticker, so this is a file that has not changed a byte.
	if err := mgr.Reload(); err != nil {
		t.Fatalf("Reload: %v", err)
	}

	if got := mgr.State(); got != StateInvalid {
		t.Errorf("re-reading an unchanged file restored entitlement the platform refused: State() = %q, want %q",
			got, StateInvalid)
	}
	if got := mgr.StatusMessage(); got != refusalMsg {
		t.Errorf("StatusMessage() = %q, want %q", got, refusalMsg)
	}
}

// A verdict is about one license, so it must not pin a different one. Without this an
// activation's fresh certificate would land under the previous license's refusal.
func TestForcedRefusal_DoesNotPinADifferentLicense(t *testing.T) {
	mgr := newTestManager(t)
	refused := activeLicense()
	refused.LicenseKey = "key-A"
	mgr.ForceStateWithMessage(refused, StateInvalid, refusalMsg)

	fresh := activeLicense()
	fresh.LicenseKey = "key-B"
	mgr.ForceState(fresh, StateActive)

	if got := mgr.State(); got != StateActive {
		t.Errorf("a verdict about %q refused a different license: State() = %q, want %q",
			refused.LicenseKey, got, StateActive)
	}
}

// StateExpired is NOT a degradation for this purpose: the days after the last one still keep
// the seats, IsActive counts them. The guard's set of states is that of IsActive.
func TestForcedRefusal_BlocksTheExpiredGraceWindow(t *testing.T) {
	mgr := newTestManager(t)
	data := activeLicense()
	mgr.ForceStateWithMessage(data, StateInvalid, refusalMsg)

	mgr.ForceState(data, StateExpired)

	if got := mgr.State(); got != StateInvalid {
		t.Errorf("State() = %q — the post-expiry grace window handed access back under a "+
			"standing refusal, want %q", got, StateInvalid)
	}
}

// …and the block lifts the moment an authority says the refusal no longer holds. A
// successful validation calls ClearStatusMessage; without this the machine would be
// stuck refused until restart even after the user fixed the cause.
func TestForcedRefusal_LiftedByClear(t *testing.T) {
	mgr := newTestManager(t)
	data := activeLicense()
	mgr.ForceStateWithMessage(data, StateInvalid, refusalMsg)

	mgr.ClearStatusMessage()
	mgr.RecomputeState(time.Now())

	if got := mgr.State(); got == StateInvalid {
		t.Errorf("State() = %q — the refusal outlived the assertion that it had passed", got)
	}
}

func TestStatusMessage_EmptyByDefault(t *testing.T) {
	mgr := newTestManager(t)
	if got := mgr.StatusMessage(); got != "" {
		t.Errorf("StatusMessage() = %q on a fresh manager, want empty", got)
	}
}

func TestStatusMessage_SetWithForcedState(t *testing.T) {
	mgr := newTestManager(t)
	data := activeLicense()

	mgr.ForceStateWithMessage(data, StateInvalid, refusalMsg)

	if got := mgr.State(); got != StateInvalid {
		t.Errorf("State() = %q, want %q", got, StateInvalid)
	}
	if got := mgr.StatusMessage(); got != refusalMsg {
		t.Errorf("StatusMessage() = %q, want %q", got, refusalMsg)
	}
}

// RecomputeState runs on a ticker and re-applies the same data against the wall clock: a
// state update must not clear the message, or the platform's explanation would vanish at
// the first tick.
func TestStatusMessage_SurvivesRecomputeStateTicks(t *testing.T) {
	mgr := newTestManager(t)
	data := activeLicense()
	mgr.ForceStateWithMessage(data, StateInvalid, refusalMsg)

	for i := 0; i < 3; i++ {
		mgr.RecomputeState(time.Now())
		if got := mgr.StatusMessage(); got != refusalMsg {
			t.Fatalf("tick %d erased the platform verdict: StatusMessage() = %q, want %q",
				i, got, refusalMsg)
		}
	}
}

// A plain state change carries no claim about WHY, so it must not silently drop an
// explanation it knows nothing about.
//
// The target is StateInvalid, and that matters: applyState refuses any state that would grant
// access while a refusal stands, so an access-granting target would be rejected outright and
// this test would assert nothing. The new data pointer proves the write happened.
func TestStatusMessage_UntouchedByOrdinaryStateUpdates(t *testing.T) {
	mgr := newTestManager(t)
	mgr.ForceStateWithMessage(activeLicense(), StateInvalid, refusalMsg)

	data := activeLicense()
	mgr.ForceState(data, StateInvalid)

	if mgr.Data() != data {
		t.Fatal("precondition: the state update did not happen")
	}
	if got := mgr.StatusMessage(); got != refusalMsg {
		t.Errorf("ForceState cleared the message: StatusMessage() = %q, want %q", got, refusalMsg)
	}
}

// Clearing is an assertion that the condition has passed, and only two things can
// assert it: a successful validation (LicenseValidator calls ClearStatusMessage) and
// the disappearance of the license itself.
func TestStatusMessage_Cleared(t *testing.T) {
	t.Run("explicitly, as a successful validation does", func(t *testing.T) {
		mgr := newTestManager(t)
		mgr.ForceStateWithMessage(activeLicense(), StateInvalid, refusalMsg)

		mgr.ClearStatusMessage()

		if got := mgr.StatusMessage(); got != "" {
			t.Errorf("StatusMessage() = %q after ClearStatusMessage, want empty", got)
		}
	})

	// Covers every route to NoLicense — deactivate, an emptied K8s Secret,
	// ReloadFromBytes(nil) — without each call site having to remember.
	t.Run("on any transition to no-license", func(t *testing.T) {
		mgr := newTestManager(t)
		mgr.ForceStateWithMessage(activeLicense(), StateInvalid, refusalMsg)

		mgr.ForceState(nil, StateNoLicense)

		if got := mgr.StatusMessage(); got != "" {
			t.Errorf("StatusMessage() = %q with no license loaded, want empty", got)
		}
	})

	t.Run("by an explicitly empty message", func(t *testing.T) {
		mgr := newTestManager(t)
		data := activeLicense()
		mgr.ForceStateWithMessage(data, StateInvalid, refusalMsg)

		mgr.ForceStateWithMessage(data, StateInvalid, "")

		if got := mgr.StatusMessage(); got != "" {
			t.Errorf("StatusMessage() = %q, want the explicit empty message to win", got)
		}
	})
}

// State and message are written in one critical section, so a reader can never pair
// a fresh state with the previous verdict's text.
func TestStatusMessage_ConcurrentReadsAreConsistent(t *testing.T) {
	mgr := newTestManager(t)
	data := activeLicense()

	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 200; i++ {
			mgr.ForceStateWithMessage(data, StateInvalid, refusalMsg)
			mgr.ForceState(nil, StateNoLicense)
		}
	}()

	for i := 0; i < 200; i++ {
		// Read both; the -race detector is the actual assertion here.
		_ = mgr.State()
		_ = mgr.StatusMessage()
	}
	<-done
}
