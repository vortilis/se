// manager_ceiling_test.go covers the offline-grace ceiling where it is enforced: in
// applyState, the single writer of license state. The tests drive it through the writers,
// because that is the claim: there is no way to reach an access-granting state without
// passing it.
package licensing

import (
	"testing"
	"time"
)

// ceilingManager returns a manager holding a license last confirmed `age` ago, with the
// clock pinned so the boundary can be hit exactly.
func ceilingManager(t *testing.T, age time.Duration, graceDays int) (*LicenseManager, *LicenseData) {
	t.Helper()
	mgr := newTestManager(t)
	mgr.SetOfflineGraceDays(graceDays)

	now := time.Now()
	mgr.now = func() time.Time { return now }

	data := activeLicense()
	data.IssuedAt = now.Add(-age)
	// TTL != 0 means "this license has an online path". TTL == 0 is air-gapped and the
	// ceiling skips it entirely, which would make every case here pass vacuously.
	data.TTL = 3600
	return mgr, data
}

// The tick is the writer that carries a running machine over the boundary. It reads the
// certificate and the wall clock and knows nothing about validation — which is exactly why
// the ceiling cannot live in the validator.
func TestCeiling_ExpiryTickInvalidates(t *testing.T) {
	mgr, data := ceilingManager(t, 8*24*time.Hour, 7)
	mgr.ForceState(data, StateActive)
	if mgr.State() != StateInvalid {
		t.Fatalf("precondition: ForceState already applied the ceiling, State() = %q", mgr.State())
	}

	// A machine that got in before the boundary: re-run the same state through the tick.
	mgr2, data2 := ceilingManager(t, 6*24*time.Hour, 7)
	mgr2.ForceState(data2, StateActive)
	if got := mgr2.State(); got != StateActive {
		t.Fatalf("precondition: 6 days is inside a 7-day window, State() = %q", got)
	}

	// Clock moves past the window; the tick is the only thing that runs.
	mgr2.now = func() time.Time { return time.Now().Add(2 * 24 * time.Hour) }
	mgr2.RecomputeState(time.Now())

	if got := mgr2.State(); got != StateInvalid {
		t.Errorf("State() = %q after the window closed, want %q", got, StateInvalid)
	}
	if mgr2.StatusMessage() == "" {
		t.Error("no explanation — the user cannot tell an unreachable platform from a revoked license")
	}
}

// A cold start with a stale certificate must be judged before it grants anything, without
// waiting for the first expiry tick.
func TestCeiling_ColdStartIsJudgedImmediately(t *testing.T) {
	mgr, data := ceilingManager(t, 30*24*time.Hour, 7)
	mgr.SetProvider(&mockProvider{result: data})

	if err := mgr.Load(); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := mgr.State(); got != StateInvalid {
		t.Errorf("State() = %q on a cold start with a month-old anchor, want %q", got, StateInvalid)
	}
}

// The file reload is the third writer.
func TestCeiling_FileReloadInvalidates(t *testing.T) {
	mgr, data := ceilingManager(t, 30*24*time.Hour, 7)
	mgr.SetProvider(&mockProvider{result: data})

	if err := mgr.Reload(); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if got := mgr.State(); got != StateInvalid {
		t.Errorf("State() = %q, want %q", got, StateInvalid)
	}
}

// The post-expiry grace window grants access (IsActive counts StateExpired), so it is
// subject to the ceiling like any other access-granting state. Left out, the real offline
// window would have been the two periods added up instead of the one that ends first.
func TestCeiling_AppliesToTheExpiredGraceWindow(t *testing.T) {
	mgr, data := ceilingManager(t, 30*24*time.Hour, 7)

	mgr.ForceState(data, StateExpired)

	if got := mgr.State(); got != StateInvalid {
		t.Errorf("State() = %q — the post-expiry window outlived the offline ceiling, want %q",
			got, StateInvalid)
	}
}

// Air-gapped licenses have no online path at all (bound to a quoted HWID), so
// "not confirmed" is their permanent and intended condition.
func TestCeiling_SkipsAirgapped(t *testing.T) {
	mgr, data := ceilingManager(t, 365*24*time.Hour, 7)
	data.TTL = 0

	mgr.ForceState(data, StateActive)

	if got := mgr.State(); got != StateActive {
		t.Errorf("State() = %q — an air-gapped license was judged by a window it can never "+
			"satisfy, want %q", got, StateActive)
	}
}

// A manager nobody configured must still have a ceiling: "unconfigured" is not
// "unbounded".
func TestCeiling_UnconfiguredManagerStillHasOne(t *testing.T) {
	mgr := newTestManager(t) // SetOfflineGraceDays never called
	data := activeLicense()
	data.TTL = 3600
	data.IssuedAt = time.Now().Add(-defaultOfflineGraceDays*24*time.Hour - time.Hour)

	mgr.ForceState(data, StateActive)

	if got := mgr.State(); got != StateInvalid {
		t.Errorf("State() = %q with no grace configured, want %q (the default must apply)",
			got, StateInvalid)
	}
}

// SetOfflineGraceDays is an override, not a switch: a non-positive value leaves the default
// standing rather than removing the bound.
func TestCeiling_NonPositiveGraceKeepsTheDefault(t *testing.T) {
	mgr := newTestManager(t)
	mgr.SetOfflineGraceDays(0)
	data := activeLicense()
	data.TTL = 3600
	data.IssuedAt = time.Now().Add(-defaultOfflineGraceDays*24*time.Hour - time.Hour)

	mgr.ForceState(data, StateActive)

	if got := mgr.State(); got != StateInvalid {
		t.Errorf("State() = %q — grace 0 disabled the ceiling, want %q", got, StateInvalid)
	}
}

// The boundary is exclusive: exactly `grace` is still inside the window.
func TestCeiling_Boundary(t *testing.T) {
	t.Run("exactly at the window", func(t *testing.T) {
		mgr, data := ceilingManager(t, 7*24*time.Hour, 7)
		mgr.ForceState(data, StateActive)
		if got := mgr.State(); got != StateActive {
			t.Errorf("State() = %q at exactly 7 days, want %q", got, StateActive)
		}
	})

	t.Run("one second past it", func(t *testing.T) {
		mgr, data := ceilingManager(t, 7*24*time.Hour+time.Second, 7)
		mgr.ForceState(data, StateActive)
		if got := mgr.State(); got != StateInvalid {
			t.Errorf("State() = %q one second past 7 days, want %q", got, StateInvalid)
		}
	})
}

// A platform verdict is the more specific explanation and outranks ours. Overwriting it
// would tell a user whose seat was taken to check their internet connection.
func TestCeiling_DoesNotOverwriteAPlatformVerdict(t *testing.T) {
	mgr, data := ceilingManager(t, 30*24*time.Hour, 7)
	mgr.ForceStateWithMessage(data, StateInvalid, refusalMsg)

	// An ordinary write that would otherwise trip the ceiling and replace the text.
	mgr.ForceState(data, StateActive)

	if got := mgr.State(); got != StateInvalid {
		t.Errorf("State() = %q, want %q", got, StateInvalid)
	}
	if got := mgr.StatusMessage(); got != refusalMsg {
		t.Errorf("StatusMessage() = %q — the ceiling overwrote the platform's own verdict, want %q",
			got, refusalMsg)
	}
}
