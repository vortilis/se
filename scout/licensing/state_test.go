// state_test.go tests pure state computation functions: computeState and
// computeOnlineState (the offline ceiling).
// All tests use deterministic time values (no time.Now dependency).
package licensing

import (
	"testing"
	"time"
)

var (
	baseTime     = time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	yearAgo      = baseTime.Add(-365 * 24 * time.Hour) // created: 1 year ago
	futureExpiry = baseTime.Add(365 * 24 * time.Hour)  // 1 year from now
	soonExpiry   = baseTime.Add(10 * 24 * time.Hour)   // 10 days from now
	pastExpiry   = baseTime.Add(-30 * 24 * time.Hour)  // 30 days ago
	recentExpiry = baseTime.Add(-5 * 24 * time.Hour)   // 5 days ago
)

func makeData(plan Plan, created, expiry time.Time) *LicenseData {
	return &LicenseData{
		ID:          "test-id",
		Plan:        plan,
		Created:     created,
		Expiry:      expiry,
		MaxMachines: 1,
	}
}

// --- computeState tests ---

func TestComputeStateActive(t *testing.T) {
	data := makeData(PlanServerStd, yearAgo, futureExpiry)
	state := computeState(data, baseTime)
	if state != StateActive {
		t.Errorf("got %q, want %q", state, StateActive)
	}
}

func TestComputeStateExpiringSoon(t *testing.T) {
	data := makeData(PlanServerStd, yearAgo, soonExpiry)
	state := computeState(data, baseTime)
	if state != StateExpiringSoon {
		t.Errorf("got %q, want %q", state, StateExpiringSoon)
	}
}

func TestComputeStateExpiredWithinGrace(t *testing.T) {
	// Expired 5 days ago: inside the 14 days → StateExpired (warning, still entitled)
	data := makeData(PlanServerStd, yearAgo, recentExpiry)
	state := computeState(data, baseTime)
	if state != StateExpired {
		t.Errorf("got %q, want %q", state, StateExpired)
	}
}

func TestComputeStateExpiredBeyondGrace(t *testing.T) {
	// Expired 30 days ago: past the 14 days → StateInvalid
	data := makeData(PlanServerStd, yearAgo, pastExpiry)
	state := computeState(data, baseTime)
	if state != StateInvalid {
		t.Errorf("got %q, want %q", state, StateInvalid)
	}
}

// Every license keeps its users for 14 days after its last day: a monthly one exactly as long
// as a yearly one.
func TestComputeState_FourteenDaysAfterTheEnd(t *testing.T) {
	expiry := baseTime
	for _, term := range []time.Duration{30 * 24 * time.Hour, 365 * 24 * time.Hour} {
		data := makeData(PlanServerStd, expiry.Add(-term), expiry)
		if got := computeState(data, expiry.Add(14*24*time.Hour)); got != StateExpired {
			t.Errorf("term %v, day 14: got %q, want %q", term, got, StateExpired)
		}
		if got := computeState(data, expiry.Add(14*24*time.Hour+time.Second)); got != StateInvalid {
			t.Errorf("term %v, after day 14: got %q, want %q", term, got, StateInvalid)
		}
	}
}

// --- offline ceiling tests ---
//
// The anchor is the certificate's own IssuedAt now, not a timestamp in a companion file,
// so these drive it through LicenseData.

func TestOfflineCeiling_Airgapped(t *testing.T) {
	// TTL == 0 is an air-gapped license, bound to a quoted HWID: it has no online path at all, so
	// "not confirmed for a month" is its permanent and intended condition.
	data := &LicenseData{TTL: 0, IssuedAt: baseTime.Add(-30 * 24 * time.Hour)}
	if got := computeOnlineState(data, 7, baseTime); got != "" {
		t.Errorf("air-gapped: got %q, want empty (skip)", got)
	}
}

// A zero anchor means EXCEEDED, not "not yet judged": no genuine certificate has a zero
// IssuedAt, the platform always stamps it.
func TestOfflineCeiling_ZeroAnchorIsExceeded(t *testing.T) {
	data := &LicenseData{TTL: 3600}
	if got := computeOnlineState(data, 7, baseTime); got != StateInvalid {
		t.Errorf("zero anchor: got %q, want %q — never confirmed is not the same as recently confirmed",
			got, StateInvalid)
	}
}

// A caller with no grace configured is a wiring mistake, and inventing a window would be
// worse than declining to judge. The manager defaults to the config's 14 days rather than
// relying on this.
func TestOfflineCeiling_UnconfiguredGraceDoesNotJudge(t *testing.T) {
	data := &LicenseData{TTL: 3600, IssuedAt: baseTime.Add(-30 * 24 * time.Hour)}
	if got := computeOnlineState(data, 0, baseTime); got != "" {
		t.Errorf("graceDays=0: got %q, want empty", got)
	}
}

func TestOfflineCeiling_NilData(t *testing.T) {
	// No license to judge — distinct from an unconfirmed one.
	if got := computeOnlineState(nil, 7, baseTime); got != "" {
		t.Errorf("nil data: got %q, want empty", got)
	}
}

func TestOfflineCeiling_WithinGrace(t *testing.T) {
	data := &LicenseData{TTL: 3600, IssuedAt: baseTime.Add(-5 * 24 * time.Hour)}
	if got := computeOnlineState(data, 7, baseTime); got != "" {
		t.Errorf("within grace: got %q, want empty", got)
	}
}

func TestOfflineCeiling_PastGrace(t *testing.T) {
	data := &LicenseData{TTL: 3600, IssuedAt: baseTime.Add(-10 * 24 * time.Hour)}
	if got := computeOnlineState(data, 7, baseTime); got != StateInvalid {
		t.Errorf("past grace: got %q, want %q", got, StateInvalid)
	}
}

func TestOfflineCeiling_ExactlyAtGrace(t *testing.T) {
	// The boundary is exclusive: exactly `grace` still counts as inside it.
	data := &LicenseData{TTL: 3600, IssuedAt: baseTime.Add(-7 * 24 * time.Hour)}
	if got := computeOnlineState(data, 7, baseTime); got != "" {
		t.Errorf("exactly at grace: got %q, want empty", got)
	}
}

func TestIsActive_NoLicense(t *testing.T) {
	mgr := &LicenseManager{state: StateNoLicense}
	if mgr.IsActive() {
		t.Errorf("IsActive() for StateNoLicense = true, want false")
	}
}
