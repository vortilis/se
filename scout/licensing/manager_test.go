// manager_test.go tests LicenseManager: load/reload lifecycle, state transitions,
// unreadable and untrusted files, concurrent access, state change callbacks,
// and plan compatibility.
package licensing

import (
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func newTestManager(t *testing.T) *LicenseManager {
	t.Helper()
	dir := t.TempDir()
	licPath := filepath.Join(dir, "license.polar")
	// Content is opaque to the mock parser; a PEM-shaped blob, so it reads as a license that
	// is not encrypted.
	if err := os.WriteFile(licPath, []byte("-----BEGIN LICENSE FILE-----\ntest\n-----END LICENSE FILE-----\n"), 0600); err != nil {
		t.Fatal(err)
	}
	mgr := NewLicenseManager(licPath, ModeStandalone, EncryptionConfig{}, nil)
	mgr.SetProvider(&mockProvider{result: activeLicense()})
	return mgr
}

func TestNewLicenseManager(t *testing.T) {
	mgr := newTestManager(t)
	if mgr == nil {
		t.Fatal("NewLicenseManager returned nil")
	}
	if mgr.State() != StateNoLicense {
		t.Errorf("initial state = %q, want %q", mgr.State(), StateNoLicense)
	}
}

func TestLoadValid(t *testing.T) {
	mgr := newTestManager(t)
	if err := mgr.Load(); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if mgr.State() != StateActive {
		t.Errorf("state = %q, want %q", mgr.State(), StateActive)
	}
	if mgr.Data() == nil {
		t.Error("Data() is nil after successful Load")
	}
}

func TestLoadMissing(t *testing.T) {
	mgr := NewLicenseManager("/nonexistent/path/license.lic", ModeStandalone, EncryptionConfig{}, nil)

	err := mgr.Load()
	if err != nil {
		t.Fatalf("Load(missing) should not return error, got: %v", err)
	}
	if mgr.State() != StateNoLicense {
		t.Errorf("state = %q, want %q", mgr.State(), StateNoLicense)
	}
}

func TestLoadEmpty(t *testing.T) {
	tmp := t.TempDir()
	emptyFile := filepath.Join(tmp, "empty.lic")
	if err := os.WriteFile(emptyFile, []byte{}, 0644); err != nil {
		t.Fatal(err)
	}

	mgr := NewLicenseManager(emptyFile, ModeStandalone, EncryptionConfig{}, nil)
	err := mgr.Load()
	if err == nil {
		t.Fatal("Load(empty) should return error")
	}
	if mgr.State() != StateInvalid {
		t.Errorf("state = %q, want %q", mgr.State(), StateInvalid)
	}
}

// A certificate signed by another key is refused; the same file under its own key loads.
func TestLoadInvalidSignature(t *testing.T) {
	pem, pub := signTestLicense(t, remotePayload{
		Version: 2, Provider: string(ProviderPlatform), Plan: string(PlanServerPro), HWID: testHWID,
		Expiry: time.Now().AddDate(1, 0, 0).Format(time.RFC3339),
	})
	_, otherPub := signTestLicense(t, remotePayload{})
	licFile := filepath.Join(t.TempDir(), "license.lic")
	if err := os.WriteFile(licFile, pem, 0600); err != nil {
		t.Fatal(err)
	}
	load := func(key ed25519.PublicKey) (LicenseState, error) {
		mgr := NewLicenseManager(licFile, ModeStandalone, EncryptionConfig{}, nil)
		mgr.SetProvider(&RemoteProvider{flavor: ProviderPlatform, publicKey: key})
		err := mgr.Load()
		return mgr.State(), err
	}

	if state, err := load(pub); err != nil || state != StateActive {
		t.Fatalf("its own key: state = %q, err = %v; want %q", state, err, StateActive)
	}
	if state, err := load(otherPub); err == nil || state != StateInvalid {
		t.Errorf("another key: state = %q, err = %v; want %q and an error", state, err, StateInvalid)
	}
}

// A license that stops being readable takes the entitlement with it.
//
// Real partial reads are absorbed by loadWithRetry, which retries actual I/O failures;
// content we read but cannot trust is a verdict on the content.
func TestCorruptReloadInvalidates(t *testing.T) {
	tmp := t.TempDir()
	licFile := filepath.Join(tmp, "license.polar")
	pem := []byte("-----BEGIN LICENSE FILE-----\ntest\n-----END LICENSE FILE-----\n")
	if err := os.WriteFile(licFile, pem, 0644); err != nil {
		t.Fatal(err)
	}

	mock := &mockProvider{result: activeLicense()}
	mgr := NewLicenseManager(licFile, ModeStandalone, EncryptionConfig{}, nil)
	mgr.SetProvider(mock)
	if err := mgr.Load(); err != nil {
		t.Fatalf("initial Load: %v", err)
	}
	if mgr.State() != StateActive {
		t.Fatalf("initial state = %q, want Active", mgr.State())
	}

	// The file is now unparseable — a corrupt write, a truncation, a swapped file.
	mock.result = nil
	mock.err = errors.New("corrupt license data")

	if err := mgr.Reload(); err == nil {
		t.Error("Reload returned nil for an unparseable license — the failure must surface")
	}
	if got := mgr.State(); got != StateInvalid {
		t.Errorf("state after a corrupt reload = %q, want %q — entitlement outlived the license", got, StateInvalid)
	}
	if mgr.StatusMessage() == "" {
		t.Error("StatusMessage is empty — an unreadable file must say so, or it is indistinguishable from a revoked license")
	}
}

// The file is right there, and we are not allowed to read it.
//
// "Cannot read" must also stay distinguishable from "no license installed": the latter is
// an ordinary hub, the former needs someone to look at it.
func TestUnreadableFileInvalidates(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root — permission bits do not apply")
	}

	tmp := t.TempDir()
	licFile := filepath.Join(tmp, "license.polar")
	pem := []byte("-----BEGIN LICENSE FILE-----\ntest\n-----END LICENSE FILE-----\n")
	if err := os.WriteFile(licFile, pem, 0600); err != nil {
		t.Fatal(err)
	}

	mgr := NewLicenseManager(licFile, ModeStandalone, EncryptionConfig{}, nil)
	mgr.SetProvider(&mockProvider{result: activeLicense()})
	if err := mgr.Load(); err != nil {
		t.Fatalf("initial Load: %v", err)
	}
	if mgr.State() != StateActive {
		t.Fatalf("precondition: state = %q, want %q", mgr.State(), StateActive)
	}

	if err := os.Chmod(licFile, 0000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(licFile, 0600) })

	if err := mgr.Reload(); err == nil {
		t.Error("Reload returned nil for a license it could not read")
	}
	if got := mgr.State(); got != StateInvalid {
		t.Errorf("state = %q, want %q — entitlement survived the file becoming unreadable", got, StateInvalid)
	}
	if mgr.StatusMessage() == "" {
		t.Error("StatusMessage is empty — the user is left with a bare Invalid and no idea it is a permissions problem")
	}
}

// A missing file is not a violation: a machine with no license is a normal machine, and it
// is already fail-closed by being entitled to nothing.
func TestMissingFileIsNoLicenseNotInvalid(t *testing.T) {
	mgr := NewLicenseManager(filepath.Join(t.TempDir(), "absent.polar"), ModeStandalone, EncryptionConfig{}, nil)
	mgr.SetProvider(&mockProvider{result: activeLicense()})

	if err := mgr.Load(); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := mgr.State(); got != StateNoLicense {
		t.Errorf("state = %q, want %q", got, StateNoLicense)
	}
}

// …and recovers on its own once the file is readable again: the local reason is ours, not
// a platform verdict, so nothing is pinned and nothing needs to lift it explicitly.
func TestCorruptReloadRecoversWhenReadableAgain(t *testing.T) {
	tmp := t.TempDir()
	licFile := filepath.Join(tmp, "license.polar")
	pem := []byte("-----BEGIN LICENSE FILE-----\ntest\n-----END LICENSE FILE-----\n")
	if err := os.WriteFile(licFile, pem, 0644); err != nil {
		t.Fatal(err)
	}

	mock := &mockProvider{result: nil, err: errors.New("corrupt license data")}
	mgr := NewLicenseManager(licFile, ModeStandalone, EncryptionConfig{}, nil)
	mgr.SetProvider(mock)
	_ = mgr.Load()
	if mgr.State() != StateInvalid {
		t.Fatalf("precondition: state = %q, want %q", mgr.State(), StateInvalid)
	}

	mock.err = nil
	mock.result = activeLicense()

	if err := mgr.Reload(); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if got := mgr.State(); got != StateActive {
		t.Errorf("state = %q, want %q — a readable file must restore the license", got, StateActive)
	}
	if got := mgr.StatusMessage(); got != "" {
		t.Errorf("StatusMessage = %q, want empty — our own explanation must die with the state it explained", got)
	}
}

func TestReloadUpdatesState(t *testing.T) {
	tmp := t.TempDir()
	licFile := filepath.Join(tmp, "license.polar")

	// Start with no file
	mgr := NewLicenseManager(licFile, ModeStandalone, EncryptionConfig{}, nil)
	mgr.SetProvider(&mockProvider{result: activeLicense()})
	mgr.Load()
	if mgr.State() != StateNoLicense {
		t.Fatalf("initial state = %q, want NoLicense", mgr.State())
	}

	// Write a license file → reload parses it via the provider.
	if err := os.WriteFile(licFile, []byte("-----BEGIN LICENSE FILE-----\ntest\n-----END LICENSE FILE-----\n"), 0644); err != nil {
		t.Fatal(err)
	}

	if err := mgr.Reload(); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if mgr.State() != StateActive {
		t.Errorf("state after reload = %q, want %q", mgr.State(), StateActive)
	}
}

func TestIsActive(t *testing.T) {
	mgr := newTestManager(t)

	// Before load — not active
	if mgr.IsActive() {
		t.Error("IsActive() = true before Load")
	}

	// After load — active
	mgr.Load()
	if !mgr.IsActive() {
		t.Error("IsActive() = false after successful Load")
	}
}

func TestPlan(t *testing.T) {
	mgr := newTestManager(t)

	if mgr.Plan() != PlanNone {
		t.Errorf("Plan before Load = %q, want %q", mgr.Plan(), PlanNone)
	}

	mgr.Load()
	if mgr.Plan() != PlanServerStd {
		t.Errorf("Plan after Load = %q, want %q", mgr.Plan(), PlanServerStd)
	}
}

func TestIsActiveExpiredWithGrace(t *testing.T) {
	mgr := newTestManager(t)
	mgr.Load()

	// Simulate StateExpired (grace period active)
	mgr.mu.Lock()
	mgr.state = StateExpired
	mgr.mu.Unlock()

	if !mgr.IsActive() {
		t.Error("IsActive() = false when StateExpired, want true (grace period)")
	}
}

func TestGraceDaysRemaining(t *testing.T) {
	mgr := newTestManager(t)
	mgr.Load()

	// Active state -> 0 grace days
	if days := mgr.GraceDaysRemaining(); days != 0 {
		t.Errorf("GraceDaysRemaining() = %d for Active, want 0", days)
	}

	// Simulate StateExpired with valid data
	mgr.mu.Lock()
	mgr.state = StateExpired
	mgr.mu.Unlock()

	days := mgr.GraceDaysRemaining()
	if days <= 0 {
		t.Errorf("GraceDaysRemaining() = %d for Expired, want > 0", days)
	}
}

func TestDataNilWhenNoLicense(t *testing.T) {
	mgr := newTestManager(t)
	if mgr.Data() != nil {
		t.Error("Data() should be nil before Load")
	}
}

func TestConcurrentAccess(t *testing.T) {
	mgr := newTestManager(t)
	mgr.Load()

	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = mgr.State()
			_ = mgr.Data()
			_ = mgr.IsActive()
			_ = mgr.Plan()
		}()
	}
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			mgr.Reload()
		}()
	}
	wg.Wait()
}

// --- Callback tests ---

func TestOnStateChangeNotified(t *testing.T) {
	mgr := newTestManager(t)

	var gotOld, gotNew LicenseState
	mgr.OnStateChange(func(old, new LicenseState) {
		gotOld = old
		gotNew = new
	})

	mgr.Load()

	if gotOld != StateNoLicense {
		t.Errorf("callback old = %q, want %q", gotOld, StateNoLicense)
	}
	if gotNew != StateActive {
		t.Errorf("callback new = %q, want %q", gotNew, StateActive)
	}
}

func TestOnStateChangeNotFired(t *testing.T) {
	mgr := newTestManager(t)
	mgr.Load()

	fired := false
	mgr.OnStateChange(func(old, new LicenseState) {
		fired = true
	})

	// Reload same file -> same state -> should NOT fire
	mgr.Reload()
	if fired {
		t.Error("callback fired on same state transition")
	}
}

func TestMultipleCallbacks(t *testing.T) {
	mgr := newTestManager(t)

	var count int32
	mgr.OnStateChange(func(_, _ LicenseState) { atomic.AddInt32(&count, 1) })
	mgr.OnStateChange(func(_, _ LicenseState) { atomic.AddInt32(&count, 1) })

	mgr.Load()

	if atomic.LoadInt32(&count) != 2 {
		t.Errorf("callback count = %d, want 2", atomic.LoadInt32(&count))
	}
}

func TestCallbackOutsideLock(t *testing.T) {
	mgr := newTestManager(t)

	mgr.OnStateChange(func(_, _ LicenseState) {
		// This calls State() which acquires RLock.
		// If callback were inside Lock, this would deadlock.
		_ = mgr.State()
	})

	// Should not deadlock
	mgr.Load()
}

func TestCallbackDuringConcurrentLoad(t *testing.T) {
	mgr := newTestManager(t)

	var count int32
	mgr.OnStateChange(func(_, _ LicenseState) {
		atomic.AddInt32(&count, 1)
	})

	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			mgr.Load()
		}()
	}
	wg.Wait()
	// At least one callback should have fired (NoLicense -> Active)
	if atomic.LoadInt32(&count) == 0 {
		t.Error("no callbacks fired during concurrent Load")
	}
}

// --- RecomputeState tests ---
//
// Sub-tests under one TestRecomputeState umbrella: the transition past the end, the
// no-expiry and no-license edge cases, and concurrent-safety under -race. Scenarios without a
// fixture in testdata/ set the manager's fields directly.
func TestRecomputeState(t *testing.T) {
	t.Run("active_to_expired", func(t *testing.T) {
		mgr := newTestManager(t)
		if err := mgr.Load(); err != nil {
			t.Fatalf("Load: %v", err)
		}
		if mgr.State() != StateActive {
			t.Fatalf("baseline state = %q, want StateActive", mgr.State())
		}

		var fired atomic.Int32
		mgr.OnStateChange(func(_, _ LicenseState) { fired.Add(1) })

		// Force time to 2099 — well past expiry+grace → StateInvalid.
		farFuture := time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)
		mgr.RecomputeState(farFuture)

		if fired.Load() != 1 {
			t.Errorf("callback fired %d times, want 1", fired.Load())
		}
		// After 2099 the fixture is past endedGrace → StateInvalid.
		if mgr.State() != StateInvalid {
			t.Errorf("state = %q, want StateInvalid (far past grace)", mgr.State())
		}

		// Second call at same time: no-op (updateState callback-idempotent).
		mgr.RecomputeState(farFuture)
		if fired.Load() != 1 {
			t.Errorf("second call fired callback again (count=%d, want 1)", fired.Load())
		}
	})

	t.Run("no_expiry_no_transition", func(t *testing.T) {
		// Subscription-based license (zero Expiry) → computeState returns
		// StateActive regardless of now. RecomputeState must NOT fire any
		// callback on top of the pre-set StateActive.
		mgr := newTestManager(t)
		var fired atomic.Int32
		mgr.OnStateChange(func(_, _ LicenseState) { fired.Add(1) })

		mgr.mu.Lock()
		mgr.current = &LicenseData{
			Provider: ProviderPlatform,
			Plan:     PlanServerStd,
			// Expiry zero-value → "no expiry set" branch in computeState.
		}
		mgr.state = StateActive
		mgr.mu.Unlock()

		farFuture := time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)
		mgr.RecomputeState(farFuture)

		if fired.Load() != 0 {
			t.Errorf("callback fired %d times, want 0 (no transition)", fired.Load())
		}
		if got := mgr.State(); got != StateActive {
			t.Errorf("state = %q, want StateActive (unchanged)", got)
		}
	})

	t.Run("no_license_no_transition", func(t *testing.T) {
		// Fresh manager (no Load) → m.current == nil → early-return.
		// Must NOT panic (computeState would deref data.Provider on nil) and
		// must NOT fire any callback.
		mgr := newTestManager(t)
		var fired atomic.Int32
		mgr.OnStateChange(func(_, _ LicenseState) { fired.Add(1) })

		// Pre-condition: nil data, StateNoLicense (constructor default).
		if mgr.Data() != nil {
			t.Fatalf("baseline Data() = %v, want nil", mgr.Data())
		}
		if mgr.State() != StateNoLicense {
			t.Fatalf("baseline state = %q, want StateNoLicense", mgr.State())
		}

		// This MUST NOT panic — the nil-data guard in RecomputeState is the
		// reason. Without it, computeState would deref data.Provider.
		mgr.RecomputeState(time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC))

		if fired.Load() != 0 {
			t.Errorf("callback fired %d times, want 0 (no license)", fired.Load())
		}
		if got := mgr.State(); got != StateNoLicense {
			t.Errorf("state = %q, want StateNoLicense", got)
		}
	})

	t.Run("concurrent_safety", func(t *testing.T) {
		// Direct-mutate a stable license already in the expired window,
		// then hammer RecomputeState from 10 goroutines × 100 calls. Despite
		// the contention, exactly ONE callback should fire (updateState
		// short-circuits oldState==newState). go test -race covers the
		// data-race side; this asserts the de-dup semantics.
		mgr := newTestManager(t)
		var fired atomic.Int32
		mgr.OnStateChange(func(_, _ LicenseState) { fired.Add(1) })

		now := time.Now()
		mgr.mu.Lock()
		mgr.current = &LicenseData{
			Provider: ProviderPlatform,
			Plan:     PlanServerStd,
			// Expiry in the recent past — first RecomputeState transitions
			// StateActive → StateExpired (inside endedGrace).
			Created: now.Add(-30 * 24 * time.Hour),
			Expiry:  now.Add(-1 * time.Hour),
		}
		mgr.state = StateActive
		mgr.mu.Unlock()

		farPast := now // anything ≥ Expiry forces transition
		var wg sync.WaitGroup
		for i := 0; i < 10; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for j := 0; j < 100; j++ {
					mgr.RecomputeState(farPast)
				}
			}()
		}
		wg.Wait()

		if got := fired.Load(); got != 1 {
			t.Errorf("callback fired %d times, want 1 (concurrent de-dup)", got)
		}
		// 1h past the end is well inside the 14 days (endedGrace) → StateExpired.
		if got := mgr.State(); got != StateExpired {
			t.Errorf("state = %q, want StateExpired (within grace)", got)
		}
	})
}

// --- Plan compatibility tests ---

func TestLoadIncompatiblePlan(t *testing.T) {
	tmp := t.TempDir()
	licPath := filepath.Join(tmp, "license.polar")
	if err := os.WriteFile(licPath, []byte("-----BEGIN LICENSE FILE-----\ntest\n-----END LICENSE FILE-----\n"), 0600); err != nil {
		t.Fatal(err)
	}

	unknown := activeLicense()
	unknown.Plan = Plan("another")
	mgr := NewLicenseManager(licPath, ModeStandalone, EncryptionConfig{}, nil)
	mgr.SetProvider(&mockProvider{result: unknown})
	err := mgr.Load()
	if err != nil {
		t.Fatalf("Load should not return error for incompatible plan, got: %v", err)
	}
	if mgr.State() != StateNoLicense {
		t.Errorf("state = %q, want %q (incompatible plan rejected)", mgr.State(), StateNoLicense)
	}
	if mgr.Data() != nil {
		t.Error("Data() should be nil when plan is incompatible")
	}
	if mgr.Plan() != PlanNone {
		t.Errorf("Plan() = %q, want %q", mgr.Plan(), PlanNone)
	}
}

// --- Provider delegation tests ---

// mockProvider implements LicenseParser for testing provider delegation.
type mockProvider struct {
	// atomic.Bool: newTestManager installs a single shared mockProvider and some
	// tests drive concurrent Load/Reload, so Parse writes must be race-safe.
	parseCalled atomic.Bool
	result      *LicenseData
	err         error
}

// Parse returns the canned result. A canned license with TTL 0 and no HWID is an
// air-gapped one issued for the test machine: it gets testHWID (on a copy, so the shared
// fixture is never mutated), which the HWID check requires in standalone mode.
// Tests about the HWID check itself drive validateAndApply directly (identity_test.go).
func (m *mockProvider) Parse(_ []byte) (*LicenseData, error) {
	m.parseCalled.Store(true)
	if m.result != nil && m.result.TTL == 0 && m.result.HWID == "" {
		bound := *m.result
		bound.HWID = testHWID
		return &bound, m.err
	}
	return m.result, m.err
}

func TestSetProviderDelegatesParse(t *testing.T) {
	dir := t.TempDir()

	// Write some PEM data (content doesn't matter, mock will handle parsing)
	licPath := filepath.Join(dir, "license.lic")
	pemData := []byte("-----BEGIN LICENSE FILE-----\ntest\n-----END LICENSE FILE-----\n")
	if err := os.WriteFile(licPath, pemData, 0600); err != nil {
		t.Fatal(err)
	}

	mock := &mockProvider{
		result: &LicenseData{
			ID:       "mock-id",
			Plan:     PlanServerStd,
			Provider: ProviderPlatform,
			Created:  time.Now().Add(-24 * time.Hour),
			Expiry:   time.Now().Add(365 * 24 * time.Hour),
		},
	}

	mgr := NewLicenseManager(licPath, ModeStandalone, EncryptionConfig{}, nil)
	mgr.SetProvider(mock)

	if err := mgr.Load(); err != nil {
		t.Fatalf("Load: %v", err)
	}

	if !mock.parseCalled.Load() {
		t.Error("provider.Parse() was not called")
	}
	if mgr.State() != StateActive {
		t.Errorf("state = %q, want %q", mgr.State(), StateActive)
	}
	if mgr.Provider() != ProviderPlatform {
		t.Errorf("Provider() = %q, want %q", mgr.Provider(), ProviderPlatform)
	}
}

func TestProviderReturnsEmptyBeforeLoad(t *testing.T) {
	mgr := newTestManager(t)
	if mgr.Provider() != "" {
		t.Errorf("Provider() = %q, want empty before Load", mgr.Provider())
	}
}

func TestPlanCompatibility_ServerPlans(t *testing.T) {
	dir := t.TempDir()

	licPath := filepath.Join(dir, "license.polar")
	pemData := []byte("-----BEGIN LICENSE FILE-----\ntest\n-----END LICENSE FILE-----\n")
	if err := os.WriteFile(licPath, pemData, 0600); err != nil {
		t.Fatal(err)
	}

	mock := &mockProvider{
		result: &LicenseData{
			ID:       "polar-1",
			Plan:     PlanServerStd,
			Provider: ProviderPlatform,
			Created:  time.Now().Add(-24 * time.Hour),
			Expiry:   time.Now().Add(365 * 24 * time.Hour),
		},
	}

	// Standalone mode should accept ServerStd
	mgr := NewLicenseManager(licPath, ModeStandalone, EncryptionConfig{}, nil)
	mgr.SetProvider(mock)
	if err := mgr.Load(); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if mgr.State() != StateActive {
		t.Errorf("state = %q, want %q for ServerStd standalone", mgr.State(), StateActive)
	}
}

// --- Additional coverage tests ---

// TestSetFilePath_PointsToNewFile tests that SetFilePath changes the file path
// and triggers a reload from the new location.
func TestSetFilePath_PointsToNewFile(t *testing.T) {
	dir := t.TempDir()

	// Start with no file
	mgr := NewLicenseManager(filepath.Join(dir, "nonexistent.polar"), ModeStandalone, EncryptionConfig{}, nil)
	mgr.SetProvider(&mockProvider{result: activeLicense()})
	_ = mgr.Load()
	if mgr.State() != StateNoLicense {
		t.Fatalf("initial state = %q, want NoLicense", mgr.State())
	}

	// Point at a real license file
	newPath := filepath.Join(dir, "new-license.polar")
	if err := os.WriteFile(newPath, []byte("-----BEGIN LICENSE FILE-----\ntest\n-----END LICENSE FILE-----\n"), 0644); err != nil {
		t.Fatal(err)
	}

	// SetFilePath should change path and reload
	if err := mgr.SetFilePath(newPath); err != nil {
		t.Fatalf("SetFilePath: %v", err)
	}

	if mgr.FilePath() != newPath {
		t.Errorf("FilePath() = %q, want %q", mgr.FilePath(), newPath)
	}
	if mgr.State() != StateActive {
		t.Errorf("state after SetFilePath = %q, want Active", mgr.State())
	}
}

// TestSetFilePath_MissingFile tests that SetFilePath to a missing file sets StateNoLicense.
func TestSetFilePath_MissingFile(t *testing.T) {
	dir := t.TempDir()
	licPath := filepath.Join(dir, "license.polar")
	if err := os.WriteFile(licPath, []byte("-----BEGIN LICENSE FILE-----\ntest\n-----END LICENSE FILE-----\n"), 0600); err != nil {
		t.Fatal(err)
	}
	mgr := NewLicenseManager(licPath, ModeStandalone, EncryptionConfig{}, nil)
	mgr.SetProvider(&mockProvider{result: activeLicense()})
	_ = mgr.Load()
	if mgr.State() != StateActive {
		t.Fatalf("initial state = %q, want Active", mgr.State())
	}

	err := mgr.SetFilePath("/nonexistent/path/license.lic")
	if err != nil {
		t.Fatalf("SetFilePath should not error for missing file: %v", err)
	}
	// Missing file = StateNoLicense since it returns os.ErrNotExist which clears state
	if mgr.State() != StateNoLicense {
		t.Errorf("state = %q, want NoLicense (missing file)", mgr.State())
	}
}

// TestGraceDaysRemaining_NilData tests that GraceDaysRemaining returns 0
// when data is nil (even if state is somehow Expired).
func TestGraceDaysRemaining_NilData(t *testing.T) {
	mgr := NewLicenseManager("/nonexistent", ModeStandalone, EncryptionConfig{}, nil)

	// Force StateExpired with nil data
	mgr.mu.Lock()
	mgr.state = StateExpired
	mgr.current = nil
	mgr.mu.Unlock()

	if days := mgr.GraceDaysRemaining(); days != 0 {
		t.Errorf("GraceDaysRemaining() = %d, want 0 (nil data)", days)
	}
}

// TestFilePath tests the FilePath getter.
func TestFilePath(t *testing.T) {
	mgr := NewLicenseManager("/some/path/license.lic", ModeStandalone, EncryptionConfig{}, nil)

	if mgr.FilePath() != "/some/path/license.lic" {
		t.Errorf("FilePath() = %q, want /some/path/license.lic", mgr.FilePath())
	}
}
