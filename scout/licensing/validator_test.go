// validator_test.go tests LicenseValidator: periodic online validation loop,
// air-gapped skip, offline grace enforcement, PEM update handling, graceful shutdown.
// Uses test doubles for provider and temp files for storage.
package licensing

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8sruntime "k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"vortilis.com/vorpilot/internal/enterprise/fingerprint"
)

// mockOnlineProvider implements OnlineLicenseProvider for testing validator.
type mockOnlineProvider struct {
	validateCalled int32
	validatePEM    []byte
	validateNonce  string
	validateErr    error
	activatePEM    []byte
	activateErr    error
	// lastPrev records the previous-scheme vector the validator threaded through,
	// so tests can assert the bridge is wired rather than silently dropped.
	lastPrev *fingerprint.Vector
}

func (m *mockOnlineProvider) Parse(_ []byte) (*LicenseData, error) {
	return nil, fmt.Errorf("not implemented in mock")
}

func (m *mockOnlineProvider) Activate(_ context.Context, _ string, _ fingerprint.Vector, _ *fingerprint.Vector) (PlatformResult, error) {
	return PlatformResult{PEM: m.activatePEM}, m.activateErr
}

// validateNonce is what the mock claims its answer was minted for: a certificate is taken
// only with the nonce of the request it answers.
func (m *mockOnlineProvider) Validate(_ context.Context, _ string, _ fingerprint.Vector, prev *fingerprint.Vector) (PlatformResult, error) {
	atomic.AddInt32(&m.validateCalled, 1)
	m.lastPrev = prev
	return PlatformResult{PEM: m.validatePEM, Nonce: m.validateNonce}, m.validateErr
}

func (m *mockOnlineProvider) FreeKey(context.Context, fingerprint.Vector, string) (PlatformResult, error) {
	return PlatformResult{}, nil
}

func (m *mockOnlineProvider) Deactivate(_ context.Context, _ string, _ fingerprint.Vector, _ *fingerprint.Vector) error {
	return nil
}

func (m *mockOnlineProvider) getValidateCalled() int {
	return int(atomic.LoadInt32(&m.validateCalled))
}

// newTestValidator creates a validator with test doubles.
func newTestValidator(t *testing.T, data *LicenseData, provider *mockOnlineProvider, graceDays int) (*LicenseValidator, *FileStorage) {
	t.Helper()

	dir := t.TempDir()
	filePath := filepath.Join(dir, "license.polar")
	storage := NewFileStorage(filePath, EncryptionConfig{}, nil)

	mgr := newManagerWithFP("/nonexistent", ModeStandalone)
	// A parser is no longer optional on the success path: the validator verifies the
	// certificate the platform returned BEFORE dropping a verdict or moving the grace
	// anchor, and verification needs the public key. Without one here every success would
	// (correctly) degrade to "could not be trusted".
	mgr.SetProvider(&mockProvider{result: data})
	// Inject data directly
	mgr.mu.Lock()
	mgr.current = data
	if data != nil {
		mgr.state = StateActive
	}
	mgr.mu.Unlock()

	cfg := ValidatorConfig{
		ValidationInterval: 1 * time.Hour, // short for testing
		OfflineGraceDays:   graceDays,
	}

	v := NewLicenseValidator(mgr, provider, storage, nil, cfg, nil)
	return v, storage
}

// The platform's refusal ends the license at once, and its wording reaches the user:
// a background revalidation has no other channel to them.
func TestValidator_VerdictEndsTheLicenseWithItsMessage(t *testing.T) {
	for _, perm := range []*PermanentError{
		{StatusCode: 404, Code: codeInvalidKey, Message: "License is not active"},
		// The key is valid, but no longer this hub's.
		{StatusCode: 403, Code: codeMachineMismatch, Message: "This license is in use on another hub."},
	} {
		data := &LicenseData{TTL: 3600, LicenseKey: "polar-key", Provider: ProviderPlatform, Expiry: time.Now().Add(time.Hour)}
		v, _ := newTestValidator(t, data, &mockOnlineProvider{validateErr: perm}, 7)
		v.performValidation(context.Background())

		if got := v.manager.State(); got != StateInvalid {
			t.Errorf("%s: state = %q, want %q", perm.Code, got, StateInvalid)
		}
		if got := v.manager.StatusMessage(); got != perm.Message {
			t.Errorf("%s: StatusMessage() = %q, want the platform wording %q", perm.Code, got, perm.Message)
		}
	}
}

// A 4xx without one of the platform's own refusal codes is somebody else's answer — a
// corporate proxy, a captive portal — or a request the platform could not read. The license
// lives on until the offline grace ends it.
func TestValidator_ForeignRefusalIsNotAVerdict(t *testing.T) {
	for _, perm := range []*PermanentError{
		{StatusCode: 403, Message: "license-platform API error (403): <html>Access denied</html>"},
		{StatusCode: 404, Message: "license-platform API error (404): not found"},
		{StatusCode: 400, Code: "unsupported_fp_version", Message: "unsupported"},
	} {
		confirmed := &LicenseData{TTL: 3600, LicenseKey: "k", Provider: ProviderPlatform,
			Expiry: time.Now().Add(time.Hour), IssuedAt: time.Now().Add(-6 * 24 * time.Hour)}
		v, _ := newTestValidator(t, confirmed, &mockOnlineProvider{validateErr: perm}, 7)
		v.performValidation(context.Background())
		if got := v.manager.State(); got != StateActive || v.manager.PlatformRefused() {
			t.Errorf("%d %q inside the grace: state = %q, refused = %v; want active, not refused",
				perm.StatusCode, perm.Code, got, v.manager.PlatformRefused())
		}

		stale := *confirmed
		stale.IssuedAt = time.Now().Add(-8 * 24 * time.Hour)
		v, _ = newTestValidator(t, &stale, &mockOnlineProvider{validateErr: perm}, 7)
		v.performValidation(context.Background())
		if got := v.manager.State(); got != StateInvalid {
			t.Errorf("%d %q past the grace: state = %q, want %q", perm.StatusCode, perm.Code, got, StateInvalid)
		}
	}
}

// A transient failure is not a verdict — the platform said nothing, so nothing must
// be attributed to it.
func TestValidator_TransientErrorLeavesNoMessage(t *testing.T) {
	data := &LicenseData{TTL: 3600, LicenseKey: "polar-key", Provider: ProviderPlatform, Expiry: time.Now().Add(time.Hour), IssuedAt: time.Now()}

	v, _ := newTestValidator(t, data, &mockOnlineProvider{validateErr: errors.New("connection refused")}, 7)
	v.performValidation(context.Background())

	if got := v.manager.StatusMessage(); got != "" {
		t.Errorf("StatusMessage() = %q after a network failure, want empty", got)
	}
}

// Success is the one event that proves an earlier verdict has stopped being true —
// the device was accepted, so whatever refused it before no longer applies.
func TestValidator_SuccessfulValidationClearsMessage(t *testing.T) {
	data := &LicenseData{TTL: 3600, LicenseKey: "polar-key", Provider: ProviderPlatform, Expiry: time.Now().Add(time.Hour)}
	provider := &mockOnlineProvider{validateErr: &PermanentError{StatusCode: 403, Code: codeMachineMismatch, Message: "not activated"}}

	v, _ := newTestValidator(t, data, provider, 7)
	v.performValidation(context.Background())
	if v.manager.StatusMessage() == "" {
		t.Fatal("precondition failed: the rejection did not set a message")
	}

	// The cause is gone; the next round-trip succeeds. A success always carries a fresh
	// certificate (licenseOrDrift makes an empty one a transient error), and it must:
	// verifying it is what earns the right to clear the verdict.
	provider.validateErr = nil
	provider.validatePEM = []byte("-----BEGIN LICENSE FILE-----\nfresh\n-----END LICENSE FILE-----\n")
	v.performValidation(context.Background())

	if got := v.manager.StatusMessage(); got != "" {
		t.Errorf("StatusMessage() = %q after a successful validation, want empty", got)
	}
}

func TestValidator_AirgappedSkip(t *testing.T) {
	data := &LicenseData{TTL: 0, LicenseKey: "key", HWID: "hw"} // air-gapped
	provider := &mockOnlineProvider{}

	v, _ := newTestValidator(t, data, provider, 7)
	v.checkAndValidate(context.Background())

	if provider.getValidateCalled() != 0 {
		t.Error("air-gapped: provider.Validate should not be called")
	}
}

func TestValidator_NoLicenseLoaded(t *testing.T) {
	provider := &mockOnlineProvider{}
	v, _ := newTestValidator(t, nil, provider, 7)
	v.checkAndValidate(context.Background())

	if provider.getValidateCalled() != 0 {
		t.Error("no license: provider.Validate should not be called")
	}
}

func TestValidator_NotDueYet(t *testing.T) {
	data := &LicenseData{TTL: 3600, LicenseKey: "key", HWID: "hw", IssuedAt: time.Now()}
	provider := &mockOnlineProvider{}
	v, _ := newTestValidator(t, data, provider, 7)
	confirmedAgo(v.manager, "key", 0) // the platform's last yes here is the debounce clock

	v.checkAndValidate(context.Background())

	if provider.getValidateCalled() != 0 {
		t.Error("not due: provider.Validate should not be called")
	}
}

// A 200 carrying no certificate must NOT count as a confirmation.
//
// Every online path returns through licenseOrDrift, and "200 OK without a license" is schema
// drift, i.e. a transient error. Acting on it here would mean the offline-grace clock could
// be reset by an answer that proved nothing.
func TestValidator_EmptyCertificateDoesNotMoveTheGraceAnchor(t *testing.T) {
	anchor := time.Now().Add(-48 * time.Hour).Truncate(time.Second)
	data := &LicenseData{TTL: 3600, LicenseKey: "key", HWID: "hw", IssuedAt: anchor}
	provider := &mockOnlineProvider{} // nil PEM, nil error
	v, _ := newTestValidator(t, data, provider, 7)

	v.checkAndValidate(context.Background())

	if provider.getValidateCalled() != 1 {
		t.Errorf("due: provider.Validate called %d times, want 1", provider.getValidateCalled())
	}

	// The anchor is the certificate the manager holds. Nothing replaced it, so it must
	// still be the two-day-old one.
	if got := v.manager.Data().IssuedAt; !got.Equal(anchor) {
		t.Errorf("anchor = %v, want it left at %v — an answer with no certificate confirmed "+
			"nothing and must not reset the grace clock", got, anchor)
	}
}

// A 200 carrying a certificate that does not verify: the signature is checked before the
// verdict is cleared and before the anchor moves.
func TestValidator_UnverifiableCertificateNeitherClearsNorConfirms(t *testing.T) {
	const refusal = "This license is in use on another hub."

	anchor := time.Now().Add(-48 * time.Hour).Truncate(time.Second)
	data := &LicenseData{TTL: 3600, LicenseKey: "key", HWID: "hw", IssuedAt: anchor}
	provider := &mockOnlineProvider{validatePEM: []byte("-----BEGIN LICENSE FILE-----\nnot mine\n-----END LICENSE FILE-----\n")}
	v, _ := newTestValidator(t, data, provider, 7)

	// The parser rejects it — the certificate is not one we signed.
	v.manager.SetProvider(&mockProvider{err: fmt.Errorf("Ed25519 signature verification failed")})
	v.manager.ForceStateWithMessage(data, StateInvalid, refusal)

	v.performValidation(context.Background())

	if got := v.manager.StatusMessage(); got != refusal {
		t.Errorf("StatusMessage = %q — an unverifiable answer lifted the platform's refusal, want %q", got, refusal)
	}
	if got := v.manager.State(); got != StateInvalid {
		t.Errorf("State = %q, want %q", got, StateInvalid)
	}
	if got := v.manager.Data().IssuedAt; !got.Equal(anchor) {
		t.Errorf("anchor = %v, want it left at %v — an unverifiable answer must not reset "+
			"the grace clock", got, anchor)
	}
}

// What the signature check cannot tell: a certificate that DOES verify, just not an answer
// to this call. The nonce tells.
func TestValidator_ReplayedCertificateNeitherClearsNorConfirms(t *testing.T) {
	const refusal = "This license is in use on another hub."

	anchor := time.Now().Add(-48 * time.Hour).Truncate(time.Second)
	data := &LicenseData{TTL: 3600, LicenseKey: "key", HWID: "hw", IssuedAt: anchor}

	// The platform's answer carries a nonce from some OTHER request — what a recording is.
	replayed := &LicenseData{
		TTL: 3600, LicenseKey: "key", HWID: "hw",
		IssuedAt: time.Now(), Nonce: "nonce-of-a-call-long-closed",
	}
	provider := &mockOnlineProvider{
		validatePEM:   []byte("-----BEGIN LICENSE FILE-----\ngenuine but stale\n-----END LICENSE FILE-----\n"),
		validateNonce: "nonce-of-this-call",
	}
	v, storage := newTestValidator(t, data, provider, 7)

	// It parses and verifies cleanly: this is the point of the test.
	v.manager.SetProvider(&mockProvider{result: replayed})
	v.manager.ForceStateWithMessage(data, StateInvalid, refusal)

	v.performValidation(context.Background())

	if got := v.manager.StatusMessage(); got != refusal {
		t.Errorf("StatusMessage = %q — a replayed certificate lifted the platform's refusal, want %q",
			got, refusal)
	}
	if got := v.manager.Data().IssuedAt; !got.Equal(anchor) {
		t.Errorf("anchor = %v, want it left at %v — a replay must not reset the grace clock",
			got, anchor)
	}
	if _, err := os.Stat(storage.filePath); !os.IsNotExist(err) {
		t.Errorf("a replayed certificate was written to disk (stat err = %v)", err)
	}
	// The confirmed anchor directly, not IsConfirmedCertificate: this fixture points the
	// manager at /nonexistent while storage writes to a temp dir, so the read-back half of
	// that predicate can never fire here and asserting on it would pass vacuously.
	if !confirmedAnchor(v.manager).IsZero() {
		t.Error("a replayed certificate was recorded as one we fetched")
	}
}

// confirmedAnchor reads the manager's record of the last certificate the platform handed
// us, for tests that need to distinguish "we accepted this answer" from "we could not read
// it back afterwards".
func confirmedAnchor(m *LicenseManager) time.Time {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.lastConfirmedAnchor
}

// The nonce is REQUIRED on an online path: the platform always stamps it. A certificate
// without one is a transient failure, not a verdict, so the offline grace runs, and
// FreshnessFailure says in the log what was wrong.
func TestValidator_OnlineCertificateWithoutNonceIsRejected(t *testing.T) {
	data := &LicenseData{TTL: 3600, LicenseKey: "key", HWID: "hw", IssuedAt: time.Now().Add(-48 * time.Hour)}
	noNonce := &LicenseData{TTL: 3600, LicenseKey: "key", HWID: "hw", IssuedAt: time.Now()}
	provider := &mockOnlineProvider{
		validatePEM:   []byte("-----BEGIN LICENSE FILE-----\nno nonce\n-----END LICENSE FILE-----\n"),
		validateNonce: "nonce-of-this-call",
	}
	v, storage := newTestValidator(t, data, provider, 7)
	v.manager.SetProvider(&mockProvider{result: noNonce})

	v.performValidation(context.Background())

	if _, err := os.Stat(storage.filePath); !os.IsNotExist(err) {
		t.Errorf("an online certificate with no nonce was written to disk (stat err = %v)", err)
	}
	if !confirmedAnchor(v.manager).IsZero() {
		t.Error("an online certificate with no nonce was recorded as one we fetched")
	}
}

// Air-gapped licenses have no online path and answer no request, so the requirement cannot
// apply to them. They never reach performValidation (it returns on TTL == 0), but the
// exemption lives in the predicate rather than resting on that: a rule enforced only by
// every caller remembering it is a rule with a hole waiting for the next caller.
func TestValidator_AirgappedCertificateIsExemptFromFreshness(t *testing.T) {
	airGapped := &LicenseData{TTL: 0, LicenseKey: "key", HWID: "hw", IssuedAt: time.Now()}
	result := PlatformResult{Nonce: "nonce-of-this-call"}

	if !result.Answers(airGapped) {
		t.Error("an air-gapped certificate was judged by a freshness rule it can never satisfy")
	}
}

func TestValidator_ValidationDue_Success_WithPEM(t *testing.T) {
	// Anchor two days old → past the 1h interval, so a check is due.
	data := &LicenseData{TTL: 3600, LicenseKey: "key", HWID: "hw", IssuedAt: time.Now().Add(-48 * time.Hour)}
	pemData := []byte("-----BEGIN LICENSE FILE-----\nupdated\n-----END LICENSE FILE-----\n")
	provider := &mockOnlineProvider{validatePEM: pemData}
	v, storage := newTestValidator(t, data, provider, 7)

	v.checkAndValidate(context.Background())

	if provider.getValidateCalled() != 1 {
		t.Errorf("provider.Validate called %d times, want 1", provider.getValidateCalled())
	}

	// Verify PEM was saved
	saved, err := os.ReadFile(storage.filePath)
	if err != nil {
		t.Fatalf("read saved PEM: %v", err)
	}
	if string(saved) != string(pemData) {
		t.Errorf("saved PEM = %q, want %q", saved, pemData)
	}
}

func TestValidator_ValidationFailure_WithinGrace(t *testing.T) {
	// Confirmed 2 days ago, within the 7-day grace.
	data := &LicenseData{TTL: 3600, LicenseKey: "key", HWID: "hw", IssuedAt: time.Now().Add(-2 * 24 * time.Hour)}
	provider := &mockOnlineProvider{validateErr: fmt.Errorf("network error")}
	v, _ := newTestValidator(t, data, provider, 7)

	v.checkAndValidate(context.Background())

	// State should NOT be changed to invalid (within grace)
	if v.manager.State() != StateActive {
		t.Errorf("state = %q, want %q (within grace)", v.manager.State(), StateActive)
	}
}

func TestValidator_ValidationFailure_GraceExceeded(t *testing.T) {
	// Last confirmed 10 days ago, against a 7-day grace.
	data := &LicenseData{TTL: 3600, LicenseKey: "key", HWID: "hw", IssuedAt: time.Now().Add(-10 * 24 * time.Hour)}
	provider := &mockOnlineProvider{validateErr: fmt.Errorf("network error")}
	v, _ := newTestValidator(t, data, provider, 7)

	v.checkAndValidate(context.Background())

	if v.manager.State() != StateInvalid {
		t.Errorf("state = %q, want %q (grace exceeded)", v.manager.State(), StateInvalid)
	}
}

func TestValidator_GracefulShutdown(t *testing.T) {
	data := &LicenseData{TTL: 3600, LicenseKey: "key", HWID: "hw"}
	provider := &mockOnlineProvider{}
	v, _ := newTestValidator(t, data, provider, 7)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})

	go func() {
		v.Start(ctx)
		close(done)
	}()

	// Cancel immediately
	cancel()
	v.Stop()

	select {
	case <-done:
		// OK
	case <-time.After(5 * time.Second):
		t.Fatal("validator did not stop within 5 seconds")
	}
}

func TestForceState_PreservesData(t *testing.T) {
	mgr := newManagerWithFP("/nonexistent", ModeStandalone)

	data := &LicenseData{ID: "test", Plan: PlanServerStd, TTL: 3600}
	mgr.mu.Lock()
	mgr.current = data
	mgr.state = StateActive
	mgr.mu.Unlock()

	mgr.ForceState(data, StateInvalid)

	if mgr.State() != StateInvalid {
		t.Errorf("state = %q, want %q", mgr.State(), StateInvalid)
	}
	if mgr.Data() == nil {
		t.Error("data should be preserved")
	}
	if mgr.Data().ID != "test" {
		t.Errorf("data.ID = %q, want %q", mgr.Data().ID, "test")
	}
}

func TestForceState_ClearsData(t *testing.T) {
	mgr := newManagerWithFP("/nonexistent", ModeStandalone)

	mgr.mu.Lock()
	mgr.current = &LicenseData{ID: "test"}
	mgr.state = StateActive
	mgr.mu.Unlock()

	mgr.ForceState(nil, StateNoLicense)

	if mgr.State() != StateNoLicense {
		t.Errorf("state = %q, want %q", mgr.State(), StateNoLicense)
	}
	if mgr.Data() != nil {
		t.Error("data should be nil after ForceState(nil, ...)")
	}
}

func TestForceState_FiresCallback(t *testing.T) {
	mgr := newManagerWithFP("/nonexistent", ModeStandalone)

	mgr.mu.Lock()
	mgr.current = &LicenseData{ID: "test"}
	mgr.state = StateActive
	mgr.mu.Unlock()

	var gotOld, gotNew LicenseState
	mgr.OnStateChange(func(old, new LicenseState) {
		gotOld = old
		gotNew = new
	})

	mgr.ForceState(nil, StateInvalid)

	if gotOld != StateActive {
		t.Errorf("callback old = %q, want %q", gotOld, StateActive)
	}
	if gotNew != StateInvalid {
		t.Errorf("callback new = %q, want %q", gotNew, StateInvalid)
	}
}

// --- Additional coverage tests ---

// TestValidator_FirstValidation_NeverValidated tests the first run, with a license never
// confirmed (LastValidated is zero). Validator should immediately call provider.Validate
// because the zero check skips the "not due yet" branch.
func TestValidator_FirstValidation_NeverValidated(t *testing.T) {
	data := &LicenseData{TTL: 3600, LicenseKey: "key", HWID: "hw"}
	provider := &mockOnlineProvider{} // success, no PEM
	v, _ := newTestValidator(t, data, provider, 7)

	v.checkAndValidate(context.Background())

	if provider.getValidateCalled() != 1 {
		t.Errorf("first validation: provider.Validate called %d times, want 1", provider.getValidateCalled())
	}
}

// TestValidator_TickerLoop verifies that Start runs checkAndValidate on each tick.
// Uses a very short interval to observe at least one tick before cancellation.
func TestValidator_TickerLoop(t *testing.T) {
	data := &LicenseData{TTL: 3600, LicenseKey: "key", HWID: "hw"}
	provider := &mockOnlineProvider{}

	dir := t.TempDir()
	filePath := filepath.Join(dir, "license.polar")
	storage := NewFileStorage(filePath, EncryptionConfig{}, nil)

	mgr := newManagerWithFP("/nonexistent", ModeStandalone)
	mgr.mu.Lock()
	mgr.current = data
	mgr.state = StateActive
	mgr.mu.Unlock()

	cfg := ValidatorConfig{
		ValidationInterval: 50 * time.Millisecond, // very short for test
		OfflineGraceDays:   7,
	}
	v := NewLicenseValidator(mgr, provider, storage, nil, cfg, nil)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		v.Start(ctx)
		close(done)
	}()

	// Wait enough for initial check + at least 2 ticks
	time.Sleep(200 * time.Millisecond)
	cancel()
	v.Stop()

	<-done

	// Initial check + at least 2 ticks = at least 3 calls
	calls := provider.getValidateCalled()
	if calls < 3 {
		t.Errorf("ticker loop: provider.Validate called %d times, want >= 3", calls)
	}
}

// TestValidator_GoroutineCleanup verifies that Start/Stop does not leak goroutines.
func TestValidator_GoroutineCleanup(t *testing.T) {
	data := &LicenseData{TTL: 3600, LicenseKey: "key", HWID: "hw"}
	provider := &mockOnlineProvider{}
	v, _ := newTestValidator(t, data, provider, 7)

	// Snapshot goroutine count before
	runtime.GC()
	before := runtime.NumGoroutine()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		v.Start(ctx)
		close(done)
	}()

	// Let it run briefly
	time.Sleep(20 * time.Millisecond)
	cancel()
	v.Stop()
	<-done

	// Allow goroutines to settle
	runtime.GC()
	time.Sleep(50 * time.Millisecond)
	after := runtime.NumGoroutine()

	// Accept small variance (runtime background goroutines)
	if after > before+2 {
		t.Errorf("goroutine leak: before=%d, after=%d (delta=%d)", before, after, after-before)
	}
}

// TestValidator_ReusableStartStop verifies that Start/Stop can be called multiple
// times (RunWhenLeader pattern: leadership lost -> Stop -> leadership gained -> Start).
// After Stop() returns, the done channel is reinitialized for the next Start() cycle.
func TestValidator_ReusableStartStop(t *testing.T) {
	data := &LicenseData{TTL: 3600, LicenseKey: "key", HWID: "hw"}
	provider := &mockOnlineProvider{}
	v, _ := newTestValidator(t, data, provider, 7)

	for cycle := 0; cycle < 3; cycle++ {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			v.Start(ctx)
			close(done)
		}()

		// Let Start run briefly
		time.Sleep(20 * time.Millisecond)
		cancel()
		v.Stop()

		select {
		case <-done:
			// OK -- Start returned
		case <-time.After(5 * time.Second):
			t.Fatalf("cycle %d: validator did not stop within 5 seconds", cycle)
		}
	}

	// All 3 cycles should have called Validate (once per Start for initial check)
	calls := provider.getValidateCalled()
	if calls < 3 {
		t.Errorf("reusable: provider.Validate called %d times, want >= 3", calls)
	}
}

// TestFormatLastValidated tests the helper function for formatting last validated time.
func TestFormatLastValidated(t *testing.T) {
	tests := []struct {
		name string
		t    time.Time
		want string
	}{
		{"zero value", time.Time{}, "never"},
		{"valid time", time.Date(2026, 1, 15, 10, 30, 0, 0, time.UTC), "2026-01-15T10:30:00Z"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := formatLastValidated(tt.t)
			if got != tt.want {
				t.Errorf("formatLastValidated(%v) = %q, want %q", tt.t, got, tt.want)
			}
		})
	}
}

// A certificate that has never been confirmed does NOT get an open-ended grace window: a
// zero issue time is past the ceiling.
func TestValidator_ZeroAnchorIsNotAnOpenGraceWindow(t *testing.T) {
	data := &LicenseData{TTL: 3600, LicenseKey: "key", HWID: "hw"} // IssuedAt zero
	provider := &mockOnlineProvider{validateErr: fmt.Errorf("offline")}
	v, _ := newTestValidator(t, data, provider, 7)

	v.checkAndValidate(context.Background())

	if got := v.manager.State(); got != StateInvalid {
		t.Errorf("state = %q, want %q — never confirmed is not the same as recently confirmed", got, StateInvalid)
	}
}

// A successful validation persists the refreshed certificate — that write IS the record of
// the success, so there is nothing else to save alongside it.
func TestPerformValidation_PersistsTheCertificate(t *testing.T) {
	data := &LicenseData{TTL: 3600, LicenseKey: "key", HWID: "hw"}
	pem := []byte("-----BEGIN LICENSE FILE-----\nok\n-----END LICENSE FILE-----\n")
	// Success carries a certificate — an empty one is schema drift, not a confirmation.
	provider := &mockOnlineProvider{validatePEM: pem}
	v, storage := newTestValidator(t, data, provider, 7)

	v.performValidation(context.Background())

	saved, err := os.ReadFile(storage.filePath)
	if err != nil {
		t.Fatalf("read saved certificate: %v", err)
	}
	if string(saved) != string(pem) {
		t.Errorf("saved certificate = %q, want %q", saved, pem)
	}
}

// A failed validation must leave the anchor exactly where it was — an attempt is not a
// confirmation.
func TestPerformValidation_FailureLeavesTheAnchorAlone(t *testing.T) {
	anchor := time.Now().Add(-2 * 24 * time.Hour).Truncate(time.Second)
	data := &LicenseData{TTL: 3600, LicenseKey: "key", HWID: "hw", IssuedAt: anchor}
	provider := &mockOnlineProvider{validateErr: fmt.Errorf("network error")}
	v, _ := newTestValidator(t, data, provider, 7)

	v.performValidation(context.Background())

	if got := v.manager.Data().IssuedAt; !got.Equal(anchor) {
		t.Errorf("anchor = %v, want %v — a failed attempt confirmed nothing", got, anchor)
	}
	// Two days is inside the seven-day window, so entitlement survives.
	if v.manager.State() != StateActive {
		t.Errorf("state = %q, want %q (anchor within grace)", v.manager.State(), StateActive)
	}
}

// --- K8s Secret storage ---

// newTestValidatorWithK8s creates a validator with k8sStorage for testing the Secret paths.
func newTestValidatorWithK8s(t *testing.T, data *LicenseData, provider *mockOnlineProvider, graceDays int, cs *fake.Clientset) *LicenseValidator {
	t.Helper()

	dir := t.TempDir()
	filePath := filepath.Join(dir, "license.polar")
	storage := NewFileStorage(filePath, EncryptionConfig{}, nil)

	k8sStorage := NewK8sSecretStorage(cs, "test-ns", nil)

	mgr := newManagerWithFP("/nonexistent", ModeStandalone)
	mgr.mu.Lock()
	mgr.current = data
	if data != nil {
		mgr.state = StateActive
	}
	mgr.mu.Unlock()

	cfg := ValidatorConfig{
		ValidationInterval: 1 * time.Hour,
		OfflineGraceDays:   graceDays,
	}

	return NewLicenseValidator(mgr, provider, storage, k8sStorage, cfg, nil)
}

// In standalone K8s a successful validation must leave the MANAGER holding the fresh
// certificate, not just the Secret.
//
// The success path writes the Secret and relies on the watcher to deliver the change back.
// That was fine while a separate meta file carried the validation timestamp, but the
// certificate is the anchor now: if the manager keeps yesterday's, this replica measures
// grace from yesterday, re-validates on every tick, and eventually trips the offline
// ceiling while perfectly healthy — despite succeeding every time. The K8s watcher is
// purely event-driven with no periodic re-GET, so "the event will arrive" is not a
// guarantee worth resting entitlement on.
func TestPerformValidation_K8s_AdvancesTheAnchorImmediately(t *testing.T) {
	staleAnchor := time.Now().Add(-3 * 24 * time.Hour).Truncate(time.Second)
	freshAnchor := time.Now().Truncate(time.Second)

	cs := fake.NewSimpleClientset(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: secretName, Namespace: "test-ns"},
		Data:       map[string][]byte{secretKeySalt: make([]byte, 32)},
	})

	// server-std: the plan has to be one this standalone manager accepts, or
	// validateAndApply drops it to no-license before the anchor is ever read.
	data := &LicenseData{
		TTL: 3600, LicenseKey: "key", HWID: "hw", IssuedAt: staleAnchor,
		Plan: PlanServerStd, Provider: ProviderPlatform,
	}
	pem := []byte("-----BEGIN LICENSE FILE-----\nrefreshed\n-----END LICENSE FILE-----\n")
	v := newTestValidatorWithK8s(t, data, &mockOnlineProvider{validatePEM: pem}, 7, cs)
	// The parser returns the refreshed certificate the platform "signed" just now.
	v.manager.SetProvider(&mockProvider{result: &LicenseData{
		TTL: 3600, LicenseKey: "key", HWID: "hw", IssuedAt: freshAnchor,
		Plan: PlanServerStd, Provider: ProviderPlatform,
		Expiry: time.Now().Add(365 * 24 * time.Hour),
	}})

	v.performValidation(context.Background())

	loaded := v.manager.Data()
	if loaded == nil {
		t.Fatal("manager holds no certificate after a successful validation")
	}
	if !loaded.IssuedAt.Equal(freshAnchor) {
		t.Errorf("anchor = %v, want %v — the manager is still measuring grace from the "+
			"certificate it held before the round-trip, so a healthy replica would hit the "+
			"offline ceiling", loaded.IssuedAt, freshAnchor)
	}
}

// With nothing to write, saveToSecret must not touch the Secret at all.
func TestSaveToSecret_K8s_NoPEM_LeavesSecretAlone(t *testing.T) {
	salt := make([]byte, 32)
	salt[0] = 0x77

	cs := fake.NewSimpleClientset(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: secretName, Namespace: "test-ns"},
		Data:       map[string][]byte{secretKeySalt: salt},
	})

	data := &LicenseData{TTL: 3600, LicenseKey: "key", HWID: "hw"}
	v := newTestValidatorWithK8s(t, data, &mockOnlineProvider{}, 7, cs)

	v.saveToSecret(context.Background(), nil)

	secret, err := cs.CoreV1().Secrets("test-ns").Get(context.Background(), secretName, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(secret.Data[secretKeyLicense]) != 0 {
		t.Error("saveToSecret wrote a license key with no certificate to store")
	}
	if string(secret.Data[secretKeySalt]) != string(salt) {
		t.Error("salt disturbed by a no-op write")
	}
}

// TestSaveToSecret_K8s_EncryptsLicensePEM covers the K8s saveToSecret
// encrypt-license-on-write branch (validator.go: enc.Enabled && len(salt)>0 →
// encryptWithSalt → UpdateKeys[secretKeyLicense]). The other
// K8s save test passes a nil PEM; disk-path encryption is covered elsewhere.
func TestSaveToSecret_K8s_EncryptsLicensePEM(t *testing.T) {
	salt := make([]byte, 32)
	salt[0] = 0x99

	cs := fake.NewSimpleClientset(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: secretName, Namespace: "test-ns"},
		Data:       map[string][]byte{secretKeySalt: salt},
	})

	dir := t.TempDir()
	// Encryption ENABLED on the storage so saveToSecret takes the encrypt branch.
	storage := NewFileStorage(filepath.Join(dir, "license.polar"), EncryptionConfig{Enabled: true}, nil)
	k8sStorage := NewK8sSecretStorage(cs, "test-ns", nil)
	mgr := newManagerWithFP("/nonexistent", ModeStandalone)
	mgr.mu.Lock()
	mgr.current = &LicenseData{TTL: 3600}
	mgr.state = StateActive
	mgr.mu.Unlock()
	v := NewLicenseValidator(mgr, &mockOnlineProvider{}, storage, k8sStorage,
		ValidatorConfig{ValidationInterval: time.Hour, OfflineGraceDays: 7}, nil)

	pem := []byte("-----BEGIN LICENSE FILE-----\nplain-license\n-----END LICENSE FILE-----\n")
	v.saveToSecret(context.Background(), pem)

	secret, err := cs.CoreV1().Secrets("test-ns").Get(context.Background(), secretName, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	stored := secret.Data[secretKeyLicense]
	if len(stored) == 0 {
		t.Fatal("license PEM not written to Secret under secretKeyLicense")
	}
	if string(stored) == string(pem) {
		t.Error("license stored in plaintext; expected encryption (EncryptionConfig.Enabled + salt present)")
	}
	dec, err := decryptWithSalt(stored, salt)
	if err != nil {
		t.Fatalf("decryptWithSalt: %v", err)
	}
	if string(dec) != string(pem) {
		t.Errorf("decrypted license = %q, want %q", dec, pem)
	}
}

// --- K8s error branches ---------

// Without encryption there is no salt to read: the certificate is written as it is. With it, see
// TestSaveToSecret_NothingIsWrittenThatCannotBeEncrypted.
func TestSaveToSecret_WithoutEncryptionWritesAsIs(t *testing.T) {
	cs := fake.NewSimpleClientset()

	data := &LicenseData{TTL: 3600, LicenseKey: "key", HWID: "hw"}
	v := newTestValidatorWithK8s(t, data, &mockOnlineProvider{}, 7, cs)

	pem := []byte("-----BEGIN LICENSE FILE-----\nfresh\n-----END LICENSE FILE-----\n")
	v.saveToSecret(context.Background(), pem)

	secret, err := cs.CoreV1().Secrets("test-ns").Get(context.Background(), secretName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Get after saveToSecret: %v", err)
	}
	if string(secret.Data[secretKeyLicense]) != string(pem) {
		t.Errorf("the Secret holds %q", secret.Data[secretKeyLicense])
	}
}

// UpdateKeys fails (conflict, RBAC): best-effort means log and return, never panic, and
// never clobber what is already there.
func TestSaveToSecret_UpdateKeysError_LeavesSecretIntact(t *testing.T) {
	salt := make([]byte, 32)
	salt[0] = 0x99
	cs := fake.NewSimpleClientset(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: secretName, Namespace: "test-ns"},
		Data:       map[string][]byte{secretKeySalt: salt},
	})
	cs.PrependReactor("update", "secrets", func(_ k8stesting.Action) (bool, k8sruntime.Object, error) {
		return true, nil, errors.New("update-conflict-or-rbac")
	})

	data := &LicenseData{TTL: 3600, LicenseKey: "key", HWID: "hw"}
	v := newTestValidatorWithK8s(t, data, &mockOnlineProvider{}, 7, cs)

	v.saveToSecret(context.Background(), []byte("-----BEGIN LICENSE FILE-----\nx\n-----END LICENSE FILE-----\n"))

	secret, err := cs.CoreV1().Secrets("test-ns").Get(context.Background(), secretName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Get after failed update: %v", err)
	}
	if string(secret.Data[secretKeySalt]) != string(salt) {
		t.Error("salt key was clobbered despite Update error")
	}
}

// TestForceState_SameState_NoCallback verifies callback is NOT fired when
// ForceState sets the same state.
func TestForceState_SameState_NoCallback(t *testing.T) {
	mgr := newManagerWithFP("/nonexistent", ModeStandalone)

	mgr.mu.Lock()
	mgr.current = &LicenseData{ID: "test"}
	mgr.state = StateActive
	mgr.mu.Unlock()

	fired := false
	mgr.OnStateChange(func(_, _ LicenseState) {
		fired = true
	})

	mgr.ForceState(&LicenseData{ID: "test"}, StateActive) // same state

	if fired {
		t.Error("callback should NOT fire when state does not change")
	}
}

// --- nextInterval fast-retry + InvalidRetry-aware debounce ------------

// mkNextIntervalValidator builds a validator with the given
// InvalidRetryInterval and forced state. The package newTestValidator helper
// hardcodes cfg without InvalidRetryInterval, so we build inline here.
func mkNextIntervalValidator(t *testing.T, data *LicenseData, invalidRetry time.Duration, state LicenseState) *LicenseValidator {
	t.Helper()
	dir := t.TempDir()
	storage := NewFileStorage(filepath.Join(dir, "license.polar"), EncryptionConfig{}, nil)
	mgr := newManagerWithFP("/nonexistent", ModeStandalone)
	mgr.ForceState(data, state)
	cfg := ValidatorConfig{ValidationInterval: 48 * time.Hour, OfflineGraceDays: 7, InvalidRetryInterval: invalidRetry}
	return NewLicenseValidator(mgr, &mockOnlineProvider{}, storage, nil, cfg, nil)
}

// TestLicenseValidator_NextInterval_FastRetry: fast cadence only while
// StateInvalid with InvalidRetryInterval>0; steady states and 0 → 48h.
func TestLicenseValidator_NextInterval_FastRetry(t *testing.T) {
	// IssuedAt is required for the steady-state arms: a zero anchor is past the offline
	// ceiling, so the manager would sit in StateInvalid and every arm would read as "fast".
	data := &LicenseData{
		Provider: ProviderPlatform, Expiry: time.Now().Add(30 * 24 * time.Hour), TTL: 259200,
		IssuedAt: time.Now().Add(-time.Hour),
	}

	if got := mkNextIntervalValidator(t, data, 2*time.Minute, StateInvalid).nextInterval(); got != 2*time.Minute {
		t.Errorf("invalid + retry set: nextInterval = %v, want 2m", got)
	}
	if got := mkNextIntervalValidator(t, data, 2*time.Minute, StateActive).nextInterval(); got != 48*time.Hour {
		t.Errorf("active: nextInterval = %v, want 48h (steady state)", got)
	}
	if got := mkNextIntervalValidator(t, data, 0, StateInvalid).nextInterval(); got != 48*time.Hour {
		t.Errorf("invalid + retry disabled (0): nextInterval = %v, want 48h", got)
	}
}

// A standing refusal keeps the fast cadence even when the STATE says otherwise.
//
// The two normally agree only because applyState will not hand entitlement back under a
// verdict; the cadence must not depend on it.
//
// ForceStateWithMessage is what lets the test construct the divergence at all: a non-nil
// message passes both the refusal guard and the offline ceiling, so the manager really
// does end up granting access with platformRefused still set.
func TestLicenseValidator_NextInterval_FastRetryUnderStandingRefusal(t *testing.T) {
	data := &LicenseData{
		Provider: ProviderPlatform, Expiry: time.Now().Add(30 * 24 * time.Hour), TTL: 259200,
		IssuedAt: time.Now().Add(-time.Hour),
	}
	v := mkNextIntervalValidator(t, data, 2*time.Minute, StateActive)
	v.manager.ForceStateWithMessage(data, StateInvalid, refusalMsg)
	v.manager.ForceStateWithMessage(data, StateActive, refusalMsg)

	if got := v.manager.State(); got != StateActive {
		t.Fatalf("precondition: State() = %q, want %q (the divergence the test needs)", got, StateActive)
	}
	if !v.manager.PlatformRefused() {
		t.Fatal("precondition: the refusal was not recorded")
	}
	if got := v.nextInterval(); got != 2*time.Minute {
		t.Errorf("nextInterval = %v under a standing refusal, want 2m — the verdict may lift at "+
			"any moment and only a round-trip can tell", got)
	}
}

// TestLicenseValidator_NextInterval_NoLicenseStaysSteady: the platform has
// nothing to bootstrap, so StateNoLicense must NOT fast-retry.
func TestLicenseValidator_NextInterval_NoLicenseStaysSteady(t *testing.T) {
	v := mkNextIntervalValidator(t, nil, 2*time.Minute, StateNoLicense)
	if got := v.nextInterval(); got != 48*time.Hour {
		t.Errorf("no-license: nextInterval = %v, want 48h (there is nothing to bootstrap)", got)
	}
}

// In StateInvalid with the last yes 5 minutes ago (<48h but >2m), the debounce uses
// InvalidRetryInterval so checkAndValidate actually performs a validation. With
// InvalidRetryInterval==0 the 48h debounce still blocks.
func TestLicenseValidator_Debounce_InvalidRetryAware(t *testing.T) {
	data := &LicenseData{
		Provider: ProviderPlatform, TTL: 259200, LicenseKey: "key", HWID: "hw",
		IssuedAt: time.Now().Add(-5 * time.Minute),
	}

	// InvalidRetry-aware: 5m elapsed > 2m retry → validation runs.
	fast := mkNextIntervalValidator(t, data, 2*time.Minute, StateInvalid)
	confirmedAgo(fast.manager, "key", 5*time.Minute)
	fast.checkAndValidate(context.Background())
	if got := fast.provider.(*mockOnlineProvider).getValidateCalled(); got == 0 {
		t.Error("InvalidRetry-aware debounce: checkAndValidate should have validated (5m > 2m retry interval)")
	}

	// Disabled (0): 48h debounce must still block at 5m.
	off := mkNextIntervalValidator(t, data, 0, StateInvalid)
	confirmedAgo(off.manager, "key", 5*time.Minute)
	off.checkAndValidate(context.Background())
	if got := off.provider.(*mockOnlineProvider).getValidateCalled(); got != 0 {
		t.Error("retry disabled (0): 48h debounce must still block at 5m (byte-identical to today)")
	}
}

// --- the kick: waking the loop for a transition it did not cause -------------
//
// The tests above all inspect nextInterval() in isolation: whether the loop ASKS for it again
// they cannot tell. These run the loop.

// switchingProvider answers softly until failFrom, then returns a permanent rejection —
// the only way to make a validation CHANGE the state on demand. A transient failure inside
// the offline-grace window deliberately changes nothing, so it cannot drive that test.
type switchingProvider struct {
	mockOnlineProvider
	failFrom int32 // 1-based index of the first call that is rejected; 0 = never
}

func (p *switchingProvider) Validate(_ context.Context, _ string, _ fingerprint.Vector, _ *fingerprint.Vector) (PlatformResult, error) {
	n := atomic.AddInt32(&p.validateCalled, 1)
	if p.failFrom > 0 && n >= p.failFrom {
		return PlatformResult{}, &PermanentError{StatusCode: 404, Code: codeInvalidKey, Message: "License is not active"}
	}
	return PlatformResult{}, nil
}

// mkLoopValidator builds a validator whose loop is meant to RUN, unlike
// mkNextIntervalValidator's, which is only ever inspected.
func mkLoopValidator(t *testing.T, data *LicenseData, provider OnlineLicenseProvider,
	state LicenseState, validation, invalidRetry time.Duration) (*LicenseValidator, *LicenseManager) {
	t.Helper()
	dir := t.TempDir()
	storage := NewFileStorage(filepath.Join(dir, "license.polar"), EncryptionConfig{}, nil)
	mgr := newManagerWithFP("/nonexistent", ModeStandalone)
	mgr.SetProvider(&mockProvider{result: data})
	mgr.ForceState(data, state)
	cfg := ValidatorConfig{ValidationInterval: validation, OfflineGraceDays: 7, InvalidRetryInterval: invalidRetry}
	return NewLicenseValidator(mgr, provider, storage, nil, cfg, nil), mgr
}

// waitForValidations blocks until count() reaches want, or fails the test.
func waitForValidations(t *testing.T, count func() int, want int, within time.Duration) {
	t.Helper()
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		if count() >= want {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("only %d validations after %s, want %d", count(), within, want)
}

func managerCallbackCount(m *LicenseManager) int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.callbacks)
}

func loopTestLicense() *LicenseData {
	return &LicenseData{
		Provider: ProviderPlatform, LicenseKey: "key", HWID: "hw",
		Expiry: time.Now().Add(30 * 24 * time.Hour), TTL: 259200,
		IssuedAt: time.Now().Add(-time.Hour),
	}
}

// A license that lapses MID-RUN must be re-checked on the fast cadence, not on the one the
// loop happened to arm while it was still healthy.
//
// The loop arms 48h from a healthy state, and then something that is not the loop — the
// manager's expiry tick applying the offline-grace ceiling — turns the license invalid.
//
// ValidationInterval is 48h precisely so the timer cannot be the explanation for the second
// validation. Without the kick this test does not flake — it never sees one.
func TestLicenseValidator_MidRunInvalidWakesLoop(t *testing.T) {
	data := loopTestLicense()
	p := &mockOnlineProvider{}
	v, mgr := mkLoopValidator(t, data, p, StateActive, 48*time.Hour, 2*time.Minute)

	ctx, cancel := context.WithCancel(context.Background())
	go v.Start(ctx)
	defer func() { cancel(); v.Stop() }()

	waitForValidations(t, p.getValidateCalled, 1, 2*time.Second) // startup, then armed 48h

	mgr.ForceState(data, StateInvalid)
	waitForValidations(t, p.getValidateCalled, 2, 2*time.Second)
}

// A kick raised before the loop is running must not buy an extra round-trip: Start already
// validates unconditionally, and that answers whatever the transition was about.
//
// The manager starts INVALID on purpose. From a healthy state the short debounce would not
// apply and a leaked kick would be swallowed by the 48h one — the test would pass without
// the drain and prove nothing.
func TestLicenseValidator_StartDrainsPendingKick(t *testing.T) {
	data := loopTestLicense()
	p := &mockOnlineProvider{}
	v, _ := mkLoopValidator(t, data, p, StateInvalid, 48*time.Hour, 2*time.Minute)

	v.kick.signal() // e.g. the license reloaded after the constructor

	ctx, cancel := context.WithCancel(context.Background())
	go v.Start(ctx)
	defer func() { cancel(); v.Stop() }()

	waitForValidations(t, p.getValidateCalled, 1, 2*time.Second)
	time.Sleep(300 * time.Millisecond)
	if got := p.getValidateCalled(); got != 1 {
		t.Errorf("validations = %d, want 1 — the stale kick was answered instead of drained", got)
	}
}

// A validation that changes the state kicks the loop that performed it. That kick reports
// the state this very validation produced, so answering it would send the loop straight back
// out to the platform — two round-trips where the code asked for one.
func TestLicenseValidator_OwnValidationDoesNotSelfKick(t *testing.T) {
	data := loopTestLicense()
	p := &switchingProvider{failFrom: 2} // startup soft, the timer's call rejected
	v, _ := mkLoopValidator(t, data, p, StateActive, 150*time.Millisecond, 2*time.Minute)

	ctx, cancel := context.WithCancel(context.Background())
	go v.Start(ctx)
	defer func() { cancel(); v.Stop() }()

	// #1 startup (soft, stays Active, re-arms on 150ms) → #2 from the timer, rejected →
	// StateInvalid → transition → kick. From here nextInterval is 2m, so a third call within
	// the window below can only be the loop answering itself.
	waitForValidations(t, p.getValidateCalled, 2, 2*time.Second)
	time.Sleep(500 * time.Millisecond)
	if got := p.getValidateCalled(); got != 2 {
		t.Errorf("validations = %d, want 2 — the loop answered the kick its own validation raised", got)
	}
}

// The subscription belongs to the validator's lifetime, not its loop's. LicenseManager has no
// unsubscribe — the callback slice only grows — and RunWhenLeader cycles Start/Stop on every
// leadership change, so a subscription taken in Start would accumulate one live callback per
// cycle for the life of the process.
func TestLicenseValidator_SubscribesOncePerValidator(t *testing.T) {
	data := loopTestLicense()
	p := &mockOnlineProvider{}
	v, mgr := mkLoopValidator(t, data, p, StateActive, 48*time.Hour, 2*time.Minute)

	before := managerCallbackCount(mgr)
	if before != 1 {
		t.Fatalf("manager callbacks after construction = %d, want 1 (the validator's own)", before)
	}

	for i := 0; i < 2; i++ {
		ctx, cancel := context.WithCancel(context.Background())
		go v.Start(ctx)
		waitForValidations(t, p.getValidateCalled, i+1, 2*time.Second)
		cancel()
		v.Stop()
	}

	if after := managerCallbackCount(mgr); after != before {
		t.Errorf("manager callbacks after two Start/Stop cycles = %d, want %d — subscribing in Start leaks one per cycle", after, before)
	}
}
