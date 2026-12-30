// validator_startup_test.go — the startup check when the license arrives after it:
// a license can reach the manager through the Secret watcher, after the
// validator's startup check already found nothing. The arrival — straight from
// no-license or through a state without data — must trigger the online check the start was
// meant to make, past the debounce, with fast retry on or off; a license present at
// start is checked once, a later appearance stays debounced, and a certificate this process
// just got from the platform is not asked about again.
package licensing

import (
	"context"
	"testing"
	"time"
)

// startValidator runs v.Start until the test ends and returns once its startup check has
// run (it stamps lastCall), so what the test does next happens after it.
func startValidator(t *testing.T, v *LicenseValidator) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		v.Start(ctx)
		close(done)
	}()
	t.Cleanup(func() {
		cancel()
		v.Stop()
		<-done
	})
	deadline := time.Now().Add(2 * time.Second)
	for {
		v.mu.Lock()
		ran := !v.lastCall.IsZero()
		v.mu.Unlock()
		if ran {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the startup check did not run")
		}
		time.Sleep(time.Millisecond)
	}
}

// freshLicense is a certificate issued just now.
func freshLicense() *LicenseData {
	return &LicenseData{TTL: 3600, LicenseKey: "vorp1.x", Provider: ProviderPlatform, HWID: "hw",
		IssuedAt: time.Now(), Expiry: time.Now().Add(90 * 24 * time.Hour)}
}

// assertCallsStay checks provider.Validate stays at want for a moment.
func assertCallsStay(t *testing.T, provider *mockOnlineProvider, want int) {
	t.Helper()
	time.Sleep(50 * time.Millisecond)
	if got := provider.getValidateCalled(); got != want {
		t.Fatalf("provider.Validate called %d times, want %d", got, want)
	}
}

func TestValidator_StartupWithoutLicense_ChecksWhenTheLicenseArrives(t *testing.T) {
	for _, tc := range []struct {
		name         string
		invalidRetry time.Duration
		throughEmpty bool // the license first arrives as Invalid without data (identity read failed)
	}{
		{"straight from no-license, fast retry off", 0, false},
		{"straight from no-license, fast retry on", 2 * time.Minute, false},
		{"through a state without data, fast retry off", 0, true},
		{"through a state without data, fast retry on", 2 * time.Minute, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			provider := &mockOnlineProvider{}
			v, mgr := mkLoopValidator(t, nil, provider, StateNoLicense, 48*time.Hour, tc.invalidRetry)
			startValidator(t, v)
			if got := provider.getValidateCalled(); got != 0 {
				t.Fatalf("startup check without a license asked the platform %d times", got)
			}

			if tc.throughEmpty {
				mgr.ForceState(nil, StateInvalid)
				assertCallsStay(t, provider, 0)
			}
			mgr.ForceState(freshLicense(), StateActive)

			waitForValidations(t, provider.getValidateCalled, 1, 2*time.Second)
			assertCallsStay(t, provider, 1)
			if v.startupPending.Load() {
				t.Fatal("startupPending still set after the license was checked")
			}
		})
	}
}

func TestValidator_StartupWithLicense_LaterAppearanceStaysDebounced(t *testing.T) {
	provider := &mockOnlineProvider{validatePEM: []byte("a yes")}
	data := &LicenseData{TTL: 3600, LicenseKey: "key", HWID: "hw", IssuedAt: time.Now()}
	v, _ := newTestValidator(t, data, provider, 7)
	v.config.ReadOnly = true
	startValidator(t, v)
	if got := provider.getValidateCalled(); got != 1 {
		t.Fatalf("startup check with the license loaded: %d calls, want 1", got)
	}

	// The license goes and comes back (a Secret rewritten): the startup check was answered,
	// so the appearance goes through the debounce like any other wake-up.
	v.manager.ForceState(nil, StateNoLicense)
	v.manager.ForceState(&LicenseData{TTL: 3600, LicenseKey: "key", HWID: "hw", IssuedAt: time.Now()}, StateActive)
	assertCallsStay(t, provider, 1)
}

// A key entered or requested in this process arrives with the platform's answer already in
// hand: the late startup check does not ask again.
func TestValidator_StartupPending_ConfirmedCertificateIsNotAskedAgain(t *testing.T) {
	provider := &mockOnlineProvider{}
	v, mgr := mkLoopValidator(t, nil, provider, StateNoLicense, 48*time.Hour, 0)
	startValidator(t, v)

	fresh := freshLicense()
	mgr.NoteConfirmed(fresh)
	mgr.mu.Lock()
	mgr.lastReadKey, mgr.lastReadAnchor = fresh.LicenseKey, fresh.IssuedAt // as read back from the store
	mgr.mu.Unlock()
	mgr.ForceState(fresh, StateActive)

	deadline := time.Now().Add(2 * time.Second)
	for v.startupPending.Load() {
		if time.Now().After(deadline) {
			t.Fatal("startupPending still set after a confirmed certificate arrived")
		}
		time.Sleep(time.Millisecond)
	}
	assertCallsStay(t, provider, 0)
}

// Fast retry disabled means there is no shorter cadence to wake up into: a license turning
// invalid must not kick — the 48h debounce would only send the loop back to sleep. A license
// appearing still kicks, so the validator subscribes once either way.
func TestLicenseValidator_FastRetryDisabledKicksOnlyForAnAppearingLicense(t *testing.T) {
	data := loopTestLicense()
	v, mgr := mkLoopValidator(t, data, &mockOnlineProvider{}, StateActive, 48*time.Hour, 0)

	if got := managerCallbackCount(mgr); got != 1 {
		t.Fatalf("manager callbacks = %d, want 1", got)
	}
	pending := func() bool {
		select {
		case <-v.kick.C():
			return true
		default:
			return false
		}
	}
	mgr.ForceState(data, StateInvalid)
	if pending() {
		t.Error("an invalid license kicked with fast retry disabled")
	}
	mgr.ForceState(nil, StateNoLicense)
	mgr.ForceState(data, StateActive)
	if !pending() {
		t.Error("a license appearing from no-license did not kick")
	}
}
