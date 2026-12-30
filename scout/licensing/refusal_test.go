// refusal_test.go covers a license the platform refused, on a hub that goes on working
// without it: how rarely the hub asks again, what makes it ask at once, that
// the verdict stays with the key it was about, and that an unreadable cluster identity is no
// verdict at all.
package licensing

import (
	"context"
	"errors"
	"testing"
	"time"

	"vortilis.com/vorpilot/internal/enterprise/fingerprint"
)

// Nobody may ever replace a refused key, so the checks get rarer, but never rarer than
// maxRetryPause: a refusal lifted on the platform's side has to reach the hub by itself.
func TestValidator_RefusedLicenseIsAskedAboutEverMoreRarely(t *testing.T) {
	data := loopTestLicense()
	v, mgr := mkLoopValidator(t, data, &switchingProvider{failFrom: 1}, StateActive, 48*time.Hour, 2*time.Minute)

	want := 2 * time.Minute
	for i := range 12 {
		v.runValidation(context.Background())
		if !mgr.PlatformRefused() {
			t.Fatal("precondition: the platform did not refuse")
		}
		if got := v.nextInterval(); got != want {
			t.Fatalf("pause after refusal %d = %v, want %v", i+1, got, want)
		}
		want = min(2*want, maxRetryPause)
	}
}

// Out of contact is not a refusal: a restored connection is noticed in minutes, however long
// it was gone.
func TestValidator_OutOfContactKeepsTheFastPace(t *testing.T) {
	data := loopTestLicense()
	data.IssuedAt = time.Now().Add(-30 * 24 * time.Hour)
	provider := &mockOnlineProvider{validateErr: errors.New("no route to host")}
	v, mgr := mkLoopValidator(t, data, provider, StateActive, 48*time.Hour, 2*time.Minute)

	for range 5 {
		v.runValidation(context.Background())
	}
	if mgr.State() != StateInvalid || mgr.PlatformRefused() {
		t.Fatalf("precondition: state %q, refused %v", mgr.State(), mgr.PlatformRefused())
	}
	if got := v.nextInterval(); got != 2*time.Minute {
		t.Fatalf("pause = %v, want 2m", got)
	}
}

// The same key entered again on another replica: this process still holds the refusal, reads
// the new certificate from the Secret and has to ask at once, not hours later.
func TestValidator_AnotherCertificateUnderARefusalIsAskedAboutAtOnce(t *testing.T) {
	data := loopTestLicense()
	data.Plan = PlanServerStd
	provider := &switchingProvider{failFrom: 1}
	v, mgr := mkLoopValidator(t, data, provider, StateActive, 48*time.Hour, time.Millisecond)
	parser := &mockProvider{result: data}
	mgr.SetProvider(parser)
	if err := mgr.ReloadFromBytes([]byte("cert"), nil); err != nil {
		t.Fatal(err)
	}
	for range 30 { // a pause far beyond this test
		v.runValidation(context.Background())
	}
	startValidator(t, v)
	waitForValidations(t, provider.getValidateCalled, 31, 2*time.Second)

	if err := mgr.ReloadFromBytes([]byte("cert"), nil); err != nil {
		t.Fatal(err)
	}
	assertCallsStay(t, &provider.mockOnlineProvider, 31) // the same certificate: no news

	again := *data
	again.IssuedAt = data.IssuedAt.Add(time.Second)
	parser.result = &again
	if err := mgr.ReloadFromBytes([]byte("cert"), nil); err != nil {
		t.Fatal(err)
	}
	waitForValidations(t, provider.getValidateCalled, 32, 2*time.Second)
	if mgr.State() != StateInvalid {
		t.Fatalf("state = %q: a certificate alone lifted the refusal", mgr.State())
	}
}

// Another key was never judged, and the verdict about the old one is over: neither its text
// nor its flag may stay under a license in force.
func TestRefusal_EndsWithAnotherKey(t *testing.T) {
	mgr := newTestManager(t)
	refused, fresh := activeLicense(), activeLicense()
	refused.LicenseKey, fresh.LicenseKey = "key-A", "key-B"
	mgr.ForceStateWithMessage(refused, StateInvalid, refusalMsg)

	mgr.ForceState(fresh, StateActive)

	if mgr.State() != StateActive || mgr.PlatformRefused() || mgr.StatusMessage() != "" {
		t.Fatalf("state %q, refused %v, message %q", mgr.State(), mgr.PlatformRefused(), mgr.StatusMessage())
	}
}

// Losing the certificate for a moment must not launder the refusal: the same key read again
// is still the refused one, and the page says why again.
func TestRefusal_SurvivesAnUnreadableCertificate(t *testing.T) {
	mgr := newTestManager(t)
	data := activeLicense()
	mgr.ForceStateWithMessage(data, StateInvalid, refusalMsg)
	_ = mgr.handleParseError(errors.New("permission denied"), "reload")

	mgr.ForceState(data, StateActive)

	if mgr.State() != StateInvalid || !mgr.PlatformRefused() || mgr.StatusMessage() != refusalMsg {
		t.Fatalf("state %q, refused %v, message %q", mgr.State(), mgr.PlatformRefused(), mgr.StatusMessage())
	}
}

// recoveringFP is a cluster identity that cannot be read until it can.
type recoveringFP struct {
	vector fingerprint.Vector
	err    error
}

func (f *recoveringFP) Get(context.Context) (string, error) { return f.vector.DisplayID(), f.err }
func (f *recoveringFP) GetVector(context.Context) (fingerprint.Vector, error) {
	return f.vector, f.err
}
func (f *recoveringFP) GetVectorPrev(context.Context) (*fingerprint.Vector, error) { return nil, nil }

// A hub that starts while the API server is unreachable gets its license back by itself, an
// online one as well as an air-gapped one: nothing else re-reads a file that did not change.
func TestUnreadableIdentity_LicenseComesBackOnTheTick(t *testing.T) {
	vector := testVector("hub-a")
	online := activeLicense()
	online.FPVector, online.TTL = vector, 86400
	airGapped := activeLicense()
	airGapped.TTL, airGapped.HWID = 0, vector.DisplayID()

	for name, data := range map[string]*LicenseData{"online": online, "air-gapped": airGapped} {
		t.Run(name, func(t *testing.T) {
			fp := &recoveringFP{vector: vector, err: errors.New("connection refused")}
			mgr := NewLicenseManager("/nonexistent", ModeStandalone, EncryptionConfig{}, nil)
			mgr.SetProvider(&mockProvider{result: data})
			mgr.SetFingerprintProvider(fp)
			if err := mgr.ReloadFromBytes([]byte("cert"), nil); err != nil {
				t.Fatal(err)
			}
			if mgr.State() != StateInvalid || mgr.StatusMessage() != hwidUnavailableReason {
				t.Fatalf("unreadable identity: state %q, message %q", mgr.State(), mgr.StatusMessage())
			}

			fp.err = nil
			mgr.RecomputeState()

			if mgr.State() != StateActive || mgr.StatusMessage() != "" {
				t.Fatalf("after the identity came back: state %q, message %q", mgr.State(), mgr.StatusMessage())
			}
		})
	}
}

// A license removed while it waits for the identity stays removed.
func TestUnreadableIdentity_RemovedLicenseDoesNotComeBack(t *testing.T) {
	fp := &recoveringFP{err: errors.New("connection refused")}
	mgr := NewLicenseManager("/nonexistent", ModeStandalone, EncryptionConfig{}, nil)
	mgr.SetProvider(&mockProvider{result: activeLicense()})
	mgr.SetFingerprintProvider(fp)
	_ = mgr.ReloadFromBytes([]byte("cert"), nil)
	_ = mgr.ReloadFromBytes(nil, nil)

	fp.err, fp.vector = nil, testVector("hub-a")
	mgr.RecomputeState()

	if mgr.State() != StateNoLicense {
		t.Fatalf("state = %q, want %q", mgr.State(), StateNoLicense)
	}
}
