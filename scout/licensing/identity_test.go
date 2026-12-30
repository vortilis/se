// identity_test.go covers whose hub a license is: the single retry of a failed read and the
// rules validateAndApply applies on top of it, for online and air-gapped licenses.
package licensing

import (
	"context"
	"errors"
	"testing"
	"time"

	"vortilis.com/vorpilot/internal/enterprise/fingerprint"
)

// scriptedFP is a FingerprintProvider that returns a scripted sequence of results
// and counts how many times it was asked. The last entry repeats once exhausted.
type scriptedFP struct {
	results []scriptedResult
	calls   int
}

type scriptedResult struct {
	vec fingerprint.Vector
	err error
}

func (s *scriptedFP) GetVector(context.Context) (fingerprint.Vector, error) {
	i := s.calls
	s.calls++
	if i >= len(s.results) {
		i = len(s.results) - 1
	}
	r := s.results[i]
	return r.vec, r.err
}

// GetVectorPrev reports "not a bridge build", the normal case. It deliberately does
// NOT consume a scripted result: the retry logic under test counts GetVector calls,
// and a shared counter would make every assertion about it wrong.
func (s *scriptedFP) GetVectorPrev(context.Context) (*fingerprint.Vector, error) {
	return nil, nil
}

func (s *scriptedFP) Get(ctx context.Context) (string, error) {
	v, err := s.GetVector(ctx)
	if err != nil {
		return "", err
	}
	return v.DisplayID(), nil
}

// scripted is a provider answering with the given results, in turn.
func scripted(results ...scriptedResult) *scriptedFP { return &scriptedFP{results: results} }

func TestGetVectorWithRetry(t *testing.T) {
	good := testVector("hub-a")
	unreadable := scriptedResult{err: fingerprint.ErrNoIdentity}

	for name, tc := range map[string]struct {
		fp       *scriptedFP
		calls    int
		identity bool
		err      error
	}{
		"a usable first result is not retried":  {scripted(scriptedResult{vec: good}), 1, true, nil},
		"an error is retried exactly once":      {scripted(unreadable), 2, false, fingerprint.ErrNoIdentity},
		"a second attempt that succeeds counts": {scripted(unreadable, scriptedResult{vec: good}), 2, true, nil},
		"a vector that names no hub is retried": {scripted(scriptedResult{vec: vec("")}), 2, false, nil},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := getVectorWithRetry(context.Background(), tc.fp)
			if !errors.Is(err, tc.err) {
				t.Fatalf("error = %v, want %v", err, tc.err)
			}
			if got.IsIdentity() != tc.identity {
				t.Errorf("vector %v: IsIdentity = %v, want %v", got, got.IsIdentity(), tc.identity)
			}
			if tc.fp.calls != tc.calls {
				t.Errorf("provider called %d times, want %d", tc.fp.calls, tc.calls)
			}
		})
	}

	t.Run("a cancelled context aborts the pause", func(t *testing.T) {
		orig := identityRetryDelay
		identityRetryDelay = time.Hour
		t.Cleanup(func() { identityRetryDelay = orig })

		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		fp := scripted(unreadable)
		if _, err := getVectorWithRetry(ctx, fp); err == nil {
			t.Fatal("expected the original error to surface")
		}
		if fp.calls != 1 {
			t.Errorf("provider called %d times, want 1 — the retry must not run after cancellation", fp.calls)
		}
	})
}

// newManagerWithProvider builds a manager wired to a scripted fingerprint provider.
func newManagerWithProvider(fp fingerprint.FingerprintProvider) *LicenseManager {
	mgr := NewLicenseManager("/nonexistent", ModeStandalone, EncryptionConfig{}, nil)
	mgr.SetFingerprintProvider(fp)
	return mgr
}

// licenseBoundTo returns an active online license bound to the given vector.
func licenseBoundTo(v fingerprint.Vector) *LicenseData {
	return &LicenseData{
		Plan:     PlanServerStd,
		Provider: ProviderPlatform,
		Created:  time.Now().Add(-24 * time.Hour),
		Expiry:   time.Now().Add(365 * 24 * time.Hour),
		TTL:      3600,
		FPVector: v,
		// Confirmed recently. These cases are about IDENTITY, so the license has to be
		// otherwise healthy — a zero anchor is past the offline ceiling and every one of
		// them would read as invalid for the wrong reason.
		IssuedAt: time.Now().Add(-time.Hour),
	}
}

// airgappedLicenseFor returns an air-gapped license issued for hwid. It carries no vector:
// only the HWID binds it.
func airgappedLicenseFor(hwid string) *LicenseData {
	l := licenseBoundTo(fingerprint.Vector{})
	l.Plan, l.TTL, l.HWID = PlanServerPro, 0, hwid
	return l
}

func TestValidateAndApply_Identity(t *testing.T) {
	hub, other := testVector("hub-a"), testVector("hub-b")
	// A hash of another scheme's version is not comparable with ours.
	older, newer := testVector("hub-b"), testVector("hub-b")
	older.Version, newer.Version = fingerprint.FPVersionPrev, fingerprint.FPVersion+1
	unbound := fingerprint.Vector{Version: fingerprint.FPVersion}
	foreignPlan := licenseBoundTo(hub)
	foreignPlan.Plan = "another"
	here := scriptedResult{vec: hub}
	unreadable := scriptedResult{err: fingerprint.ErrNoIdentity}

	for name, tc := range map[string]struct {
		license *LicenseData
		fp      scriptedResult
		message string // "" = the license stays in force
	}{
		"online, this hub":                       {licenseBoundTo(hub), here, ""},
		"online, another hub":                    {licenseBoundTo(other), here, otherHubReason},
		"online, the identity cannot be read":    {licenseBoundTo(hub), unreadable, hwidUnavailableReason},
		"online, the vector names no hub":        {licenseBoundTo(hub), scriptedResult{vec: vec("")}, hwidUnavailableReason},
		"online, neither side names a hub":       {licenseBoundTo(vec("")), scriptedResult{vec: vec("")}, hwidUnavailableReason},
		"online, an older scheme's certificate":  {licenseBoundTo(older), here, ""},
		"online, a newer scheme's certificate":   {licenseBoundTo(newer), here, ""},
		"online, an older scheme's, no identity": {licenseBoundTo(older), unreadable, hwidUnavailableReason},
		"online, no cluster_uid":                 {licenseBoundTo(unbound), here, otherHubReason},
		"online, an empty cluster_uid":           {licenseBoundTo(vec("")), here, otherHubReason},

		"air-gapped, this hub":                    {airgappedLicenseFor(hub.DisplayID()), here, ""},
		"air-gapped, another hub":                 {airgappedLicenseFor(other.DisplayID()), here, hwidMismatchReason},
		"air-gapped, no HWID":                     {airgappedLicenseFor(""), here, hwidMismatchReason},
		"air-gapped, the identity cannot be read": {airgappedLicenseFor(hub.DisplayID()), unreadable, hwidUnavailableReason},
		"air-gapped, no HWID and no identity":     {airgappedLicenseFor(""), scriptedResult{vec: vec("")}, hwidUnavailableReason},
	} {
		t.Run(name, func(t *testing.T) {
			mgr := newManagerWithProvider(scripted(tc.fp))
			if err := mgr.validateAndApply(tc.license, ModeStandalone); err != nil {
				t.Fatalf("validateAndApply: %v", err)
			}
			want := StateActive
			if tc.message != "" {
				want = StateInvalid
			}
			if got := mgr.State(); got != want {
				t.Errorf("State = %q, want %q", got, want)
			}
			if got := mgr.StatusMessage(); got != tc.message {
				t.Errorf("StatusMessage = %q, want %q", got, tc.message)
			}
		})
	}

	// A plan a hub does not take is no license at all: whose hub it is for is not asked.
	t.Run("a foreign plan does not read the identity", func(t *testing.T) {
		fp := scripted(unreadable)
		mgr := newManagerWithProvider(fp)
		if err := mgr.validateAndApply(foreignPlan, ModeStandalone); err != nil {
			t.Fatalf("validateAndApply: %v", err)
		}
		if mgr.State() != StateNoLicense || fp.calls != 0 {
			t.Errorf("State = %q after %d identity reads, want %q after none", mgr.State(), fp.calls, StateNoLicense)
		}
	})
}
