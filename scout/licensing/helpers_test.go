// helpers_test.go holds shared test helpers for the licensing package
// (fingerprint stub, canned license data, testdata loader).
package licensing

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"testing"
	"time"

	"vortilis.com/vorpilot/internal/enterprise/fingerprint"
)

// fixedFingerprintProvider is a deterministic FingerprintProvider for tests.
//
// Its vector is testVector(fp): an identity, so it does not trip the "no identity"
// invalidation.
type fixedFingerprintProvider struct{ fp string }

func (f *fixedFingerprintProvider) Get(_ context.Context) (string, error) { return f.fp, nil }

func (f *fixedFingerprintProvider) GetVector(_ context.Context) (fingerprint.Vector, error) {
	return testVector(f.fp), nil
}

// GetVectorPrev reports "not a bridge build" — the normal case, and the one every
// test here means.
func (f *fixedFingerprintProvider) GetVectorPrev(_ context.Context) (*fingerprint.Vector, error) {
	return nil, nil
}

// testVector builds the current-version vector of a hub named fp: a hash of the real length,
// so it has a HWID.
func testVector(fp string) fingerprint.Vector {
	sum := sha256.Sum256([]byte(fp))
	return vec(hex.EncodeToString(sum[:]))
}

// vec builds a current-version vector around a hash; "" is a vector that names no hub.
func vec(hash string) fingerprint.Vector {
	return fingerprint.Vector{Version: fingerprint.FPVersion, Signals: map[string]string{fingerprint.SigClusterUID: hash}}
}

// TestMain removes the identity-collection retry pause for the whole package.
//
// A manager waits ~3s before a missing identity invalidates a license, to absorb
// a passing failure of the API server. In tests that pause is pure
// latency: any test reaching it is already exercising the failure path deliberately.
// A test asserting the retry BEHAVIOR sets the delay itself.
//
// It also gives every manager without a wired provider the same deterministic identity
// newManagerWithFP uses (fallbackFingerprintProvider), so air-gapped fixtures bound to
// testHWID pass the HWID check wherever they are loaded.
func TestMain(m *testing.M) {
	identityRetryDelay = 0
	fallbackFingerprintProvider = &fixedFingerprintProvider{fp: "fp-test"}
	os.Exit(m.Run())
}

// newManagerWithFP builds a LicenseManager with a deterministic fingerprint provider
// already wired.
//
// Wiring the provider is NOT optional boilerplate. Without it both
// validateAndApply and LicenseValidator.performValidation have no identity at all
// (ErrNoIdentity) and invalidate.
func newManagerWithFP(path string, mode OperatingMode) *LicenseManager {
	mgr := NewLicenseManager(path, mode, EncryptionConfig{}, nil)
	mgr.SetFingerprintProvider(&fixedFingerprintProvider{fp: "fp-test"})
	return mgr
}

// activeLicense returns an active license that ends in a year. Feed it to a
// mockProvider.result: the manager parses via the provider, so tests drive parse
// outcomes through the mock, and the files on disk (testdata/valid.lic) stay opaque.
func activeLicense() *LicenseData {
	return &LicenseData{
		Plan:     PlanServerStd,
		Provider: ProviderPlatform,
		Created:  time.Now().Add(-24 * time.Hour),
		Expiry:   time.Now().AddDate(1, 0, 0),
		// Confirmed by the platform an hour ago. Required for the license to be usable at
		// all: the offline-grace ceiling reads IssuedAt, and a zero anchor means "never
		// confirmed", which is exceeded by definition.
		IssuedAt: time.Now().Add(-time.Hour),
		// TTL is 0, so the manager treats this fixture as air-gapped and checks its HWID:
		// it is issued for the machine newManagerWithFP wires.
		HWID: testHWID,
	}
}

// testHWID is the DisplayID of the identity newManagerWithFP's provider reports — the
// HWID an air-gapped license for that test machine carries.
var testHWID = testVector("fp-test").DisplayID()

// loadTestdataFile reads a fixture from testdata/ or fails the test.
func loadTestdataFile(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatalf("read testdata/%s: %v", name, err)
	}
	return data
}
