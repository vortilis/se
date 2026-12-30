// identity.go reads the hub's identity for the license checks, with one retry. Whether a
// license belongs to this hub is decided by LicenseManager.verifyOwner; the authoritative
// decision about a key is the platform's.
package licensing

import (
	"context"
	"time"

	"vortilis.com/vorpilot/internal/enterprise/fingerprint"
)

// identityRetryDelay is how long to wait before asking again when the first attempt
// yields no usable identity. A variable, not a constant, only so tests can zero it.
//
// Deliberately not configurable: the window is for a passing failure of the API server at
// start-up, and a license left without an identity is retried on every expiry tick anyway.
var identityRetryDelay = 3 * time.Second

// identityReadTimeout bounds reading the identity, the retry included, where the caller has
// no context of its own: an API server that does not answer must not hold up a stop.
const identityReadTimeout = 15 * time.Second

// fallbackFingerprintProvider stands in for a manager that has no provider wired. nil in
// production: outside a cluster there is no identity,
// so such a manager reads ErrNoIdentity. It is a test seam:
// the package's TestMain sets a deterministic identity here, so a test that never wires a
// provider still has one. Air-gapped HWID checks need it in every standalone
// test.
var fallbackFingerprintProvider fingerprint.FingerprintProvider

// getVectorVia reads the vector from the wired provider (or the test fallback);
// without either there is no identity.
func getVectorVia(ctx context.Context, fpp fingerprint.FingerprintProvider) (fingerprint.Vector, error) {
	if fpp == nil {
		fpp = fallbackFingerprintProvider
	}
	if fpp == nil {
		return fingerprint.Vector{}, fingerprint.ErrNoIdentity
	}
	return fpp.GetVector(ctx)
}

// getPrevVectorVia reads the PREVIOUS-scheme vector the same way, returning nil
// outside a bridge build — the normal case (fingerprint/scheme.go).
//
// It shares the provider's cached read with getVectorVia, so the two vectors
// always describe one hub.
func getPrevVectorVia(ctx context.Context, fpp fingerprint.FingerprintProvider) (*fingerprint.Vector, error) {
	if fpp == nil {
		fpp = fallbackFingerprintProvider
	}
	if fpp == nil {
		return nil, fingerprint.ErrNoIdentity
	}
	return fpp.GetVectorPrev(ctx)
}

// getVectorWithRetry reads the hub's vector, retrying ONCE after a short pause if the first
// attempt produced nothing usable: without an identity the license is not in force, and one
// failed request to the API server should not cost it.
//
// The retry only works because ClusterProvider caches only a successful identity
// (fingerprint/provider.go); otherwise the second call would get the same answer.
func getVectorWithRetry(ctx context.Context, fpp fingerprint.FingerprintProvider) (fingerprint.Vector, error) {
	v, err := getVectorVia(ctx, fpp)
	if err == nil && v.IsIdentity() {
		return v, nil
	}

	select {
	case <-ctx.Done():
		return v, err
	case <-time.After(identityRetryDelay):
	}
	return getVectorVia(ctx, fpp)
}
