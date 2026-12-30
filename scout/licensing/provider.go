// provider.go defines the licensing provider interfaces.
// LicenseParser handles offline parsing of platform-signed license files.
// OnlineLicenseProvider extends Parser with online validation.
package licensing

import (
	"context"

	"vortilis.com/vorpilot/internal/enterprise/fingerprint"
)

// LicenseParser handles offline license file parsing and verification.
// RemoteProvider implements this.
type LicenseParser interface {
	// Parse reads raw file bytes, verifies signature, and returns LicenseData.
	Parse(data []byte) (*LicenseData, error)
}

// OnlineLicenseProvider extends LicenseParser with online validation capabilities.
// Implemented by RemoteProvider.
// prev, on every method, is this hub under the PREVIOUS identity scheme, or nil
// outside a bridge build — nil being the normal case (fingerprint/scheme.go).
type OnlineLicenseProvider interface {
	LicenseParser

	// Activate registers this hub with the licensing platform.
	//
	// Returns the certificate paired with the nonce of the request it answered. Both
	// travel together because acting on one while checking the other is exactly how the
	// freshness guarantee would be lost in a later refactor: the certificate says the
	// platform signed this at some time, the nonce says it answered THIS call.
	Activate(ctx context.Context, key string, fp fingerprint.Vector, prev *fingerprint.Vector) (PlatformResult, error)

	// Validate performs periodic online license validation, returning a fresh certificate
	// paired with the nonce of the request it answered.
	Validate(ctx context.Context, key string, fp fingerprint.Vector, prev *fingerprint.Vector) (PlatformResult, error)

	// FreeKey issues this hub's free key, or returns the one it already has.
	// termsVersion is what the administrator accepted by asking.
	FreeKey(ctx context.Context, fp fingerprint.Vector, termsVersion string) (PlatformResult, error)

	// Deactivate removes a machine registration from the licensing server.
	//
	// The vector is what selects WHICH registration to release. The platform must
	// never free a seat on the key alone — anyone holding a leaked key could then
	// delete its holder's registration.
	Deactivate(ctx context.Context, key string, fp fingerprint.Vector, prev *fingerprint.Vector) error
}
