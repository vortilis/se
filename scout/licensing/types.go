// Package licensing keeps the hub's license: it reads the platform-signed certificate from
// the Secret or a file, verifies its Ed25519 signature offline, determines state and plan,
// watches for changes, and has the licensing platform confirm a key from time to time
// (validator.go, remote_client.go); an air-gapped license needs no network. Thread-safe.
package licensing

import (
	"os"
	"path/filepath"
	"time"

	"vortilis.com/vorpilot/internal/enterprise/fingerprint"
)

// LicenseState represents the current state of the license.
type LicenseState string

const (
	StateNoLicense    LicenseState = "no-license"
	StateActive       LicenseState = "active"
	StateExpiringSoon LicenseState = "expiring-soon" // license expiry within expiringSoonDays threshold
	StateExpired      LicenseState = "expired"       // the license ended less than endedGrace ago: still in force, with a warning
	StateInvalid      LicenseState = "invalid"       // not in force: refused, over for longer than endedGrace, out of contact, or not to be trusted

	// StateFree is a hub without a license in force. The Resolver's own
	// state: a LicenseManager never holds it, it says why there is no license instead.
	StateFree LicenseState = "free"
)

// InForce reports whether a license in this state gives its seats: until its end and for
// endedGrace after it.
func (s LicenseState) InForce() bool { return grantsAccess(s) }

// Plan represents the license plan type.
type Plan string

const (
	PlanNone      Plan = "none"
	PlanServerStd Plan = "server-std" // an online license
	PlanServerPro Plan = "server-pro" // an air-gapped license
	// PlanServerBeta is the free key: an online key the licensing platform issues to a hub
	// that asks, bound to its HWID, for a fixed term.
	PlanServerBeta Plan = "server-beta"
)

// Provider identifies the licensing backend.
type Provider string

const ProviderPlatform Provider = "polar"

// OperatingMode is how the Scout process runs, as the web UI reads it from the
// diagnostics (`mode`).
type OperatingMode string

// ModeStandalone is a server process behind Envoy, the only way VorPilot Server runs.
const ModeStandalone OperatingMode = "standalone"

// CustomerInfo is whom a license was issued to.
type CustomerInfo struct {
	Email string `json:"email"`
}

// LicenseData holds parsed license information from a license file.
type LicenseData struct {
	// Common
	ID          string
	Plan        Plan
	Created     time.Time // license creation date
	Expiry      time.Time // license validity
	MaxMachines int       // how many hubs may activate the key
	// MaxUsers is the OIDC seat limit — how many distinct authenticated users may
	// work concurrently. Distinct from MaxMachines: one cluster deployment is a
	// single device but many users. nil means the certificate predates the split
	// (see LicenseManager.MaxUsers for the fallback); 0 means unlimited.
	MaxUsers *int

	// Provider identification
	Provider Provider

	// Platform payload fields (RemoteProvider.decodePayload)
	Version    int
	LicenseKey string
	OrderID    string
	HWID       string // air-gapped: the hub it was issued for
	// FPVector is the identity of the hub this license is bound to, as recorded
	// at activation. Zero value (Version == 0) on an air-gapped license: HWID binds it.
	FPVector fingerprint.Vector
	Customer CustomerInfo
	IssuedAt time.Time
	TTL      int // seconds, 0 = air-gapped

	// Nonce is the client nonce of the request this certificate answered, echoed by the
	// platform INSIDE the signature. It is what lets a caller establish that a 200 is
	// fresh rather than merely genuine.
	//
	// ⚠️ Meaningful ONLY at the moment a certificate arrives from the platform, and only
	// against the nonce that same call sent. It MUST NOT be checked on load: a certificate
	// read back from disk answers a request closed long ago, so any such check would make
	// every license unreadable after a restart.
	//
	// Empty means "answered no hub's request" — air-gapped licenses, and certificates
	// minted before the platform carried the field.
	Nonce string
}

// seats returns the certificate's OIDC seat limit; 0 = unlimited.
//
// Falls back to MaxMachines when the certificate carries no MaxUsers: those were
// minted before the device-cap / OIDC-seat split, and back then the single
// `maxSeats` field served as both. Without the fallback such a certificate would
// read as unlimited.
func (d *LicenseData) seats() int {
	if d.MaxUsers != nil {
		return *d.MaxUsers
	}
	return d.MaxMachines
}

// StateChangeCallback is called when license state transitions.
type StateChangeCallback func(oldState, newState LicenseState)

// IsPlanCompatibleWithMode checks whether a license plan is valid for the given operating mode.
// A hub takes server-std, server-pro and server-beta (the free key).
// Returns false for unknown plans or modes.
//
// Note on PlanNone (no license): this function returns false for PlanNone. That is intentional —
// it is only consulted when a license file is loaded; nil/no-license flows are gated by
// IsActive() upstream and never reach this check.
func IsPlanCompatibleWithMode(plan Plan, mode OperatingMode) bool {
	if mode != ModeStandalone {
		return false
	}
	return plan == PlanServerStd || plan == PlanServerPro || plan == PlanServerBeta
}

// DefaultLicenseFilePath returns the default path of the license file, in the user's
// configuration directory: ~/.config/vorp/license.polar on Linux. In a cluster the license
// lives in a Secret instead (k8s_storage.go).
func DefaultLicenseFilePath() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		dir = os.TempDir()
	}
	return filepath.Join(dir, "vorp", "license.polar")
}
