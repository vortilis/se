// remote_provider.go is the unified license provider for the license platform's
// universal /license/* surface: offline parse (Ed25519 envelope +
// verify) plus the online operations, delegating transport to remoteClient.
//
// One RemoteProvider is bound to a `flavor`, the provider string its certificates
// carry; "polar" is the only one.
// Satisfies OnlineLicenseProvider so it drops into LicenseValidator's provider field
// unchanged, and LicenseParser so it serves as a LicenseManager parser.
package licensing

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"vortilis.com/vorpilot/internal/enterprise/fingerprint"
)

// errNoRemoteClient is returned by the online methods when the provider has no
// transport (offline/air-gapped construction).
var errNoRemoteClient = errors.New("remote client not configured (air-gapped mode)")

// RemoteProvider parses + online-validates licenses against the license-platform
// universal surface. flavor selects the parse discriminators; client is nil for
// an offline/air-gapped provider (Parse works, online methods return errNoRemoteClient).
type RemoteProvider struct {
	flavor    Provider
	publicKey ed25519.PublicKey
	client    *remoteClient
}

// NewRemoteProvider builds a flavor-bound provider on the platform surface. An
// empty baseURL yields an offline provider (Parse works; online methods return
// the air-gapped error).
func NewRemoteProvider(flavor Provider, publicKey ed25519.PublicKey, baseURL string, timeout time.Duration) *RemoteProvider {
	var client *remoteClient
	if baseURL != "" {
		client = newRemoteClient(baseURL, timeout)
	}
	return &RemoteProvider{flavor: flavor, publicKey: publicKey, client: client}
}

// Compile-time guard: RemoteProvider is a drop-in OnlineLicenseProvider.
var _ OnlineLicenseProvider = (*RemoteProvider)(nil)

// Parse verifies + parses a platform-signed license file for this flavor.
// Pipeline: PEM -> envelope -> Ed25519 verify -> base64 payload -> LicenseData.
func (p *RemoteProvider) Parse(data []byte) (*LicenseData, error) {
	env, err := ParseEnvelope(data)
	if err != nil {
		return nil, fmt.Errorf("parse %s envelope: %w", p.flavor, err)
	}
	if err := verifyEnvelopeSignature(p.publicKey, env); err != nil {
		return nil, fmt.Errorf("verify %s signature: %w", p.flavor, err)
	}
	return p.decodePayload(env.Enc)
}

// Every method takes prev — this hub under the PREVIOUS identity scheme, or nil
// outside a bridge build (fingerprint/scheme.go). It is threaded rather than looked up
// here because only the caller holds a FingerprintProvider.

// Activate registers this hub on the key. Returns the certificate paired with the nonce of
// the request it answered, so the caller can establish the 200 is FRESH before acting on
// it — an activation is what clears a standing verdict, so a replayed one clears it too.
func (p *RemoteProvider) Activate(ctx context.Context, key string, fp fingerprint.Vector, prev *fingerprint.Vector) (PlatformResult, error) {
	if p.client == nil {
		return PlatformResult{}, errNoRemoteClient
	}
	return p.client.activate(ctx, key, fp, prev)
}

// Validate performs periodic online validation. Returns a fresh certificate paired with the
// nonce of the request it answered.
func (p *RemoteProvider) Validate(ctx context.Context, key string, fp fingerprint.Vector, prev *fingerprint.Vector) (PlatformResult, error) {
	if p.client == nil {
		return PlatformResult{}, errNoRemoteClient
	}
	return p.client.validate(ctx, key, fp, prev)
}

// Deactivate frees the key from this hub.
func (p *RemoteProvider) Deactivate(ctx context.Context, key string, fp fingerprint.Vector, prev *fingerprint.Vector) error {
	if p.client == nil {
		return errNoRemoteClient
	}
	return p.client.deactivate(ctx, key, fp, prev)
}

// FreeKey requests this hub's free key, for an admin who accepted the License Key Terms of termsVersion.
// The answer is paired with its nonce, like Activate's.
func (p *RemoteProvider) FreeKey(ctx context.Context, fp fingerprint.Vector, termsVersion string) (PlatformResult, error) {
	if p.client == nil {
		return PlatformResult{}, errNoRemoteClient
	}
	return p.client.freeKey(ctx, fp, termsVersion)
}

// remotePayload is the certificate's JSON payload.
// The wire also carries a `status` string; nothing in scout reads it (state is
// computed from expiry/provider), so it is intentionally not decoded.
type remotePayload struct {
	Version  int    `json:"version"`
	Provider string `json:"provider"`
	Plan     string `json:"plan"`
	Expiry   string `json:"expiry"`
	MaxSeats int    `json:"maxSeats"`
	// MaxUsers is the OIDC seat limit, split from MaxSeats (per-key DEVICE cap)
	// so the two stop sharing one number. Pointer, not int: 0 is a meaningful
	// value (unlimited), so it must stay distinguishable from
	// "absent", which means a certificate minted before the split. A plain int
	// with omitempty would collapse the two.
	MaxUsers *int `json:"maxUsers"`
	// FingerprintVector is the identity of the hub the certificate is bound to.
	FingerprintVector fingerprint.Vector `json:"fingerprintVector"`
	HWID              string             `json:"hwid"`
	LicenseKey        string             `json:"licenseKey"`
	OrderID           string             `json:"orderId"`
	Customer          CustomerInfo       `json:"customer"`
	IssuedAt          string             `json:"issuedAt"`
	TTL               int                `json:"ttl"`
	// Nonce is the client nonce of the request this certificate answered, echoed inside
	// the signature. Empty means the certificate answered no hub's request — an air-gapped
	// license, or one minted by a platform version predating the field.
	Nonce string `json:"nonce"`
}

// decodePayload decodes the base64 payload into LicenseData. Only version 2 and
// the provider's own wire string are accepted.
func (p *RemoteProvider) decodePayload(enc string) (*LicenseData, error) {
	payloadBytes, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		return nil, fmt.Errorf("decode payload base64: %w", err)
	}

	var payload remotePayload
	if err := json.Unmarshal(payloadBytes, &payload); err != nil {
		return nil, fmt.Errorf("unmarshal %s payload: %w", p.flavor, err)
	}

	if payload.Version != 2 {
		return nil, fmt.Errorf("unsupported payload version %d for flavor %s", payload.Version, p.flavor)
	}
	// Strict wire-provider check per flavor.
	if payload.Provider != string(p.flavor) {
		return nil, fmt.Errorf("unexpected provider %q, want %q", payload.Provider, p.flavor)
	}

	var expiry time.Time
	if payload.Expiry != "" {
		expiry, err = time.Parse(time.RFC3339Nano, payload.Expiry)
		if err != nil {
			return nil, fmt.Errorf("parse expiry %q: %w", payload.Expiry, err)
		}
	}
	var issuedAt time.Time
	if payload.IssuedAt != "" {
		issuedAt, err = time.Parse(time.RFC3339Nano, payload.IssuedAt)
		if err != nil {
			return nil, fmt.Errorf("parse issuedAt %q: %w", payload.IssuedAt, err)
		}
	}

	return &LicenseData{
		ID: payload.OrderID,
		// The Plan constants are the wire strings. A plan this hub does not know — a retired
		// one or a newer one — passes through and
		// IsPlanCompatibleWithMode refuses it.
		Plan:        Plan(payload.Plan),
		Created:     issuedAt,
		Expiry:      expiry,
		MaxMachines: payload.MaxSeats,
		MaxUsers:    payload.MaxUsers,
		Provider:    p.flavor,
		Version:     payload.Version,
		LicenseKey:  payload.LicenseKey,
		OrderID:     payload.OrderID,
		HWID:        payload.HWID,
		FPVector:    payload.FingerprintVector,
		Customer:    payload.Customer,
		IssuedAt:    issuedAt,
		TTL:         payload.TTL,
		Nonce:       payload.Nonce,
	}, nil
}
