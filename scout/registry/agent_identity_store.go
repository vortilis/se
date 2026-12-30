// agent_identity_store.go defines recovery and separate agent-certificate
// persistence contracts layered over the immutable installation claim.
package registry

import (
	"context"
	"crypto/x509"
	"errors"
	"time"
)

var ErrInvalidAgentCertificate = errors.New("agent certificate is not current")

// AgentCertificateRecord is public certificate metadata persisted separately
// from the immutable installation claim. It never contains a private key.
type AgentCertificateRecord struct {
	IdentityRevision    uint64    `json:"identityRevision"`
	LifecycleGeneration uint64    `json:"lifecycleGeneration"`
	PublicKeyHash       string    `json:"publicKeyHash"`
	SerialNumber        string    `json:"serialNumber"`
	CertificatePEM      []byte    `json:"certificatePEM"`
	CABundlePEM         []byte    `json:"caBundlePEM"`
	ExpiresAt           time.Time `json:"expiresAt"`
}

// AgentIdentityStore provides the durable mutation points of enrollment and renewal.
type AgentIdentityStore interface {
	RecoverRegistration(context.Context, string, RecoveryRequest) (Registration, error)
	BindAgentCertificate(context.Context, Registration, AgentCertificateRecord, int) (AgentCertificateRecord, Registration, error)
	AuthenticateAgentCertificate(context.Context, *x509.Certificate) (AgentPrincipal, Registration, error)
}

// AgentPrincipal is the immutable durable epoch proven by one current agent
// certificate. Session admission rechecks it after provisional registration.
type AgentPrincipal struct {
	ClusterID           string
	IdentityRevision    uint64
	LifecycleGeneration uint64
	CertificateSerial   string
	PublicKeyHash       string
	CAKeyHash           string
	// IssuedAt is the certificate's NotBefore (the signer backdates it by at
	// most five minutes). It orders the certificates of one trust epoch: a
	// newer one is a renewal, whatever its expiry — ordering by expiry alone
	// turns over when the certificate TTL is lowered.
	IssuedAt  time.Time
	ExpiresAt time.Time
}

// RecoveryRequest binds one token to the exact trust epoch it may replace.
type RecoveryRequest struct {
	ResolveRequest
	ExpectedIdentityRevision    uint64
	ExpectedLifecycleGeneration uint64
}

// AgentLifecycleStore owns durable per-registration trust epochs.
type AgentLifecycleStore interface {
	RevokeAgentAccess(context.Context, string) (Registration, error)
}
