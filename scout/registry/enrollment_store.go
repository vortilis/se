// enrollment_store.go defines the durable gateway-owned token authorization
// contract used by the internal admin API and the agent bootstrap service.
package registry

import (
	"context"
	"errors"
	"time"
)

var (
	// ErrInvalidEnrollmentToken intentionally covers unknown, malformed,
	// expired, and revoked tokens so bootstrap does not expose token state.
	ErrInvalidEnrollmentToken = errors.New("enrollment token is invalid")
	// ErrEnrollmentTokenExhausted means the token has authorized its bounded
	// number of distinct installation identities.
	ErrEnrollmentTokenExhausted = errors.New("enrollment token installation limit reached")
	// ErrAgentCertificateLimit means a cluster already has the bounded number
	// of simultaneously valid agent certificate identities.
	ErrAgentCertificateLimit = errors.New("agent certificate limit reached")
	// ErrStaleAgentIdentity means enrollment raced with a newer recovery
	// revision and must not persist or return credentials for the old identity.
	ErrStaleAgentIdentity = errors.New("agent identity revision is stale")
	// ErrStaleAgentLifecycle means credential work raced a revoke or recovery
	// that advanced the registration trust epoch.
	ErrStaleAgentLifecycle = errors.New("agent lifecycle generation is stale")
	// ErrRecoveryFingerprint means a targeted recovery request does not match
	// the fingerprint bound to the existing registration.
	ErrRecoveryFingerprint = errors.New("recovery cluster fingerprint does not match")
)

// EnrollmentTokenKind distinguishes reusable enrollment from explicit,
// cluster-bound recovery authorization.
type EnrollmentTokenKind string

const (
	EnrollmentTokenKindStandard EnrollmentTokenKind = "enrollment"
	EnrollmentTokenKindRecovery EnrollmentTokenKind = "recovery"
)

// EnrollmentTokenRequest contains already validated finite token settings.
type EnrollmentTokenRequest struct {
	Kind                        EnrollmentTokenKind
	TTL                         time.Duration
	MaxInstallations            int
	RecoveryClusterID           string
	RecoveryIdentityRevision    uint64
	RecoveryLifecycleGeneration uint64
	CreatedBy                   string
}

// EnrollmentToken is returned once at creation. Value is never persisted.
type EnrollmentToken struct {
	ID                string
	Value             string
	ExpiresAt         time.Time
	MaxInstallations  int
	Kind              EnrollmentTokenKind
	RecoveryClusterID string
}

// EnrollmentAuthorization is the token decision consumed by bootstrap.
type EnrollmentAuthorization struct {
	TokenID                     string
	Kind                        EnrollmentTokenKind
	RecoveryClusterID           string
	RecoveryIdentityRevision    uint64
	RecoveryLifecycleGeneration uint64
}

// EnrollmentStore is implemented by KubernetesStore in the isolated registry
// namespace. Authorization updates use Kubernetes resourceVersion CAS.
type EnrollmentStore interface {
	CreateEnrollmentToken(context.Context, EnrollmentTokenRequest) (EnrollmentToken, error)
	RevokeEnrollmentToken(context.Context, string) error
	AuthorizeEnrollment(context.Context, string, string, string) (EnrollmentAuthorization, error)
}

// EnrollmentTokenInfo is the inventory view of one persisted token.
// It carries no digest and no installation hashes, only their count.
type EnrollmentTokenInfo struct {
	ID                string
	Kind              EnrollmentTokenKind
	RecoveryClusterID string
	CreatedBy         string
	CreatedAt         time.Time
	ExpiresAt         time.Time
	MaxInstallations  int
	UsedInstallations int
}

// EnrollmentTokenPage is one bounded list page. Skipped counts entries whose
// state could not be decoded; they are omitted rather than failing the page,
// because AuthorizeEnrollment already fails closed on them.
type EnrollmentTokenPage struct {
	Tokens   []EnrollmentTokenInfo
	Continue string
	Skipped  int
}

// EnrollmentTokenInventory lists persisted tokens without their secrets. It is
// a separate seam so bootstrap-only fakes of EnrollmentStore stay unchanged.
type EnrollmentTokenInventory interface {
	ListEnrollmentTokens(ctx context.Context, pageSize int64, continueToken string) (EnrollmentTokenPage, error)
}
