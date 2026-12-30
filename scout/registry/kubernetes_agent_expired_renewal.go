// kubernetes_agent_expired_renewal.go decides whether an agent whose
// certificates all expired may renew without a token and reports
// the certificate expiry for the admin view. An outage of the hub longer than
// the certificate TTL must not cut off every agent; revoke, removal, recovery
// and an agent CA key change still need explicit recovery.
//
// The proof is the key: the caller signed its CSR with the key of a
// certificate the gateway issued in the registration's current trust epoch.
// Any such certificate qualifies, not only the newest one — two briefly
// overlapping agent writers, or a renewal whose answer was lost, leave the
// newest record with a key the agent never stored — but only while no
// certificate of the epoch is valid any more, so keys outside the current set
// never come back. Every issuance prunes expired records, so the candidates are
// the keys of the last TTL window before the outage.
package registry

import (
	"context"
	"errors"
	"fmt"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

var (
	// ErrAgentAccessRevoked: the key is proven, but the registration no
	// longer admits agent credentials (revoked, or its epoch moved on).
	ErrAgentAccessRevoked = errors.New("agent access was revoked; explicit recovery is required")
	// ErrAgentCertificateCurrent: another certificate of the epoch is still
	// valid — the agent holding it renews the ordinary way. Returned wrapped
	// with the time that certificate expires: an agent that lost the answer to
	// its last renewal (the hub issued a key it never stored) renews after
	// expiry from then on, unless an administrator recovers it sooner.
	ErrAgentCertificateCurrent = errors.New("another agent certificate of this identity is still valid")
	// ErrExpiredRenewalDisabled: the gateway's grace is zero.
	ErrExpiredRenewalDisabled = errors.New("renewal after expiry is disabled; explicit recovery is required")
	// ErrExpiredRenewalGrace: the certificate expired longer ago than the grace.
	ErrExpiredRenewalGrace = errors.New("agent certificate expired longer ago than the renewal grace; explicit recovery is required")
)

// ExpiredRenewalRequest names the identity the caller claims and the key its
// CSR proved. Grace zero refuses every renewal after expiry.
type ExpiredRenewalRequest struct {
	ClusterID          string
	InstallationID     string
	ClusterFingerprint string
	PublicKeyHash      string
	Grace              time.Duration
}

// ExpiredRenewal is an admitted renewal after expiry. Record is the
// certificate whose key the caller proved; Current means it is still valid —
// a retry after a renewal that already succeeded, answered with that record.
type ExpiredRenewal struct {
	Registration Registration
	Record       AgentCertificateRecord
	Current      bool
}

// AgentExpiredRenewalStore admits a renewal after expiry; issuance and the
// durable write stay with BindAgentCertificate, which rechecks the epoch.
type AgentExpiredRenewalStore interface {
	ExpiredRenewalCandidate(context.Context, ExpiredRenewalRequest) (ExpiredRenewal, error)
}

// AgentCertificateReader reports the latest expiry among the certificates of
// a registration's current epoch; zero when there is none.
type AgentCertificateReader interface {
	AgentCertificateExpiry(context.Context, Registration) (time.Time, error)
}

// ExpiredRenewalCandidate checks a renewal after expiry. Until the key is
// proven every refusal is ErrInvalidAgentCertificate, so an unauthenticated
// caller learns neither whether the cluster exists nor why it was refused.
func (s *KubernetesStore) ExpiredRenewalCandidate(ctx context.Context, request ExpiredRenewalRequest) (ExpiredRenewal, error) {
	if request.ClusterID == "" || request.PublicKeyHash == "" {
		return ExpiredRenewal{}, ErrInvalidAgentCertificate
	}
	registration, err := s.Get(ctx, request.ClusterID)
	if apierrors.IsNotFound(err) {
		return ExpiredRenewal{}, ErrInvalidAgentCertificate
	}
	if err != nil {
		return ExpiredRenewal{}, err
	}
	if registration.Identity.InstallationIDHash != installationHash(request.InstallationID) ||
		registration.Identity.ClusterFingerprint != request.ClusterFingerprint || registration.AgentCredentialSecretName == "" {
		return ExpiredRenewal{}, ErrInvalidAgentCertificate
	}
	secret, err := s.secrets.Get(ctx, registration.AgentCredentialSecretName, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return ExpiredRenewal{}, ErrInvalidAgentCertificate
	}
	if err != nil {
		return ExpiredRenewal{}, err
	}
	revision, generation, records, _, err := decodeAgentCredentialDataForEpoch(secret)
	if err != nil {
		return ExpiredRenewal{}, err
	}
	now := s.now()
	var proven *AgentCertificateRecord
	// otherValidUntil: the latest expiry among the valid records of other keys.
	var otherValidUntil time.Time
	for index := range records {
		record := records[index]
		if record.PublicKeyHash != request.PublicKeyHash {
			if record.ExpiresAt.After(now) && record.ExpiresAt.After(otherValidUntil) {
				otherValidUntil = record.ExpiresAt
			}
			continue
		}
		if proven == nil || record.ExpiresAt.After(proven.ExpiresAt) {
			proven = &record
		}
	}
	if proven == nil {
		return ExpiredRenewal{}, ErrInvalidAgentCertificate
	}
	// The key is proven from here on: specific answers are safe to give.
	if revision != registration.IdentityRevision || generation != registration.LifecycleGeneration || !allowsAgentCredentials(registration.Phase) {
		return ExpiredRenewal{}, ErrAgentAccessRevoked
	}
	if proven.ExpiresAt.After(now) {
		return ExpiredRenewal{Registration: registration, Record: *proven, Current: true}, nil
	}
	if request.Grace <= 0 {
		return ExpiredRenewal{}, ErrExpiredRenewalDisabled
	}
	if now.Sub(proven.ExpiresAt) > request.Grace {
		return ExpiredRenewal{}, ErrExpiredRenewalGrace
	}
	if !otherValidUntil.IsZero() {
		// Promise the later renewal only if this key is still inside the grace
		// when the other certificate expires.
		if proven.ExpiresAt.Add(request.Grace).After(otherValidUntil) {
			return ExpiredRenewal{}, fmt.Errorf("%w until %s: the hub renews this one after that, or recover the agent sooner",
				ErrAgentCertificateCurrent, otherValidUntil.UTC().Format(time.RFC3339))
		}
		return ExpiredRenewal{}, fmt.Errorf("%w until %s, after this one leaves the renewal grace; explicit recovery is required",
			ErrAgentCertificateCurrent, otherValidUntil.UTC().Format(time.RFC3339))
	}
	return ExpiredRenewal{Registration: registration, Record: *proven}, nil
}

// AgentCertificateExpiry is the latest expiry among the certificates of the
// registration's current epoch. A missing Secret, an epoch the registration
// left (revoke, recovery) or no records give zero. The latest record is the
// agent's own key except after a lost renewal answer, when the agent's key
// expired earlier (ErrAgentCertificateCurrent until this time).
func (s *KubernetesStore) AgentCertificateExpiry(ctx context.Context, registration Registration) (time.Time, error) {
	if registration.AgentCredentialSecretName == "" {
		return time.Time{}, nil
	}
	secret, err := s.secrets.Get(ctx, registration.AgentCredentialSecretName, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, err
	}
	revision, generation, records, _, err := decodeAgentCredentialDataForEpoch(secret)
	if err != nil {
		return time.Time{}, err
	}
	if revision != registration.IdentityRevision || generation != registration.LifecycleGeneration {
		return time.Time{}, nil
	}
	var latest time.Time
	for _, record := range records {
		if record.ExpiresAt.After(latest) {
			latest = record.ExpiresAt
		}
	}
	return latest, nil
}
