// expired_renewal.go serves RenewExpiredCertificate: an agent
// whose certificates all expired — the hub was unreachable longer than the
// certificate TTL — renews without a token by proving its key with a CSR the
// key signed. The registry decides who qualifies
// (registry.ExpiredRenewalCandidate); this handler adds the agent CA key fence,
// issues, binds and answers like RenewCertificate. The call carries no client
// certificate, so the listener's unauthenticated limits bound it.
package enrollment

import (
	"context"
	"errors"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
	agentv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/agent/v1"
	"vortilis.com/vorpilot/internal/enterprise/registry"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// RenewExpiredCertificate issues a new certificate for the proven key in the
// registration's current epoch; the epoch does not change. A retry after a
// success gets the same certificate.
func (s *Service) RenewExpiredCertificate(ctx context.Context, request *agentv1.RenewExpiredCertificateRequest) (*agentv1.RenewExpiredCertificateResponse, error) {
	csr, err := s.validateExpiredRenewalRequest(request)
	if err != nil {
		return nil, err
	}
	renewal, err := s.store.ExpiredRenewalCandidate(ctx, registry.ExpiredRenewalRequest{
		ClusterID: request.GetClusterId(), InstallationID: request.GetInstallationId(),
		ClusterFingerprint: request.GetClusterFingerprint(), PublicKeyHash: csr.publicKeyHash, Grace: s.expiredRenewalGrace,
	})
	if err != nil {
		return nil, s.refuseExpiredRenewal(request.GetClusterId(), err)
	}
	certificate, registration, err := s.issueAfterExpiry(ctx, renewal, csr)
	if err != nil {
		return nil, err
	}
	renewAfter, err := certificateRenewAfter(certificate.CertificatePEM)
	if err != nil {
		return nil, status.Error(codes.DataLoss, "persisted agent certificate is invalid")
	}
	return &agentv1.RenewExpiredCertificateResponse{
		ClusterId: registration.ClusterID, RouteHost: registration.RouteHost,
		CertificatePem: append([]byte(nil), certificate.CertificatePEM...), CaBundlePem: append([]byte(nil), certificate.CABundlePEM...),
		ExpiresAt: timestamppb.New(certificate.ExpiresAt), RenewAfter: timestamppb.New(renewAfter), Phase: string(registration.Phase),
		IdentityRevision: registration.IdentityRevision, LifecycleGeneration: registration.LifecycleGeneration,
	}, nil
}

// validateExpiredRenewalRequest refuses malformed input before the store is
// asked anything.
func (s *Service) validateExpiredRenewalRequest(request *agentv1.RenewExpiredCertificateRequest) (validatedCSR, error) {
	if request == nil || request.GetClusterId() == "" || len(request.GetClusterId()) > 253 {
		return validatedCSR{}, status.Error(codes.InvalidArgument, "cluster_id is required")
	}
	if !validClusterFingerprint(request.GetClusterFingerprint()) {
		return validatedCSR{}, status.Error(codes.InvalidArgument, "cluster_fingerprint has an unsupported format")
	}
	if err := registry.ValidateInstallationIdentity(request.GetInstallationId(), request.GetClusterFingerprint()); err != nil {
		return validatedCSR{}, enrollmentStatusError(err)
	}
	csr, err := s.signer.validateCSR(request.GetCsrDer())
	if err != nil {
		return validatedCSR{}, status.Error(codes.InvalidArgument, err.Error())
	}
	return csr, nil
}

// issueAfterExpiry applies the agent CA key fence — a key change needs
// explicit recovery, exactly as for the ordinary renewal, so the proven record
// must come from the current key — then issues and binds a certificate, or
// hands back the current one to a retry.
func (s *Service) issueAfterExpiry(ctx context.Context, renewal registry.ExpiredRenewal, csr validatedCSR) (registry.AgentCertificateRecord, registry.Registration, error) {
	registration := renewal.Registration
	recordCAKeyHash, err := caPublicKeyHash(renewal.Record.CABundlePEM)
	if err != nil {
		return registry.AgentCertificateRecord{}, registration, status.Error(codes.DataLoss, "persisted agent certificate is invalid")
	}
	currentCAKeyHash, err := s.signer.currentCAPublicKeyHash()
	if err != nil {
		return registry.AgentCertificateRecord{}, registration, enrollmentStatusError(errAgentCAUnavailable)
	}
	if recordCAKeyHash != currentCAKeyHash {
		s.sessions.ApplyAgentCAKeyHash(currentCAKeyHash)
		return registry.AgentCertificateRecord{}, registration, s.refuseExpiredRenewal(registration.ClusterID, registry.ErrAgentCAKeyChanged)
	}
	if renewal.Current {
		return renewal.Record, registration, nil
	}
	candidate, err := s.signer.issue(registration.ClusterID, registration.RouteHost, csr)
	if err != nil {
		return registry.AgentCertificateRecord{}, registration, status.Error(codes.Internal, "agent certificate issuance failed")
	}
	candidateCAKeyHash, err := caPublicKeyHash(candidate.CABundlePEM)
	if err != nil {
		return registry.AgentCertificateRecord{}, registration, status.Error(codes.Internal, "agent certificate issuance failed")
	}
	if err := validateRenewalCAKeyHashes(recordCAKeyHash, candidateCAKeyHash, currentCAKeyHash); err != nil {
		return registry.AgentCertificateRecord{}, registration, s.refuseExpiredRenewal(registration.ClusterID, err)
	}
	candidate.IdentityRevision = registration.IdentityRevision
	candidate.LifecycleGeneration = registration.LifecycleGeneration
	certificate, bound, err := s.store.BindAgentCertificate(ctx, registration, candidate, s.maxCertificates)
	if err != nil {
		return registry.AgentCertificateRecord{}, registration, enrollmentStatusError(err)
	}
	s.logger.TypedWithFields(logpkg.LogTypeAuth, map[string]any{
		"cluster_id": bound.ClusterID, "expired_for": s.now().Sub(renewal.Record.ExpiresAt).Truncate(time.Second).String(),
	}).Info("Agent certificate renewed after expiry")
	return certificate, bound, nil
}

// refuseExpiredRenewal maps a refusal. Before the key is proven every refusal
// is one Unauthenticated answer and only a debug line — the caller is
// unauthenticated and must not fill the log; after it, the reason is named in
// the answer and logged as a warning, since only explicit recovery helps.
func (s *Service) refuseExpiredRenewal(clusterID string, err error) error {
	if errors.Is(err, registry.ErrInvalidAgentCertificate) {
		s.logger.TypedWithFields(logpkg.LogTypeAuth, map[string]any{"cluster_id": clusterID}).Debug("Agent renewal after expiry refused: identity not recognized")
		return status.Error(codes.Unauthenticated, "agent identity is not recognized")
	}
	mapped := enrollmentStatusError(err)
	if status.Code(mapped) == codes.FailedPrecondition {
		s.logger.TypedWithFields(logpkg.LogTypeAuth, map[string]any{
			"cluster_id": clusterID, "reason": status.Convert(mapped).Message(),
		}).Warn("Agent renewal after expiry refused")
	}
	return mapped
}

func (s *Service) now() time.Time {
	if s.clock == nil {
		return time.Now()
	}
	return s.clock.Now()
}
