// service.go implements the isolated agent bootstrap unary API.
package enrollment

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/utils/clock"
	"vortilis.com/vorpilot/internal/enterprise/agentconfig"
	agentv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/agent/v1"
	"vortilis.com/vorpilot/internal/enterprise/registry"
	"vortilis.com/vorpilot/internal/enterprise/tunnelwire"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

var errAgentCAUnavailable = errors.New("agent CA is unavailable")

type enrollmentStore interface {
	Resolve(context.Context, registry.ResolveRequest) (registry.Registration, bool, error)
	registry.EnrollmentStore
	registry.AgentIdentityStore
	registry.AgentExpiredRenewalStore
	registry.AccessCredentialPublisher
	registry.AccessCredentialReconciler
}

// Service validates token/CSR proof, resolves durable identity, and persists
// the issued public certificate metadata. It never activates data-plane access.
type Service struct {
	agentv1.UnimplementedAgentEnrollmentServiceServer
	store           enrollmentStore
	signer          *fileSigner
	maxCertificates int
	// expiredRenewalGrace bounds RenewExpiredCertificate (expired_renewal.go);
	// zero refuses it.
	expiredRenewalGrace time.Duration
	sessions            *registry.AgentSessionCoordinator
	clock               clock.WithTicker
	logger              *logpkg.Logger
	// upgradeMarks and liveTunnels keep the "agent upgrade required" mark
	// (EnableAgentUpgradeMarks); nil leaves the mark alone.
	upgradeMarks agentUpgradeMarkStore
	liveTunnels  liveTunnelView
}

// agentUpgradeMarkStore writes the durable mark (registry.KubernetesStore).
type agentUpgradeMarkStore interface {
	SetAgentUpgradeRequired(ctx context.Context, clusterID string, required bool) (bool, error)
}

// liveTunnelView tells whether this replica holds a tunnel of the current
// protocol for a cluster (registry.LiveRegistry).
type liveTunnelView interface {
	HasCluster(clusterID string) bool
}

// EnableAgentUpgradeMarks makes WatchLifecycle keep the "agent upgrade
// required" mark from the tunnel protocol the agent reports.
func (s *Service) EnableAgentUpgradeMarks(store agentUpgradeMarkStore, live liveTunnelView) {
	s.upgradeMarks, s.liveTunnels = store, live
}

// NewService constructs the gateway agent identity service.
func NewService(store enrollmentStore, sessions *registry.AgentSessionCoordinator, cfg agentconfig.AgentEnrollmentConfig, logger *logpkg.Logger) (*Service, error) {
	if store == nil || sessions == nil || logger == nil {
		return nil, fmt.Errorf("enrollment store, session coordinator, and logger are required")
	}
	signer, err := newFileSigner(cfg.AgentCACertFile, cfg.AgentCAKeyFile, cfg.AgentCertificateTTL, cfg.MaxCSRBytes)
	if err != nil {
		return nil, err
	}
	service := &Service{
		store: store, signer: signer, maxCertificates: cfg.MaxCertificatesPerCluster, expiredRenewalGrace: cfg.AgentExpiredRenewalGrace,
		sessions: sessions, clock: clock.RealClock{}, logger: logger,
	}
	caKeyHash, err := signer.currentCAPublicKeyHash()
	if err != nil {
		return nil, fmt.Errorf("initialize agent CA key fence: %w", err)
	}
	sessions.ApplyAgentCAKeyHash(caKeyHash)
	store.SetCurrentAgentCAKeyHash(caKeyHash)
	return service, nil
}

// Bootstrap returns a cluster-bound certificate and leaves the registration's
// phase as it is: Pending for a new cluster, which the first tunnel activates.
// Invalid/revoked/expired tokens intentionally share one response.
func (s *Service) Bootstrap(ctx context.Context, request *agentv1.BootstrapRequest) (*agentv1.BootstrapResponse, error) {
	if request == nil {
		return nil, status.Error(codes.InvalidArgument, "request is required")
	}
	if len(request.GetToken()) == 0 || len(request.GetToken()) > 256 {
		return nil, status.Error(codes.Unauthenticated, "enrollment token is invalid")
	}
	if !validClusterFingerprint(request.GetClusterFingerprint()) {
		return nil, status.Error(codes.InvalidArgument, "cluster_fingerprint has an unsupported format")
	}
	csr, err := s.signer.validateCSR(request.GetCsrDer())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	resolveRequest := registry.ResolveRequest{
		InstallationID: request.GetInstallationId(), ClusterFingerprint: request.GetClusterFingerprint(), DisplayName: request.GetDisplayName(),
	}
	resolveRequest, err = registry.ValidateResolveRequest(resolveRequest)
	if err != nil {
		return nil, enrollmentStatusError(err)
	}
	authorization, err := s.store.AuthorizeEnrollment(ctx, request.GetToken(), resolveRequest.InstallationID, resolveRequest.ClusterFingerprint)
	if err != nil {
		return nil, enrollmentStatusError(err)
	}
	var registration registry.Registration
	if authorization.Kind == registry.EnrollmentTokenKindRecovery {
		registration, err = s.store.RecoverRegistration(ctx, authorization.RecoveryClusterID, registry.RecoveryRequest{
			ResolveRequest:              resolveRequest,
			ExpectedIdentityRevision:    authorization.RecoveryIdentityRevision,
			ExpectedLifecycleGeneration: authorization.RecoveryLifecycleGeneration,
		})
	} else {
		registration, _, err = s.store.Resolve(ctx, resolveRequest)
	}
	if err != nil {
		return nil, enrollmentStatusError(err)
	}
	if authorization.Kind == registry.EnrollmentTokenKindRecovery {
		s.sessions.ApplyRegistration(registration)
	}
	candidate, err := s.signer.issue(registration.ClusterID, registration.RouteHost, csr)
	if err != nil {
		return nil, status.Error(codes.Internal, "agent certificate issuance failed")
	}
	candidate.IdentityRevision = registration.IdentityRevision
	candidate.LifecycleGeneration = registration.LifecycleGeneration
	certificate, registration, err := s.store.BindAgentCertificate(ctx, registration, candidate, s.maxCertificates)
	if err != nil {
		return nil, enrollmentStatusError(err)
	}
	s.logger.TypedWithFields(logpkg.LogTypeAuth, map[string]any{
		"cluster_id": registration.ClusterID,
		"token_id":   authorization.TokenID,
		"recovery":   authorization.Kind == registry.EnrollmentTokenKindRecovery,
	}).Info("Agent bootstrap issued an identity")
	return &agentv1.BootstrapResponse{
		ClusterId: registration.ClusterID, RouteHost: registration.RouteHost,
		CertificatePem: append([]byte(nil), certificate.CertificatePEM...), CaBundlePem: append([]byte(nil), certificate.CABundlePEM...),
		ExpiresAt: timestamppb.New(certificate.ExpiresAt), Phase: string(registration.Phase),
		IdentityRevision: registration.IdentityRevision, LifecycleGeneration: registration.LifecycleGeneration,
	}, nil
}

// RenewCertificate rotates an authenticated current identity without changing
// its durable trust epoch. A repeated CSR remains idempotent in the store.
func (s *Service) RenewCertificate(ctx context.Context, request *agentv1.RenewCertificateRequest) (*agentv1.RenewCertificateResponse, error) {
	if request == nil {
		return nil, status.Error(codes.InvalidArgument, "request is required")
	}
	_, principal, registration, err := s.authenticate(ctx)
	if err != nil {
		return nil, enrollmentStatusError(err)
	}
	csr, err := s.signer.validateCSR(request.GetCsrDer())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	candidate, err := s.signer.issue(registration.ClusterID, registration.RouteHost, csr)
	if err != nil {
		return nil, status.Error(codes.Internal, "agent certificate issuance failed")
	}
	candidateCAKeyHash, err := caPublicKeyHash(candidate.CABundlePEM)
	if err != nil {
		return nil, status.Error(codes.Internal, "agent certificate issuance failed")
	}
	currentCAKeyHash, currentErr := s.signer.currentCAPublicKeyHash()
	if currentErr != nil {
		return nil, enrollmentStatusError(errAgentCAUnavailable)
	}
	if err := validateRenewalCAKeyHashes(principal.CAKeyHash, candidateCAKeyHash, currentCAKeyHash); err != nil {
		s.sessions.ApplyAgentCAKeyHash(currentCAKeyHash)
		return nil, enrollmentStatusError(err)
	}
	candidate.IdentityRevision = registration.IdentityRevision
	candidate.LifecycleGeneration = registration.LifecycleGeneration
	certificate, registration, err := s.store.BindAgentCertificate(ctx, registration, candidate, s.maxCertificates)
	if err != nil {
		return nil, enrollmentStatusError(err)
	}
	renewAfter, err := certificateRenewAfter(certificate.CertificatePEM)
	if err != nil {
		return nil, status.Error(codes.DataLoss, "persisted agent certificate is invalid")
	}
	return &agentv1.RenewCertificateResponse{
		ClusterId: registration.ClusterID, RouteHost: registration.RouteHost,
		CertificatePem: append([]byte(nil), certificate.CertificatePEM...), CaBundlePem: append([]byte(nil), certificate.CABundlePEM...),
		ExpiresAt: timestamppb.New(certificate.ExpiresAt), RenewAfter: timestamppb.New(renewAfter), Phase: string(registration.Phase),
		IdentityRevision: registration.IdentityRevision, LifecycleGeneration: registration.LifecycleGeneration,
	}, nil
}

func validateRenewalCAKeyHashes(authenticated, candidate, current string) error {
	if authenticated == "" || candidate != authenticated || current != authenticated {
		return registry.ErrAgentCAKeyChanged
	}
	return nil
}

// PublishAccessCredential accepts only local Kubernetes API material from a
// currently authenticated agent. Identity, route, and trust epochs are derived
// exclusively from the certificate and durable registration.
func (s *Service) PublishAccessCredential(ctx context.Context, request *agentv1.PublishAccessCredentialRequest) (*agentv1.PublishAccessCredentialResponse, error) {
	if request == nil || request.GetExpiresAt() == nil {
		return nil, status.Error(codes.InvalidArgument, "access credential and expiry are required")
	}
	if err := request.GetExpiresAt().CheckValid(); err != nil {
		return nil, status.Error(codes.InvalidArgument, "access credential expiry is invalid")
	}
	_, principal, _, err := s.authenticate(ctx)
	if err != nil {
		return nil, enrollmentStatusError(err)
	}
	credential, err := s.store.PublishAccessCredential(ctx, principal, registry.AccessCredentialInput{
		APIHost: request.GetApiHost(), APIPort: request.GetApiPort(), TLSServerName: request.GetTlsServerName(),
		CABundlePEM: request.GetCaBundlePem(), BearerToken: request.GetBearerToken(),
		ExpiresAt: request.GetExpiresAt().AsTime(), Audience: request.GetAudience(),
	})
	if err != nil {
		return nil, enrollmentStatusError(err)
	}
	return &agentv1.PublishAccessCredentialResponse{
		ClusterId: credential.ClusterID, AccessRevision: credential.AccessRevision,
		IdentityRevision: credential.IdentityRevision, LifecycleGeneration: credential.LifecycleGeneration,
		ExpiresAt: timestamppb.New(credential.ExpiresAt),
	}, nil
}

// WatchLifecycle holds the replica-local control session for one authenticated
// agent instance. Durable state is rechecked after provisional admission.
func (s *Service) WatchLifecycle(request *agentv1.WatchLifecycleRequest, stream agentv1.AgentEnrollmentService_WatchLifecycleServer) error {
	if request == nil {
		return status.Error(codes.InvalidArgument, "request is required")
	}
	ctx := stream.Context()
	certificate, principal, registration, err := s.authenticate(ctx)
	if err != nil {
		return enrollmentStatusError(err)
	}
	currentRegistration := registration
	session, err := s.sessions.Admit(ctx, principal, request.GetInstanceId(), func(recheckCtx context.Context) (registry.AgentPrincipal, registry.Registration, error) {
		rechecked, current, recheckErr := s.authenticateCertificate(recheckCtx, certificate)
		if recheckErr == nil {
			currentRegistration = current
		}
		return rechecked, current, recheckErr
	})
	if err != nil {
		return enrollmentStatusError(err)
	}
	defer session.Close()
	expiry, err := s.sessionExpiryTimer(session.Principal())
	if err != nil {
		return enrollmentStatusError(registry.ErrInvalidAgentCertificate)
	}
	defer expiry.Stop()
	if err := stream.Send(&agentv1.WatchLifecycleResponse{
		ClusterId: currentRegistration.ClusterID, Phase: string(currentRegistration.Phase),
		IdentityRevision: currentRegistration.IdentityRevision, LifecycleGeneration: currentRegistration.LifecycleGeneration,
	}); err != nil {
		return err
	}
	s.observeTunnelProtocol(ctx, currentRegistration, request.GetTunnelProtocol())
	select {
	case <-ctx.Done():
		return nil
	case <-session.Done():
		return enrollmentStatusError(session.Err())
	case <-expiry.C():
		return enrollmentStatusError(registry.ErrInvalidAgentCertificate)
	}
}

// observeTunnelProtocol keeps the "agent upgrade required" mark. An agent
// that reports no tunnel protocol is older than this hub's tunnel: mark its
// registration, unless this replica already holds a tunnel of the current
// protocol for the cluster — then a new agent Pod is up next to the old one
// (a rollout), and the cluster is reachable. The live view is read again after
// the write: a tunnel admitted meanwhile clears the mark itself only if it
// read the registration after the write, so the later of the two clears it.
// An agent that reports the protocol clears the mark. registration is the
// fresh read of the stream's admission, so the common case writes nothing.
func (s *Service) observeTunnelProtocol(ctx context.Context, registration registry.Registration, protocol agentv1.TunnelProtocolVersion) {
	if s.upgradeMarks == nil || s.liveTunnels == nil {
		return
	}
	required := protocol == agentv1.TunnelProtocolVersion_TUNNEL_PROTOCOL_VERSION_UNSPECIFIED
	if required == registration.AgentUpgradeRequired || required && s.liveTunnels.HasCluster(registration.ClusterID) {
		return
	}
	markCtx, cancel := context.WithTimeout(ctx, agentUpgradeMarkTimeout)
	defer cancel()
	changed, err := s.upgradeMarks.SetAgentUpgradeRequired(markCtx, registration.ClusterID, required)
	if err == nil && required && s.liveTunnels.HasCluster(registration.ClusterID) {
		_, err = s.upgradeMarks.SetAgentUpgradeRequired(markCtx, registration.ClusterID, false)
		changed = false
	}
	entry := s.logger.TypedWithFields(logpkg.LogTypeAuth, map[string]any{"cluster_id": registration.ClusterID})
	switch {
	case err != nil:
		entry.WithField("error", err.Error()).Warn("Agent upgrade mark could not be updated")
	case changed && required:
		entry.Warn("Agent runs an older tunnel protocol than this hub; marked as needing an upgrade")
	case changed:
		entry.Info("Agent upgrade mark cleared")
	}
}

// agentUpgradeMarkTimeout bounds the mark's write; the lifecycle stream it
// runs on does not depend on it.
const agentUpgradeMarkTimeout = 10 * time.Second

// RunAgentCAKeyFence closes established streams after projected agent CA key
// replacement. Routine same-key CA certificate renewal leaves them intact.
func (s *Service) RunAgentCAKeyFence(ctx context.Context, retryDelay time.Duration, pageSize int64) error {
	if retryDelay <= 0 || pageSize <= 0 {
		return fmt.Errorf("agent CA key retry delay and reconciliation page size must be positive")
	}
	monitorClock := s.clock
	if monitorClock == nil {
		monitorClock = clock.RealClock{}
	}
	lastHash, err := s.initializeAgentCAKeyFence(ctx, pageSize)
	if err != nil {
		return err
	}
	ticker := monitorClock.NewTicker(retryDelay)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C():
			lastHash = s.refreshAgentCAKeyFence(ctx, lastHash, pageSize)
		}
	}
}

func (s *Service) initializeAgentCAKeyFence(ctx context.Context, pageSize int64) (string, error) {
	hash, err := s.signer.currentCAPublicKeyHash()
	if err != nil {
		hash = ""
	}
	s.sessions.ApplyAgentCAKeyHash(hash)
	if s.store == nil {
		return hash, nil
	}
	s.store.SetCurrentAgentCAKeyHash(hash)
	if hash == "" {
		return hash, nil
	}
	if err := s.store.ReconcileAccessCredentials(ctx, pageSize); err != nil {
		return "", fmt.Errorf("initial access credential reconciliation: %w", err)
	}
	return hash, nil
}

func (s *Service) refreshAgentCAKeyFence(ctx context.Context, lastHash string, pageSize int64) string {
	currentHash, err := s.signer.currentCAPublicKeyHash()
	if err != nil {
		return s.markAgentCAUnavailable(lastHash, err)
	}
	s.sessions.ApplyAgentCAKeyHash(currentHash)
	if s.store != nil {
		s.store.SetCurrentAgentCAKeyHash(currentHash)
	}
	if currentHash == lastHash {
		return lastHash
	}
	if s.store != nil {
		if err := s.store.ReconcileAccessCredentials(ctx, pageSize); err != nil {
			s.logger.TypedWithFields(logpkg.LogTypeAuth, map[string]any{"error": err.Error()}).Warn("Agent CA access credential invalidation failed; retrying")
			return lastHash
		}
	}
	s.logger.TypedInfo(logpkg.LogTypeAuth, "Agent CA key fence changed; stale lifecycle sessions closed")
	return currentHash
}

func (s *Service) markAgentCAUnavailable(lastHash string, err error) string {
	if lastHash == "" {
		return ""
	}
	s.sessions.ApplyAgentCAKeyHash("")
	if s.store != nil {
		s.store.SetCurrentAgentCAKeyHash("")
	}
	s.logger.TypedWithFields(logpkg.LogTypeAuth, map[string]any{"error": err.Error()}).Warn("Agent CA key fence became unavailable")
	return ""
}

func (s *Service) sessionExpiryTimer(principal registry.AgentPrincipal) (clock.Timer, error) {
	sessionClock := s.clock
	if sessionClock == nil {
		sessionClock = clock.RealClock{}
	}
	remaining := principal.ExpiresAt.Sub(sessionClock.Now())
	if remaining <= 0 {
		return nil, registry.ErrInvalidAgentCertificate
	}
	return sessionClock.NewTimer(remaining), nil
}

func (s *Service) authenticate(ctx context.Context) (*x509.Certificate, registry.AgentPrincipal, registry.Registration, error) {
	connection, ok := peer.FromContext(ctx)
	if !ok {
		return nil, registry.AgentPrincipal{}, registry.Registration{}, registry.ErrInvalidAgentCertificate
	}
	tlsInfo, ok := connection.AuthInfo.(credentials.TLSInfo)
	if !ok || len(tlsInfo.State.PeerCertificates) == 0 || len(tlsInfo.State.VerifiedChains) == 0 || len(tlsInfo.State.VerifiedChains[0]) == 0 {
		return nil, registry.AgentPrincipal{}, registry.Registration{}, registry.ErrInvalidAgentCertificate
	}
	certificate := tlsInfo.State.PeerCertificates[0]
	if !certificate.Equal(tlsInfo.State.VerifiedChains[0][0]) {
		return nil, registry.AgentPrincipal{}, registry.Registration{}, registry.ErrInvalidAgentCertificate
	}
	principal, registration, err := s.authenticateCertificate(ctx, certificate)
	return certificate, principal, registration, err
}

func (s *Service) authenticateCertificate(ctx context.Context, certificate *x509.Certificate) (registry.AgentPrincipal, registry.Registration, error) {
	principal, registration, err := s.store.AuthenticateAgentCertificate(ctx, certificate)
	if err != nil {
		return registry.AgentPrincipal{}, registry.Registration{}, err
	}
	currentCAKeyHash, err := s.signer.currentCAPublicKeyHash()
	if err != nil {
		return registry.AgentPrincipal{}, registry.Registration{}, errAgentCAUnavailable
	}
	if principal.CAKeyHash != currentCAKeyHash {
		s.sessions.ApplyAgentCAKeyHash(currentCAKeyHash)
		return registry.AgentPrincipal{}, registry.Registration{}, registry.ErrAgentCAKeyChanged
	}
	return principal, registration, nil
}

func enrollmentStatusError(err error) error {
	if mapped := agentSessionStatusError(err); mapped != nil {
		return mapped
	}
	if mapped := accessCredentialEnrollmentStatusError(err); mapped != nil {
		return mapped
	}
	if mapped := agentIdentityEnrollmentStatusError(err); mapped != nil {
		return mapped
	}
	switch {
	case errors.Is(err, registry.ErrInvalidEnrollmentToken):
		return status.Error(codes.Unauthenticated, "enrollment token is invalid")
	case errors.Is(err, registry.ErrEnrollmentTokenExhausted):
		return status.Error(codes.ResourceExhausted, "enrollment authorization limit reached")
	case errors.Is(err, registry.ErrAgentCertificateLimit):
		return status.Error(codes.ResourceExhausted, "agent certificate limit reached")
	case errors.Is(err, registry.ErrInvalidRegistrationInput):
		return status.Error(codes.InvalidArgument, err.Error())
	case errors.Is(err, registry.ErrRegistryInvariant):
		return status.Error(codes.DataLoss, "remote cluster registry state is inconsistent")
	case apierrors.IsNotFound(err):
		return status.Error(codes.NotFound, "registration was not found")
	case apierrors.IsConflict(err), apierrors.IsAlreadyExists(err):
		return status.Error(codes.Aborted, "concurrent enrollment update; retry")
	case apierrors.IsForbidden(err):
		return status.Error(codes.PermissionDenied, "registry storage access denied")
	case apierrors.IsTimeout(err), apierrors.IsServerTimeout(err), apierrors.IsServiceUnavailable(err):
		return status.Error(codes.Unavailable, "registry storage is unavailable")
	default:
		if err == nil {
			return nil
		}
		return status.Error(codes.Internal, "agent enrollment failed")
	}
}

func agentIdentityEnrollmentStatusError(err error) error {
	switch {
	case errors.Is(err, registry.ErrRecoveryFingerprint), errors.Is(err, registry.ErrIdentityConflict):
		return status.Error(codes.FailedPrecondition, "agent identity does not match the existing registration")
	case errors.Is(err, registry.ErrInstallationRemoved):
		return status.Error(codes.FailedPrecondition, registry.ErrInstallationRemoved.Error())
	case errors.Is(err, registry.ErrStaleAgentIdentity):
		return status.Error(codes.Aborted, "agent identity changed during enrollment; retry")
	case errors.Is(err, registry.ErrStaleAgentLifecycle):
		return status.Error(codes.Aborted, "agent lifecycle changed during enrollment; request a new recovery authorization")
	case errors.Is(err, registry.ErrAgentAccessRevoked), errors.Is(err, registry.ErrAgentCertificateCurrent),
		errors.Is(err, registry.ErrExpiredRenewalDisabled), errors.Is(err, registry.ErrExpiredRenewalGrace):
		return status.Error(codes.FailedPrecondition, err.Error())
	default:
		return nil
	}
}

func accessCredentialEnrollmentStatusError(err error) error {
	switch {
	case errors.Is(err, registry.ErrAccessCredentialNotNewer):
		// Still Aborted, as for any stale rotation: an older agent reads the
		// code alone. A current one reads the reason and tries again later
		// without counting it as a failure (remoteagent writer.go).
		return tunnelwire.Error(codes.Aborted, tunnelwire.ReasonAccessCredentialNotNewer,
			"access credential rotation is stale: the new credential expires no later than the current one")
	case errors.Is(err, registry.ErrAccessCredentialStale):
		return status.Error(codes.Aborted, "access credential rotation is stale")
	case errors.Is(err, registry.ErrAccessCredentialRevoked):
		return status.Error(codes.FailedPrecondition, "access credential epoch is tombstoned")
	case errors.Is(err, registry.ErrAccessRegistrationReplaced):
		return status.Error(codes.FailedPrecondition, "access credential registration incarnation changed")
	default:
		return nil
	}
}

func agentSessionStatusError(err error) error {
	switch {
	case errors.Is(err, context.Canceled):
		return status.Error(codes.Canceled, "agent request was canceled")
	case errors.Is(err, context.DeadlineExceeded):
		return status.Error(codes.DeadlineExceeded, "agent request deadline exceeded")
	case errors.Is(err, registry.ErrInvalidAgentCertificate):
		return status.Error(codes.Unauthenticated, "agent certificate is not current")
	case errors.Is(err, registry.ErrAgentCAKeyChanged):
		return status.Error(codes.FailedPrecondition, "agent CA key changed; explicit recovery is required")
	case errors.Is(err, errAgentCAUnavailable):
		return status.Error(codes.Unavailable, "agent CA is unavailable")
	case errors.Is(err, registry.ErrAgentSessionNotReady):
		return status.Error(codes.Unavailable, "agent lifecycle reconciliation is not ready")
	case errors.Is(err, registry.ErrAgentSessionReplaced):
		return status.Error(codes.Aborted, "agent lifecycle session was replaced")
	case errors.Is(err, registry.ErrAgentSessionLifecycle):
		return status.Error(codes.FailedPrecondition, "agent lifecycle epoch changed")
	case errors.Is(err, registry.ErrLiveClusterLimit), errors.Is(err, registry.ErrLiveInstanceLimit):
		return status.Error(codes.ResourceExhausted, "agent lifecycle session limit reached")
	default:
		return nil
	}
}
