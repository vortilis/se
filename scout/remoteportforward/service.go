// Package remoteportforward serves remote port-forward for SessionService
// (service.RemotePortForwardService): remote CreatePortForward with
// its authority admission and helper capability, the vorpf helper's
// AttachPortForward (attach.go), idempotent repeats of a creation (request.go),
// and the caller's remote sessions in List and Close. The sessions themselves
// are remotepf.Manager's; the creation steps shared with embedded
// port-forward come from service.PortForwardTargets.
package remoteportforward

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/core/session"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
	"vortilis.com/vorpilot/internal/enterprise/pfconfig"
	"vortilis.com/vorpilot/internal/enterprise/pftoken"
	"vortilis.com/vorpilot/internal/enterprise/remotepf"
	"vortilis.com/vorpilot/internal/identity"
	"vortilis.com/vorpilot/internal/service"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// defaultCapabilityTTL is the helper capability's lifetime when the pending
// attach timeout is off.
const defaultCapabilityTTL = 5 * time.Minute

// Tokens issues and checks the helper's capability for one session
// (*pftoken.TokenManager).
type Tokens interface {
	GeneratePortForwardToken(sessionID string, ttl time.Duration) (string, error)
	ValidatePortForwardToken(token string) (string, error)
}

var _ Tokens = (*pftoken.TokenManager)(nil)

// Config is what New builds the service from. Authority and Cache are nil on
// the main Scout and required on the scout-pf role.
type Config struct {
	Targets    service.PortForwardTargets
	Manager    *remotepf.Manager
	Tokens     Tokens
	Role       config.ProcessRole
	Runtime    pfconfig.Config
	InstanceID string
	Authority  remotepf.PortForwardAuthority
	Cache      remotepf.PolicyCache
	// OwnerCheck runs after a session registered: nil while the caller of ctx
	// still has the groups it created the session with, else the status
	// Create answers with, the session taken back. Nil: no
	// check.
	OwnerCheck func(ctx context.Context) error
}

// Service implements service.RemotePortForwardService.
type Service struct {
	targets    service.PortForwardTargets
	sessions   *session.SessionManager
	manager    *remotepf.Manager
	tokens     Tokens
	role       config.ProcessRole
	runtime    pfconfig.Config
	instanceID string
	authority  remotepf.PortForwardAuthority
	cache      remotepf.PolicyCache
	ownerCheck func(ctx context.Context) error
	logger     *logpkg.Logger
	// requests serializes CreatePortForward attempts that share an
	// idempotency key (request.go).
	requests requestLocks
}

var _ service.RemotePortForwardService = (*Service)(nil)

// New builds the service.
func New(cfg Config) (*Service, error) {
	if cfg.Manager == nil || cfg.Tokens == nil || cfg.Targets == (service.PortForwardTargets{}) || cfg.Targets.Sessions() == nil {
		return nil, fmt.Errorf("remote port-forward service requires a manager, a token manager and the session service")
	}
	if cfg.Role == pfconfig.Role && (cfg.Authority == nil || cfg.Cache == nil) {
		return nil, fmt.Errorf("port-forward role requires authority client and policy cache")
	}
	return &Service{
		targets: cfg.Targets, sessions: cfg.Targets.Sessions(), manager: cfg.Manager, tokens: cfg.Tokens,
		role: cfg.Role, runtime: cfg.Runtime, instanceID: cfg.InstanceID,
		authority: cfg.Authority, cache: cfg.Cache, ownerCheck: cfg.OwnerCheck, logger: cfg.Targets.Logger(),
	}, nil
}

// CreatePortForward creates a remote session waiting for its helper and
// answers with the helper's capability.
func (s *Service) CreatePortForward(ctx context.Context, req *pbv1.PortForwardRequest) (*pbv1.PortForwardResponse, error) {
	owner, err := s.owner(ctx)
	if err != nil {
		return nil, err
	}
	// A repeat of an attempt whose session still waits for its
	// helper gets that session back. A repeat registers nothing, so it needs no
	// admission fence; the fence below still precedes credential resolution.
	request, err := requestIdentity(req)
	if err != nil {
		return nil, err
	}
	if request.Key != "" {
		defer s.requests.lock(owner, request.Key)()
		// The wait for the lock does not watch ctx: give up here if the
		// client went away meanwhile.
		if err := context.Cause(ctx); err != nil {
			return nil, err
		}
		if response, found, err := s.repeated(ctx, req, owner, request); found {
			return response, err
		}
	}

	admissionFence := s.targets.BeginAdmission(req.ClusterName)
	defer admissionFence.Release()
	pfs, err := s.targets.NewSession(ctx, req, session.ModeRemote)
	if err != nil {
		return nil, err
	}
	admission, err := s.admit(ctx, owner, pfs.ID())
	if err != nil {
		return nil, err
	}
	registration := s.registration(ctx, owner, admission, admissionFence, request)
	token, tokenTTL, err := s.start(ctx, pfs, registration)
	if err != nil {
		if errors.Is(err, session.ErrCredentialRotated) {
			return nil, service.CredentialRotatedStatus()
		}
		return nil, err
	}
	// A refused session is taken back through the finalizer
	// (FinalizeReasonCredentialRotation, which also releases its lease).
	if err := s.targets.CheckAccess(ctx, req.ClusterName); err != nil {
		s.manager.Finalize(pfs.ID(), session.FinalizeReasonCredentialRotation)
		return nil, err
	}
	// Groups the owner lost while the session was being
	// created would otherwise outlive the closure that ran too early to see it.
	if s.ownerCheck != nil {
		if err := s.ownerCheck(ctx); err != nil {
			s.manager.Finalize(pfs.ID(), session.FinalizeReasonCredentialRotation)
			return nil, err
		}
	}
	return s.response(req, pfs, token, tokenTTL), nil
}

// response is the remote CreatePortForward answer: the helper's capability and
// where to attach.
func (s *Service) response(req *pbv1.PortForwardRequest, pfs *session.PortForwardSession, token string, tokenTTL time.Duration) *pbv1.PortForwardResponse {
	address := s.runtime.DataPlane.PublicServerAddress
	if strings.TrimSpace(address) == "" {
		address = "grpc://localhost:50051"
	}
	return &pbv1.PortForwardResponse{SessionId: pfs.ID(), Result: &pbv1.PortForwardResponse_Remote{Remote: &pbv1.RemoteSession{
		SessionId: pfs.ID(), Token: token, ServerAddress: address,
		ExpiresIn: int32(tokenTTL.Seconds()), LocalPort: req.LocalPort,
	}}}
}

// owner is the verified normalized owner of a remote session; on the scout-pf
// role the policy cache must allow the owner a new Create.
func (s *Service) owner(ctx context.Context) (string, error) {
	owner := normalizedOwner(ctx)
	if owner == "" {
		return "", status.Error(codes.Unauthenticated, "verified OIDC owner is required for remote port-forward")
	}
	if s.role != pfconfig.Role {
		return owner, nil
	}
	if s.cache == nil {
		return "", status.Error(codes.Unavailable, "port-forward authority is unavailable")
	}
	if err := s.cache.CheckNew(ctx, remotepf.NewOperationCheck{Operation: remotepf.NewOperationCreate, NormalizedOwner: owner}); err != nil {
		return "", s.mapAuthorityError(err)
	}
	return owner, nil
}

func (s *Service) admit(ctx context.Context, owner, sessionID string) (*controlv1.AdmitPortForwardResponse, error) {
	if s.authority == nil {
		return nil, nil
	}
	admission, err := s.authority.AdmitPortForward(ctx, &controlv1.AdmitPortForwardRequest{
		PfInstanceId: s.instanceID, CreateRequestId: uuid.NewString(),
		NormalizedOwner: owner, ProposedSessionId: sessionID,
	})
	if err != nil {
		return nil, s.authorityUnavailable(err)
	}
	if admission.GetDecision() != controlv1.PortForwardPolicyDecision_PORT_FORWARD_POLICY_DECISION_ALLOW || admission.GetLease() == nil {
		if admission.GetReason() == controlv1.PortForwardPolicyReason_PORT_FORWARD_POLICY_REASON_SEAT_LIMIT {
			return nil, status.Error(codes.ResourceExhausted, "port-forward seat limit reached")
		}
		return nil, status.Error(codes.PermissionDenied, "port-forward admission denied")
	}
	return admission, nil
}

// registration gathers the facts the manager records: the lease, the fence,
// the owner's groups and the request key.
func (s *Service) registration(ctx context.Context, owner string, admission *controlv1.AdmitPortForwardResponse, fence *session.SessionAdmission, request remotepf.Request) remotepf.Registration {
	registration := remotepf.Registration{NormalizedOwner: owner, Admission: fence, Request: request}
	if admission != nil {
		registration.LeaseID = admission.GetLease().GetLeaseId()
		registration.AuthorityEpoch = admission.GetAuthorityEpoch()
		registration.OwnerGeneration = admission.GetLease().GetOwnerGeneration()
	}
	caller := s.targets.CallerOwner(ctx)
	registration.OwnerUser, registration.OwnerGroups = caller.User, caller.Groups
	return registration
}

// start issues the helper capability, then starts and publishes the session.
// Setup stays owned by the Create RPC until every fallible check has completed;
// only the manager's registration transfers the session to a background
// lifetime. Every failure before it releases the admitted lease.
func (s *Service) start(ctx context.Context, pfs *session.PortForwardSession, registration remotepf.Registration) (string, time.Duration, error) {
	tokenTTL := s.runtime.DataPlane.PendingAttachTimeout
	if tokenTTL <= 0 {
		tokenTTL = defaultCapabilityTTL
	}
	if err := context.Cause(ctx); err != nil {
		s.releaseAdmission(pfs.ID(), registration)
		return "", 0, err
	}
	token, err := s.tokens.GeneratePortForwardToken(pfs.ID(), tokenTTL)
	if err != nil {
		s.releaseAdmission(pfs.ID(), registration)
		return "", 0, fmt.Errorf("failed to generate JWT token: %w", err)
	}
	if err := pfs.Start(); err != nil {
		s.releaseAdmission(pfs.ID(), registration)
		return "", 0, fmt.Errorf("failed to start remote port-forward: %w", err)
	}
	rollback := func() {
		_ = pfs.Stop()
		s.releaseAdmission(pfs.ID(), registration)
	}
	if err := context.Cause(ctx); err != nil {
		rollback()
		return "", 0, err
	}
	if err := s.manager.RegisterAdmitted(ctx, pfs, registration); err != nil {
		rollback()
		return "", 0, s.mapRegistrationError(err)
	}
	return token, tokenTTL, nil
}

func (s *Service) mapRegistrationError(err error) error {
	switch {
	case errors.Is(err, remotepf.ErrSessionLimit):
		return status.Error(codes.ResourceExhausted, remotepf.ErrSessionLimit.Error())
	case errors.Is(err, remotepf.ErrOwnerLimit):
		return status.Error(codes.ResourceExhausted, remotepf.ErrOwnerLimit.Error())
	case errors.Is(err, remotepf.ErrAuthorityStale), errors.Is(err, remotepf.ErrPolicyDenied):
		return s.mapAuthorityError(err)
	default:
		return fmt.Errorf("failed to register remote port-forward session: %w", err)
	}
}

func (s *Service) releaseAdmission(sessionID string, registration remotepf.Registration) {
	if s.authority == nil || registration.LeaseID == "" {
		return
	}
	timeout := s.runtime.Authority.RPCTimeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	rollbackCtx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	_, _ = s.authority.ReleasePortForward(rollbackCtx, &controlv1.ReleasePortForwardRequest{PfInstanceId: s.instanceID, AuthorityEpoch: registration.AuthorityEpoch, SessionId: sessionID, LeaseId: registration.LeaseID})
}

// authorityUnavailable is what the user gets when the authority does not answer;
// err names the hub's internal addresses and goes to the log.
func (s *Service) authorityUnavailable(err error) error {
	if s.logger != nil {
		s.logger.TypedWarnf(logpkg.LogTypeSession, "port-forward authority: %v", err)
	}
	return status.Error(codes.Unavailable, "the hub cannot check port-forwards right now; try again in a moment")
}

func (s *Service) mapAuthorityError(err error) error {
	switch {
	case errors.Is(err, remotepf.ErrAuthorityStale):
		return status.Error(codes.Unavailable, "port-forward authority is stale")
	case errors.Is(err, remotepf.ErrPolicyDenied):
		return status.Error(codes.PermissionDenied, "port-forward policy denied the operation")
	default:
		return s.authorityUnavailable(err)
	}
}

// ListPortForwardSessions returns the caller's remote sessions. On the scout-pf
// role, which serves only remote sessions, a caller without an owner identity
// is refused.
func (s *Service) ListPortForwardSessions(ctx context.Context, req *pbv1.ListPortForwardSessionsRequest) ([]*pbv1.PortForwardSessionInfo, error) {
	owner := normalizedOwner(ctx)
	if s.role == pfconfig.Role && owner == "" {
		return nil, status.Error(codes.Unauthenticated, "verified OIDC owner is required")
	}
	listed := s.manager.ListForOwner(owner)
	infos := make([]*pbv1.PortForwardSessionInfo, 0, len(listed))
	for _, entry := range listed {
		if !s.targets.Matches(entry.Session, req) {
			continue
		}
		info := s.targets.SessionInfo(entry.Session)
		info.RemoteState = string(entry.State)
		infos = append(infos, info)
	}
	return infos, nil
}

// CloseSession closes the caller's remote session. On the scout-pf role every
// close is this service's; elsewhere only the IDs published as external are.
func (s *Service) CloseSession(ctx context.Context, req *pbv1.CloseSessionRequest) (*pbv1.CloseSessionResponse, bool, error) {
	owner := normalizedOwner(ctx)
	if s.role == pfconfig.Role {
		if refusal, err := s.portForwardRoleRefusal(owner, req.SessionId); refusal != nil || err != nil {
			return refusal, true, err
		}
	} else if !s.sessions.IsExternal(req.SessionId) {
		return nil, false, nil
	}
	if err := s.manager.CloseForOwner(req.SessionId, owner); err != nil {
		return &pbv1.CloseSessionResponse{Success: false, Message: fmt.Sprintf("Failed to close session: %v", err)}, true, nil
	}
	return &pbv1.CloseSessionResponse{Success: true, Message: fmt.Sprintf("Session %s closed successfully", req.SessionId)}, true, nil
}

// portForwardRoleRefusal is the scout-pf role's answer before an owner close:
// no owner identity, or a session that is not a live remote one. A remote
// session disappears once it expires or is finalized; a client with a stale
// list must learn that, not a type mismatch. nil, nil lets the close proceed.
func (s *Service) portForwardRoleRefusal(owner, sessionID string) (*pbv1.CloseSessionResponse, error) {
	if owner == "" {
		return nil, status.Error(codes.Unauthenticated, "verified OIDC owner is required")
	}
	if s.manager.IsRemote(sessionID) {
		return nil, nil
	}
	if _, err := s.sessions.Find(sessionID); err != nil {
		return &pbv1.CloseSessionResponse{Success: false, Message: "session not found or already closed"}, nil
	}
	return &pbv1.CloseSessionResponse{Success: false, Message: "session is not a remote port-forward session"}, nil
}

// normalizedOwner is the caller's OIDC user as a remote session owner.
func normalizedOwner(ctx context.Context) string {
	return strings.ToLower(strings.TrimSpace(identity.UserFromContext(ctx)))
}
