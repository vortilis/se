// agent_enrollment.go implements the public leader-owned OIDC-admin facade for
// gateway-owned enrollment token management. Every method requires an OIDC
// admin; the cluster visibility policy never opens these to a group.
// RemoveAgentRegistration also drops the removed cluster's visibility entry
// through an optional hook (SetVisibilityRemover). SetAgentDisplayName is the
// hub's rename of an agent cluster. hub registers it through app.Registrar.
package rpc

import (
	"context"
	"fmt"
	"sync/atomic"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
	sescoutv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/oidcconfig"
	"vortilis.com/vorpilot/internal/enterprise/registry"
	"vortilis.com/vorpilot/internal/enterprise/visibility"
	"vortilis.com/vorpilot/internal/identity"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// AgentEnrollmentAdminService forwards authorized operations over internal mTLS.
type AgentEnrollmentAdminService struct {
	sescoutv1.UnimplementedAgentEnrollmentAdminServiceServer
	client  registry.EnrollmentAdminClient
	oidcCfg *oidcconfig.Config
	// groupPrefix is the impersonation group prefix the agent's default
	// bindings must carry (impersonationconfig.Config.GroupPrefix).
	groupPrefix string
	logger      *logpkg.Logger
	// visibilityHook is the optional cleanup of a removed cluster's
	// visibility entry (SetVisibilityRemover); nil = no cleanup.
	visibilityHook atomic.Pointer[visibilityRemoveHook]
}

// ClusterVisibilityRemover is the slice of *visibility.Store the
// RemoveAgentRegistration hook uses.
type ClusterVisibilityRemover interface {
	DeleteIf(ctx context.Context, clusterID string, provider visibility.Provider) (bool, error)
}

type visibilityRemoveHook struct {
	remover ClusterVisibilityRemover
	timeout time.Duration
}

// SetVisibilityRemover installs the visibility hook of RemoveAgentRegistration:
// after the registry removed a registration, its agent entry in the
// visibility policy is deleted too, so the policy leaves with the cluster and
// a later cluster never inherits it. timeout is the hook's own budget
// (SCOUT_CLUSTER_VISIBILITY_WRITE_TIMEOUT); the request's remaining deadline
// bounds it further. A nil remover (untyped) removes the hook.
func (s *AgentEnrollmentAdminService) SetVisibilityRemover(remover ClusterVisibilityRemover, timeout time.Duration) error {
	if remover == nil {
		s.visibilityHook.Store(nil)
		return nil
	}
	if timeout <= 0 {
		return fmt.Errorf("visibility remover timeout must be positive, got %s", timeout)
	}
	s.visibilityHook.Store(&visibilityRemoveHook{remover: remover, timeout: timeout})
	return nil
}

// NewAgentEnrollmentAdminService constructs the protected admin facade.
// groupPrefix is the hub's impersonation group prefix, which the install
// parameters hand to new agents.
func NewAgentEnrollmentAdminService(client registry.EnrollmentAdminClient, oidcCfg *oidcconfig.Config, groupPrefix string, logger *logpkg.Logger) (*AgentEnrollmentAdminService, error) {
	if client == nil || oidcCfg == nil || logger == nil {
		return nil, fmt.Errorf("agent enrollment admin client, OIDC config, and logger are required")
	}
	return &AgentEnrollmentAdminService{client: client, oidcCfg: oidcCfg, groupPrefix: groupPrefix, logger: logger}, nil
}

// CreateEnrollmentToken creates a reusable registration-only token.
func (s *AgentEnrollmentAdminService) CreateEnrollmentToken(ctx context.Context, request *sescoutv1.CreateEnrollmentTokenRequest) (*sescoutv1.CreateEnrollmentTokenResponse, error) {
	if err := s.requireAdmin(ctx); err != nil {
		return nil, err
	}
	if request == nil {
		return nil, status.Error(codes.InvalidArgument, "request is required")
	}
	response, err := s.client.CreateEnrollmentToken(ctx, &controlv1.CreateEnrollmentTokenRequest{
		TtlSeconds: request.GetTtlSeconds(), MaxInstallations: request.GetMaxInstallations(), CreatedBy: identity.UserFromContext(ctx),
	})
	if err != nil {
		return nil, err
	}
	s.logger.TypedWithFields(logpkg.LogTypeAuth, map[string]any{
		"token_id": response.GetTokenId(), "admin": identity.UserFromContext(ctx), "max_installations": response.GetMaxInstallations(),
	}).Info("Enrollment token created")
	return publicEnrollmentToken(response), nil
}

// CreateAgentRecoveryToken creates a single-installation token bound at the gateway.
func (s *AgentEnrollmentAdminService) CreateAgentRecoveryToken(ctx context.Context, request *sescoutv1.CreateAgentRecoveryTokenRequest) (*sescoutv1.CreateAgentRecoveryTokenResponse, error) {
	if err := s.requireAdmin(ctx); err != nil {
		return nil, err
	}
	if request == nil || request.GetClusterId() == "" {
		return nil, status.Error(codes.InvalidArgument, "cluster_id is required")
	}
	response, err := s.client.CreateAgentRecoveryToken(ctx, &controlv1.CreateAgentRecoveryTokenRequest{
		ClusterId: request.GetClusterId(), TtlSeconds: request.GetTtlSeconds(), CreatedBy: identity.UserFromContext(ctx),
	})
	if err != nil {
		return nil, err
	}
	s.logger.TypedWithFields(logpkg.LogTypeAuth, map[string]any{
		"token_id": response.GetTokenId(), "cluster_id": response.GetRecoveryClusterId(), "admin": identity.UserFromContext(ctx),
	}).Info("Agent recovery token created")
	return publicRecoveryToken(response), nil
}

// RevokeEnrollmentToken stops future bootstrap without touching issued identities.
func (s *AgentEnrollmentAdminService) RevokeEnrollmentToken(ctx context.Context, request *sescoutv1.RevokeEnrollmentTokenRequest) (*sescoutv1.RevokeEnrollmentTokenResponse, error) {
	if err := s.requireAdmin(ctx); err != nil {
		return nil, err
	}
	if request == nil || request.GetTokenId() == "" {
		return nil, status.Error(codes.InvalidArgument, "token_id is required")
	}
	if _, err := s.client.RevokeEnrollmentToken(ctx, &controlv1.RevokeEnrollmentTokenRequest{TokenId: request.GetTokenId()}); err != nil {
		return nil, err
	}
	s.logger.TypedWithFields(logpkg.LogTypeAuth, map[string]any{
		"token_id": request.GetTokenId(), "admin": identity.UserFromContext(ctx),
	}).Info("Enrollment token revoked")
	return &sescoutv1.RevokeEnrollmentTokenResponse{}, nil
}

// RevokeAgentAccess invalidates every current agent credential for one cluster.
func (s *AgentEnrollmentAdminService) RevokeAgentAccess(ctx context.Context, request *sescoutv1.RevokeAgentAccessRequest) (*sescoutv1.RevokeAgentAccessResponse, error) {
	if err := s.requireAdmin(ctx); err != nil {
		return nil, err
	}
	if request == nil || request.GetClusterId() == "" {
		return nil, status.Error(codes.InvalidArgument, "cluster_id is required")
	}
	response, err := s.client.RevokeAgentAccess(ctx, &controlv1.RevokeAgentAccessRequest{ClusterId: request.GetClusterId()})
	if err != nil {
		return nil, err
	}
	s.logger.TypedWithFields(logpkg.LogTypeAuth, map[string]any{
		"cluster_id": response.GetClusterId(), "admin": identity.UserFromContext(ctx),
		"identity_revision": response.GetIdentityRevision(), "lifecycle_generation": response.GetLifecycleGeneration(),
	}).Info("Agent access revoked")
	return &sescoutv1.RevokeAgentAccessResponse{
		ClusterId: response.GetClusterId(), Phase: string(registry.RegistrationPhaseRevoked),
		IdentityRevision: response.GetIdentityRevision(), LifecycleGeneration: response.GetLifecycleGeneration(),
	}, nil
}

// RemoveAgentRegistration deletes a revoked agent cluster for good;
// the gateway refuses any other phase.
func (s *AgentEnrollmentAdminService) RemoveAgentRegistration(ctx context.Context, request *sescoutv1.RemoveAgentRegistrationRequest) (*sescoutv1.RemoveAgentRegistrationResponse, error) {
	if err := s.requireAdmin(ctx); err != nil {
		return nil, err
	}
	if request == nil || request.GetClusterId() == "" {
		return nil, status.Error(codes.InvalidArgument, "cluster_id is required")
	}
	fields := map[string]any{"cluster_id": request.GetClusterId(), "admin": identity.UserFromContext(ctx)}
	if err := s.client.RemoveAgentRegistration(ctx, request.GetClusterId()); err != nil {
		code := status.Code(err)
		fields["code"] = code.String()
		switch code {
		case codes.FailedPrecondition, codes.NotFound, codes.Aborted, codes.InvalidArgument, codes.PermissionDenied:
			s.logger.TypedWithFields(logpkg.LogTypeAuth, fields).Warn("Agent registration removal refused")
		default:
			// Timeout, cancellation, unavailability: the gateway may have
			// removed it already; the catalog will tell.
			s.logger.TypedWithFields(logpkg.LogTypeAuth, fields).Warn("Agent registration removal failed; outcome unknown")
		}
		return nil, err
	}
	s.logger.TypedWithFields(logpkg.LogTypeAuth, fields).Info("Agent registration removed")
	s.removeVisibilityEntry(ctx, request.GetClusterId())
	return &sescoutv1.RemoveAgentRegistrationResponse{}, nil
}

// SetAgentDisplayName renames an agent cluster on the hub: a non-empty name
// overrides the agent's own, an empty one clears the override so the agent's
// name shows again. The catalog publishes the new name from the registration
// change.
func (s *AgentEnrollmentAdminService) SetAgentDisplayName(ctx context.Context, request *sescoutv1.SetAgentDisplayNameRequest) (*sescoutv1.SetAgentDisplayNameResponse, error) {
	if err := s.requireAdmin(ctx); err != nil {
		return nil, err
	}
	if request == nil || request.GetClusterId() == "" {
		return nil, status.Error(codes.InvalidArgument, "cluster_id is required")
	}
	if name := request.GetDisplayName(); name != "" {
		if err := registry.ValidateDisplayName(name); err != nil {
			return nil, status.Error(codes.InvalidArgument, err.Error())
		}
	}
	registration, err := s.client.SetRegistrationDisplayName(ctx, request.GetClusterId(), request.GetDisplayName())
	fields := map[string]any{
		"cluster_id": request.GetClusterId(), "admin": identity.UserFromContext(ctx), "display_name": request.GetDisplayName(),
	}
	if err != nil {
		fields["code"] = status.Code(err).String()
		s.logger.TypedWithFields(logpkg.LogTypeAuth, fields).Warn("Agent cluster rename failed")
		return nil, err
	}
	// The registry holds agent registrations only, and the write already
	// happened: a missing answer is the gateway's fault, not a NotFound.
	if registration == nil {
		return nil, status.Error(codes.Internal, "the registry answered the rename without the registration")
	}
	fields["overridden"] = registration.GetDisplayNameOverridden()
	s.logger.TypedWithFields(logpkg.LogTypeAuth, fields).Info("Agent cluster renamed")
	return &sescoutv1.SetAgentDisplayNameResponse{Registration: publicAgentRegistration(registration)}, nil
}

// removeVisibilityEntry runs the visibility hook after a successful removal. Best
// effort: the registration is gone whatever happens here, so a failure is only
// logged and the RPC answer does not change; the orphan entry then shows in
// GetClusterVisibility and a reset removes it. Only an agent entry is deleted:
// a kubeconfig context with the same rc-* id keeps its own policy.
//
// The budget is min(hook timeout, remaining request deadline) so the answer
// still reaches the client before its route times out. The client going away
// does not cut the cleanup short (WithoutCancel): the removal already happened.
func (s *AgentEnrollmentAdminService) removeVisibilityEntry(ctx context.Context, clusterID string) {
	hook := s.visibilityHook.Load()
	if hook == nil {
		return
	}
	deadline := time.Now().Add(hook.timeout)
	if requestDeadline, ok := ctx.Deadline(); ok && requestDeadline.Before(deadline) {
		deadline = requestDeadline
	}
	hookCtx, cancel := context.WithDeadline(context.WithoutCancel(ctx), deadline)
	defer cancel()
	removed, err := hook.remover.DeleteIf(hookCtx, clusterID, visibility.ProviderAgent)
	fields := map[string]any{"cluster_id": clusterID, "admin": identity.UserFromContext(ctx)}
	switch {
	case err != nil:
		fields["error"] = err.Error()
		s.logger.TypedWithFields(logpkg.LogTypeAuth, fields).Warn("Visibility policy entry of the removed agent cluster was not deleted; reset it with SetClusterVisibility")
	case removed:
		s.logger.TypedWithFields(logpkg.LogTypeAuth, fields).Info("Visibility policy entry of the removed agent cluster deleted")
	}
}

func (s *AgentEnrollmentAdminService) requireAdmin(ctx context.Context) error {
	if !s.oidcCfg.IsAdmin(ctx) {
		return status.Error(codes.PermissionDenied, "admin access required")
	}
	return nil
}

func publicEnrollmentToken(response *controlv1.CreateEnrollmentTokenResponse) *sescoutv1.CreateEnrollmentTokenResponse {
	return &sescoutv1.CreateEnrollmentTokenResponse{
		TokenId: response.GetTokenId(), Token: response.GetToken(), ExpiresAt: response.GetExpiresAt(),
		MaxInstallations: response.GetMaxInstallations(), Recovery: response.GetRecovery(),
		RecoveryClusterId: response.GetRecoveryClusterId(),
	}
}

func publicRecoveryToken(response *controlv1.CreateAgentRecoveryTokenResponse) *sescoutv1.CreateAgentRecoveryTokenResponse {
	return &sescoutv1.CreateAgentRecoveryTokenResponse{
		TokenId: response.GetTokenId(), Token: response.GetToken(), ExpiresAt: response.GetExpiresAt(),
		MaxInstallations: response.GetMaxInstallations(), Recovery: response.GetRecovery(),
		RecoveryClusterId: response.GetRecoveryClusterId(),
	}
}
