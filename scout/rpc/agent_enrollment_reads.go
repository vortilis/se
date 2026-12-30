// agent_enrollment_reads.go implements the read side of the OIDC-admin agent
// facade: install parameters for a spoke's first Helm install (with
// the hub's impersonation group settings for the default bindings), the
// non-secret token inventory, and one registration's admin view. Every
// response is an explicit whitelist projection of the private registry
// message, so a field added to the private contract never leaks by default.
package rpc

import (
	"context"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"vortilis.com/vorpilot/internal/enterprise/catalog"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
	sescoutv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/oidcconfig"
)

// GetAgentInstallParameters returns the public values the install command needs.
func (s *AgentEnrollmentAdminService) GetAgentInstallParameters(ctx context.Context, _ *sescoutv1.GetAgentInstallParametersRequest) (*sescoutv1.GetAgentInstallParametersResponse, error) {
	if err := s.requireAdmin(ctx); err != nil {
		return nil, err
	}
	response, err := s.client.GetAgentInstallParameters(ctx)
	if err != nil {
		return nil, err
	}
	return publicInstallParameters(response, s.oidcCfg, s.groupPrefix), nil
}

// ListEnrollmentTokens returns one page of the token inventory.
func (s *AgentEnrollmentAdminService) ListEnrollmentTokens(ctx context.Context, request *sescoutv1.ListEnrollmentTokensRequest) (*sescoutv1.ListEnrollmentTokensResponse, error) {
	if err := s.requireAdmin(ctx); err != nil {
		return nil, err
	}
	if request == nil {
		return nil, status.Error(codes.InvalidArgument, "request is required")
	}
	response, err := s.client.ListEnrollmentTokens(ctx, &controlv1.ListEnrollmentTokensRequest{
		PageSize: request.GetPageSize(), ContinueToken: request.GetPageToken(),
	})
	if err != nil {
		return nil, err
	}
	public := &sescoutv1.ListEnrollmentTokensResponse{
		Tokens:        make([]*sescoutv1.EnrollmentTokenInfo, 0, len(response.GetTokens())),
		NextPageToken: response.GetContinueToken(),
	}
	for _, token := range response.GetTokens() {
		public.Tokens = append(public.Tokens, publicEnrollmentTokenInfo(token))
	}
	return public, nil
}

// GetAgentRegistration returns the admin view of one registration.
func (s *AgentEnrollmentAdminService) GetAgentRegistration(ctx context.Context, request *sescoutv1.GetAgentRegistrationRequest) (*sescoutv1.GetAgentRegistrationResponse, error) {
	if err := s.requireAdmin(ctx); err != nil {
		return nil, err
	}
	if request == nil || request.GetClusterId() == "" {
		return nil, status.Error(codes.InvalidArgument, "cluster_id is required")
	}
	response, err := s.client.GetRegistration(ctx, request.GetClusterId())
	if err != nil {
		return nil, err
	}
	registration := response.GetRegistration()
	// Direct-cluster overlays may share the registry later; this view is
	// agent-only.
	if registration == nil || registration.GetProvider() != controlv1.RemoteClusterProvider_REMOTE_CLUSTER_PROVIDER_AGENT {
		return nil, status.Error(codes.NotFound, "agent registration not found")
	}
	public := publicAgentRegistration(registration)
	// When the agent's certificate expires (or expired) and until
	// when it still renews on its own — the admin view of an agent that cannot
	// reach the hub.
	public.CertificateExpiresAt = response.GetAgentCertificateExpiresAt()
	public.CertificateRenewableUntil = response.GetAgentCertificateRenewableUntil()
	return &sescoutv1.GetAgentRegistrationResponse{Registration: public}, nil
}

// publicInstallParameters projects the gateway's parameters and adds this
// hub's own impersonation settings: the group prefix and the admin and viewer
// groups come from the Scout that impersonates, not from the gateway, so the
// agent's default bindings match what this hub actually sends. oidcCfg is
// non-nil here: requireAdmin refuses every call without it.
func publicInstallParameters(response *controlv1.GetAgentInstallParametersResponse, oidcCfg *oidcconfig.Config, groupPrefix string) *sescoutv1.GetAgentInstallParametersResponse {
	return &sescoutv1.GetAgentInstallParametersResponse{
		Ready: response.GetReady(), UnavailableReason: response.GetUnavailableReason(),
		ControlAddress: response.GetControlAddress(), ControlServerName: response.GetControlServerName(),
		TunnelAddress: response.GetTunnelAddress(), TunnelServerName: response.GetTunnelServerName(),
		CaBundlePem: response.GetCaBundlePem(), Namespace: response.GetNamespace(),
		ClusterDomain: response.GetClusterDomain(), ChartRef: response.GetChartRef(),
		ImageRepository: response.GetImageRepository(), ImageTag: response.GetImageTag(),
		ImageDigest:               response.GetImageDigest(),
		TokenDefaultTtlSeconds:    response.GetTokenDefaultTtlSeconds(),
		TokenMaxTtlSeconds:        response.GetTokenMaxTtlSeconds(),
		TokenDefaultInstallations: response.GetTokenDefaultInstallations(),
		TokenMaxInstallations:     response.GetTokenMaxInstallations(),
		GroupPrefix:               groupPrefix,
		AdminGroups:               append([]string(nil), oidcCfg.AdminGroups...),
		ViewerGroups:              append([]string(nil), oidcCfg.ViewerGroups...),
		ImagePullSecrets:          append([]string(nil), response.GetImagePullSecrets()...),
		EnrollmentRequestsEnabled: response.GetEnrollmentRequestsEnabled(),
		RegistryNamespace:         response.GetRegistryNamespace(),
	}
}

func publicEnrollmentTokenInfo(token *controlv1.EnrollmentTokenInfo) *sescoutv1.EnrollmentTokenInfo {
	return &sescoutv1.EnrollmentTokenInfo{
		TokenId: token.GetTokenId(), Recovery: token.GetRecovery(), RecoveryClusterId: token.GetRecoveryClusterId(),
		CreatedBy: token.GetCreatedBy(), CreatedAt: token.GetCreatedAt(), ExpiresAt: token.GetExpiresAt(),
		MaxInstallations: token.GetMaxInstallations(), UsedInstallations: token.GetUsedInstallations(),
	}
}

// publicAgentRegistration is the whitelist: identity hashes, fingerprint,
// revisions, lifecycle generation, visibility, metadata and Secret names stay
// private.
func publicAgentRegistration(registration *controlv1.RemoteClusterRegistration) *sescoutv1.AgentRegistration {
	return &sescoutv1.AgentRegistration{
		ClusterId: registration.GetClusterId(), DisplayName: registration.GetDisplayName(),
		Phase:     catalog.PhaseFromRegistry(registration.GetPhase()),
		RouteHost: registration.GetRouteHost(),
		CreatedAt: registration.GetCreatedAt(),
		// The agent is older than this hub's tunnel protocol.
		AgentUpgradeRequired: registration.GetAgentUpgradeRequired(),
		// The agent's own name beside the published one: the rename dialog
		// shows where the name comes from.
		AgentDisplayName:      registration.GetAgentDisplayName(),
		DisplayNameOverridden: registration.GetDisplayNameOverridden(),
	}
}
