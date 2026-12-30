// agent_enrollment_reads_test.go verifies the read side of the admin
// facade: admin-only access, whitelist projections that never carry private
// registry fields, pagination field mapping, and the hub's group settings in
// the install parameters.
package rpc

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/known/timestamppb"
	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
	sescoutv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/impersonationconfig"
	"vortilis.com/vorpilot/internal/enterprise/oidcconfig"
	"vortilis.com/vorpilot/internal/identity"
)

func (c *enrollmentAdminClientStub) ListEnrollmentTokens(_ context.Context, request *controlv1.ListEnrollmentTokensRequest) (*controlv1.ListEnrollmentTokensResponse, error) {
	c.listRequest = request
	return c.tokens, c.readErr
}

func (c *enrollmentAdminClientStub) GetAgentInstallParameters(context.Context) (*controlv1.GetAgentInstallParametersResponse, error) {
	return c.install, c.readErr
}

func (c *enrollmentAdminClientStub) GetRegistration(_ context.Context, clusterID string) (*controlv1.GetRegistrationResponse, error) {
	c.registrationID = clusterID
	if c.readErr != nil {
		return nil, c.readErr
	}
	return &controlv1.GetRegistrationResponse{
		Registration: c.registration, AgentCertificateExpiresAt: c.certificateExpiresAt,
		AgentCertificateRenewableUntil: c.certificateRenewableUntil,
	}, nil
}

func (c *enrollmentAdminClientStub) RemoveAgentRegistration(_ context.Context, clusterID string) error {
	c.registrationID = clusterID
	return c.readErr
}

func (c *enrollmentAdminClientStub) SetRegistrationDisplayName(_ context.Context, clusterID, displayName string) (*controlv1.RemoteClusterRegistration, error) {
	c.registrationID, c.displayName = clusterID, displayName
	if c.readErr != nil {
		return nil, c.readErr
	}
	return c.registration, nil
}

func TestAgentEnrollmentRename_RequiresAdminValidatesAndProjects(t *testing.T) {
	client := &enrollmentAdminClientStub{registration: &controlv1.RemoteClusterRegistration{
		ClusterId: "rc-1", Provider: controlv1.RemoteClusterProvider_REMOTE_CLUSTER_PROVIDER_AGENT,
		DisplayName: "prod-east", AgentDisplayName: "spoke", DisplayNameOverridden: true,
		CredentialSecretName: "private-secret",
	}}
	service := newReadsService(t, client)
	userCtx := identity.ContextWithIdentity(context.Background(), "user@example.com", []string{"users"})
	if _, err := service.SetAgentDisplayName(userCtx, &sescoutv1.SetAgentDisplayNameRequest{ClusterId: "rc-1", DisplayName: "x"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("non-admin status = %s", status.Code(err))
	}
	adminCtx := identity.ContextWithIdentity(context.Background(), "admin@example.com", []string{"admins"})
	for _, request := range []*sescoutv1.SetAgentDisplayNameRequest{
		{DisplayName: "x"},
		{ClusterId: "rc-1", DisplayName: " padded"},
		{ClusterId: "rc-1", DisplayName: strings.Repeat("n", 254)},
	} {
		if _, err := service.SetAgentDisplayName(adminCtx, request); status.Code(err) != codes.InvalidArgument {
			t.Fatalf("%v: status = %s", request, status.Code(err))
		}
	}
	if client.registrationID != "" {
		t.Fatal("a refused rename reached the gateway")
	}
	response, err := service.SetAgentDisplayName(adminCtx, &sescoutv1.SetAgentDisplayNameRequest{ClusterId: "rc-1", DisplayName: "prod-east"})
	if err != nil {
		t.Fatal(err)
	}
	registration := response.GetRegistration()
	if client.registrationID != "rc-1" || client.displayName != "prod-east" || registration.GetDisplayName() != "prod-east" ||
		registration.GetAgentDisplayName() != "spoke" || !registration.GetDisplayNameOverridden() {
		t.Fatalf("forwarded %q %q, registration = %v", client.registrationID, client.displayName, registration)
	}
	// An empty name clears the override and is forwarded as is.
	if _, err := service.SetAgentDisplayName(adminCtx, &sescoutv1.SetAgentDisplayNameRequest{ClusterId: "rc-1"}); err != nil || client.displayName != "" {
		t.Fatalf("clear: forwarded %q, err = %v", client.displayName, err)
	}
	client.registration = nil
	if _, err := service.SetAgentDisplayName(adminCtx, &sescoutv1.SetAgentDisplayNameRequest{ClusterId: "rc-1", DisplayName: "x"}); status.Code(err) != codes.Internal {
		t.Fatalf("answer without a registration: status = %s", status.Code(err))
	}
	client.readErr = status.Error(codes.NotFound, "gone")
	if _, err := service.SetAgentDisplayName(adminCtx, &sescoutv1.SetAgentDisplayNameRequest{ClusterId: "rc-2", DisplayName: "x"}); status.Code(err) != codes.NotFound {
		t.Fatalf("gateway error status = %s", status.Code(err))
	}
}

func TestAgentEnrollmentRemove_RequiresAdminAndForwards(t *testing.T) {
	client := &enrollmentAdminClientStub{}
	service := newReadsService(t, client)
	userCtx := identity.ContextWithIdentity(context.Background(), "user@example.com", []string{"users"})
	if _, err := service.RemoveAgentRegistration(userCtx, &sescoutv1.RemoveAgentRegistrationRequest{ClusterId: "rc-1"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("non-admin status = %s", status.Code(err))
	}
	if client.registrationID != "" {
		t.Fatal("a non-admin removal reached the gateway")
	}
	adminCtx := identity.ContextWithIdentity(context.Background(), "admin@example.com", []string{"admins"})
	if _, err := service.RemoveAgentRegistration(adminCtx, &sescoutv1.RemoveAgentRegistrationRequest{}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("empty cluster_id status = %s", status.Code(err))
	}
	if _, err := service.RemoveAgentRegistration(adminCtx, &sescoutv1.RemoveAgentRegistrationRequest{ClusterId: "rc-1"}); err != nil || client.registrationID != "rc-1" {
		t.Fatalf("forwarded = %q, err = %v", client.registrationID, err)
	}
	client.readErr = status.Error(codes.FailedPrecondition, "agent registration is not revoked")
	if _, err := service.RemoveAgentRegistration(adminCtx, &sescoutv1.RemoveAgentRegistrationRequest{ClusterId: "rc-2"}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("gateway refusal status = %s", status.Code(err))
	}
}

func newReadsService(t *testing.T, client *enrollmentAdminClientStub) *AgentEnrollmentAdminService {
	t.Helper()
	service, err := NewAgentEnrollmentAdminService(client, oidcconfig.ForAdminGroups("admins"), impersonationconfig.DefaultGroupPrefix, newTestLogger(t))
	if err != nil {
		t.Fatal(err)
	}
	return service
}

func TestAgentEnrollmentReads_RequireAdmin(t *testing.T) {
	client := &enrollmentAdminClientStub{
		tokens:       &controlv1.ListEnrollmentTokensResponse{},
		install:      &controlv1.GetAgentInstallParametersResponse{},
		registration: &controlv1.RemoteClusterRegistration{ClusterId: "rc-1", Provider: controlv1.RemoteClusterProvider_REMOTE_CLUSTER_PROVIDER_AGENT},
	}
	service := newReadsService(t, client)
	userCtx := identity.ContextWithIdentity(context.Background(), "user@example.com", []string{"users"})
	for _, ctx := range []context.Context{context.Background(), userCtx} {
		if _, err := service.GetAgentInstallParameters(ctx, &sescoutv1.GetAgentInstallParametersRequest{}); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("install parameters status = %s", status.Code(err))
		}
		if _, err := service.ListEnrollmentTokens(ctx, &sescoutv1.ListEnrollmentTokensRequest{}); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("token list status = %s", status.Code(err))
		}
		if _, err := service.GetAgentRegistration(ctx, &sescoutv1.GetAgentRegistrationRequest{ClusterId: "rc-1"}); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("registration status = %s", status.Code(err))
		}
	}
	if client.listRequest != nil || client.registrationID != "" {
		t.Fatal("a non-admin call reached the gateway")
	}
}

func TestAgentEnrollmentReads_RegistrationIsAWhitelist(t *testing.T) {
	created := timestamppb.New(time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC))
	certificateExpires := timestamppb.New(time.Date(2026, 10, 15, 12, 0, 0, 0, time.UTC))
	renewableUntil := timestamppb.New(time.Date(2027, 1, 13, 12, 0, 0, 0, time.UTC))
	client := &enrollmentAdminClientStub{certificateExpiresAt: certificateExpires, certificateRenewableUntil: renewableUntil, registration: &controlv1.RemoteClusterRegistration{
		SchemaVersion: 3, ClusterId: "rc-1", ResourceVersion: "private-rv", Generation: 9,
		Provider: controlv1.RemoteClusterProvider_REMOTE_CLUSTER_PROVIDER_AGENT, DisplayName: "spoke",
		RouteHost:            "r-1.vorp-agent.svc.cluster.local",
		Identity:             &controlv1.AgentInstallationIdentity{InstallationIdHash: "private-hash", ClusterFingerprint: "private-fingerprint"},
		Visibility:           &controlv1.ClusterVisibilityPolicy{Groups: []string{"private-group"}},
		Metadata:             &controlv1.ClusterMetadata{Attributes: map[string]string{"k": "private-attribute"}},
		CredentialSecretName: "private-secret", AgentCredentialSecretName: "private-agent-secret",
		Phase:     controlv1.RemoteClusterRegistrationPhase_REMOTE_CLUSTER_REGISTRATION_PHASE_PENDING,
		CreatedAt: created, UpdatedAt: created, IdentityRevision: 4, LifecycleGeneration: 5,
		AgentUpgradeRequired: true,
	}}
	service := newReadsService(t, client)
	adminCtx := identity.ContextWithIdentity(context.Background(), "admin@example.com", []string{"admins"})
	response, err := service.GetAgentRegistration(adminCtx, &sescoutv1.GetAgentRegistrationRequest{ClusterId: "rc-1"})
	if err != nil {
		t.Fatal(err)
	}
	registration := response.GetRegistration()
	if client.registrationID != "rc-1" || registration.GetRouteHost() != "r-1.vorp-agent.svc.cluster.local" ||
		registration.GetPhase() != pbv1.ClusterPhase_CLUSTER_PHASE_PENDING || registration.GetDisplayName() != "spoke" ||
		!proto.Equal(registration.GetCreatedAt(), created) {
		t.Fatalf("registration = %v", registration)
	}
	// The certificate expiry and the renewal grace end are shown;
	// an expired agent that still renews on its own needs no recovery.
	if !proto.Equal(registration.GetCertificateExpiresAt(), certificateExpires) ||
		!proto.Equal(registration.GetCertificateRenewableUntil(), renewableUntil) {
		t.Fatalf("certificate times = %v / %v", registration.GetCertificateExpiresAt(), registration.GetCertificateRenewableUntil())
	}
	// The web UI shows "Agent upgrade required" from it.
	if !registration.GetAgentUpgradeRequired() {
		t.Fatal("the agent upgrade mark was not projected")
	}
	wire, err := proto.Marshal(response)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(wire, []byte("private")) {
		t.Fatalf("public registration carries a private field: %q", wire)
	}
	assertPublicFields(t, registration.ProtoReflect().Descriptor(),
		"cluster_id", "display_name", "phase", "route_host", "created_at",
		"certificate_expires_at", "certificate_renewable_until", "agent_upgrade_required",
		"agent_display_name", "display_name_overridden")
}

// assertPublicFields pins a public message to its field whitelist: a new
// field must be added here on purpose, after checking it is not secret.
func assertPublicFields(t *testing.T, descriptor protoreflect.MessageDescriptor, names ...protoreflect.Name) {
	t.Helper()
	allowed := map[protoreflect.Name]bool{}
	for _, name := range names {
		allowed[name] = true
	}
	fields := descriptor.Fields()
	for index := 0; index < fields.Len(); index++ {
		if name := fields.Get(index).Name(); !allowed[name] {
			t.Fatalf("%s gained field %q; extend the whitelist deliberately", descriptor.Name(), name)
		}
	}
}

// The token inventory and the install parameters are
// public projections too; neither may grow a secret by accident (no token
// value, digest, installation hashes, or CA key).
func TestAgentEnrollmentReads_PublicMessagesAreWhitelists(t *testing.T) {
	assertPublicFields(t, (&sescoutv1.EnrollmentTokenInfo{}).ProtoReflect().Descriptor(),
		"token_id", "recovery", "recovery_cluster_id", "created_by", "created_at", "expires_at",
		"max_installations", "used_installations")
	assertPublicFields(t, (&sescoutv1.GetAgentInstallParametersResponse{}).ProtoReflect().Descriptor(),
		"ready", "unavailable_reason", "control_address", "control_server_name", "tunnel_address",
		"tunnel_server_name", "ca_bundle_pem", "namespace", "cluster_domain", "chart_ref",
		"image_repository", "image_tag", "image_digest", "token_default_ttl_seconds",
		"token_max_ttl_seconds", "token_default_installations", "token_max_installations",
		"group_prefix", "admin_groups", "viewer_groups",
		// Names only: the Secrets themselves live on each agent's cluster.
		"image_pull_secrets",
		// Whether pipelines may bring tokens, and into which namespace.
		"enrollment_requests_enabled", "registry_namespace")
}

func TestAgentEnrollmentReads_GatewayErrorsPassThrough(t *testing.T) {
	client := &enrollmentAdminClientStub{readErr: status.Error(codes.Unavailable, "gateway is restarting")}
	service := newReadsService(t, client)
	adminCtx := identity.ContextWithIdentity(context.Background(), "admin@example.com", []string{"admins"})
	if _, err := service.ListEnrollmentTokens(adminCtx, &sescoutv1.ListEnrollmentTokensRequest{}); status.Code(err) != codes.Unavailable {
		t.Fatalf("token list status = %s", status.Code(err))
	}
	if _, err := service.GetAgentInstallParameters(adminCtx, &sescoutv1.GetAgentInstallParametersRequest{}); status.Code(err) != codes.Unavailable {
		t.Fatalf("install parameters status = %s", status.Code(err))
	}
	client.readErr = status.Error(codes.InvalidArgument, "page_token is invalid; restart from the first page")
	if _, err := service.ListEnrollmentTokens(adminCtx, &sescoutv1.ListEnrollmentTokensRequest{PageToken: "forged"}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("forged page token status = %s", status.Code(err))
	}
}

func TestAgentEnrollmentReads_RegistrationIsAgentOnly(t *testing.T) {
	client := &enrollmentAdminClientStub{registration: &controlv1.RemoteClusterRegistration{
		ClusterId: "direct", Provider: controlv1.RemoteClusterProvider_REMOTE_CLUSTER_PROVIDER_DIRECT,
	}}
	service := newReadsService(t, client)
	adminCtx := identity.ContextWithIdentity(context.Background(), "admin@example.com", []string{"admins"})
	if _, err := service.GetAgentRegistration(adminCtx, &sescoutv1.GetAgentRegistrationRequest{ClusterId: "direct"}); status.Code(err) != codes.NotFound {
		t.Fatalf("direct registration status = %s", status.Code(err))
	}
	if _, err := service.GetAgentRegistration(adminCtx, &sescoutv1.GetAgentRegistrationRequest{}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("empty cluster_id status = %s", status.Code(err))
	}
	client.readErr = status.Error(codes.NotFound, "gone")
	if _, err := service.GetAgentRegistration(adminCtx, &sescoutv1.GetAgentRegistrationRequest{ClusterId: "rc-x"}); status.Code(err) != codes.NotFound {
		t.Fatalf("gateway error status = %s", status.Code(err))
	}
}

func TestAgentEnrollmentReads_TokenPageMapsCursorAndFields(t *testing.T) {
	expires := timestamppb.New(time.Date(2026, 10, 2, 0, 0, 0, 0, time.UTC))
	client := &enrollmentAdminClientStub{tokens: &controlv1.ListEnrollmentTokensResponse{
		Tokens: []*controlv1.EnrollmentTokenInfo{{
			TokenId: "t1", Recovery: true, RecoveryClusterId: "rc-1", CreatedBy: "admin@example.com",
			CreatedAt: expires, ExpiresAt: expires, MaxInstallations: 1, UsedInstallations: 1,
		}},
		ContinueToken: "next",
	}}
	service := newReadsService(t, client)
	adminCtx := identity.ContextWithIdentity(context.Background(), "admin@example.com", []string{"admins"})
	response, err := service.ListEnrollmentTokens(adminCtx, &sescoutv1.ListEnrollmentTokensRequest{PageSize: 20, PageToken: "cursor"})
	if err != nil {
		t.Fatal(err)
	}
	if client.listRequest.GetPageSize() != 20 || client.listRequest.GetContinueToken() != "cursor" {
		t.Fatalf("forwarded = %v", client.listRequest)
	}
	token := response.GetTokens()[0]
	if response.GetNextPageToken() != "next" || token.GetTokenId() != "t1" || !token.GetRecovery() ||
		token.GetRecoveryClusterId() != "rc-1" || token.GetUsedInstallations() != 1 || !proto.Equal(token.GetExpiresAt(), expires) {
		t.Fatalf("response = %v", response)
	}
}

func TestAgentEnrollmentReads_InstallParametersPassThrough(t *testing.T) {
	client := &enrollmentAdminClientStub{install: &controlv1.GetAgentInstallParametersResponse{
		Ready: true, ControlAddress: "agents.example.com:443", ControlServerName: "agents.example.com",
		TunnelAddress: "tunnel.example.com:443", TunnelServerName: "tunnel.example.com",
		CaBundlePem: "-----BEGIN CERTIFICATE-----", Namespace: "vorp-agent", ClusterDomain: "cluster.local",
		ChartRef: "vorp-agent", ImageRepository: "example/scout", ImageTag: "1.2.3",
		TokenDefaultTtlSeconds: 86400, TokenMaxTtlSeconds: 2592000, TokenDefaultInstallations: 100, TokenMaxInstallations: 4096,
		EnrollmentRequestsEnabled: true, RegistryNamespace: "hub-registry",
	}}
	service := newReadsService(t, client)
	adminCtx := identity.ContextWithIdentity(context.Background(), "admin@example.com", []string{"admins"})
	response, err := service.GetAgentInstallParameters(adminCtx, &sescoutv1.GetAgentInstallParametersRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if !response.GetReady() || response.GetControlAddress() != "agents.example.com:443" || response.GetNamespace() != "vorp-agent" ||
		response.GetImageTag() != "1.2.3" || response.GetTokenMaxInstallations() != 4096 || response.GetTokenMaxTtlSeconds() != 2592000 ||
		!response.GetEnrollmentRequestsEnabled() || response.GetRegistryNamespace() != "hub-registry" {
		t.Fatalf("response = %v", response)
	}
	// The default bindings follow this hub's own impersonation settings.
	if response.GetGroupPrefix() != "vorpilot:" ||
		!slices.Equal(response.GetAdminGroups(), []string{"admins"}) ||
		!slices.Equal(response.GetViewerGroups(), []string{"viewers"}) {
		t.Fatalf("groups = %q %q %q", response.GetGroupPrefix(), response.GetAdminGroups(), response.GetViewerGroups())
	}
}

// The group settings come from the hub's config even when the gateway reports
// the install as not ready, and an empty prefix travels as empty.
func TestAgentEnrollmentReads_InstallParametersCarryHubGroups(t *testing.T) {
	cfg := oidcconfig.ForAdminGroups("platform")
	cfg.ViewerGroups = []string{}
	client := &enrollmentAdminClientStub{install: &controlv1.GetAgentInstallParametersResponse{UnavailableReason: "no agent ingress"}}
	service, err := NewAgentEnrollmentAdminService(client, cfg, "", newTestLogger(t))
	if err != nil {
		t.Fatal(err)
	}
	adminCtx := identity.ContextWithIdentity(context.Background(), "root@example.com", []string{"platform"})
	response, err := service.GetAgentInstallParameters(adminCtx, &sescoutv1.GetAgentInstallParametersRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if response.GetReady() || response.GetGroupPrefix() != "" ||
		!slices.Equal(response.GetAdminGroups(), []string{"platform"}) || len(response.GetViewerGroups()) != 0 {
		t.Fatalf("response = %v", response)
	}
}
