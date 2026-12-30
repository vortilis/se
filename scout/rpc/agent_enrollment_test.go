// agent_enrollment_test.go verifies public admin authorization and forwarding,
// and the visibility cleanup hook of RemoveAgentRegistration (the Store
// fixture is cluster_visibility_test.go's).
package rpc

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
	sescoutv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/oidcconfig"
	"vortilis.com/vorpilot/internal/enterprise/visibility"
	"vortilis.com/vorpilot/internal/identity"
)

type enrollmentAdminClientStub struct {
	createRequest   *controlv1.CreateEnrollmentTokenRequest
	recoveryRequest *controlv1.CreateAgentRecoveryTokenRequest
	revokeRequest   *controlv1.RevokeEnrollmentTokenRequest
	revokeAccess    *controlv1.RevokeAgentAccessRequest
	// The reads (agent_enrollment_reads_test.go).
	listRequest    *controlv1.ListEnrollmentTokensRequest
	tokens         *controlv1.ListEnrollmentTokensResponse
	install        *controlv1.GetAgentInstallParametersResponse
	registrationID string
	registration   *controlv1.RemoteClusterRegistration
	// displayName is the last rename forwarded (SetRegistrationDisplayName).
	displayName string
	// The agent certificate expiry beside the registration.
	certificateExpiresAt      *timestamppb.Timestamp
	certificateRenewableUntil *timestamppb.Timestamp
	readErr                   error
}

func (c *enrollmentAdminClientStub) CreateEnrollmentToken(_ context.Context, request *controlv1.CreateEnrollmentTokenRequest) (*controlv1.CreateEnrollmentTokenResponse, error) {
	c.createRequest = request
	return &controlv1.CreateEnrollmentTokenResponse{TokenId: "id", Token: "secret", ExpiresAt: timestamppb.New(time.Now().Add(time.Hour)), MaxInstallations: request.GetMaxInstallations()}, nil
}

func (c *enrollmentAdminClientStub) CreateAgentRecoveryToken(_ context.Context, request *controlv1.CreateAgentRecoveryTokenRequest) (*controlv1.CreateAgentRecoveryTokenResponse, error) {
	c.recoveryRequest = request
	return &controlv1.CreateAgentRecoveryTokenResponse{TokenId: "recovery", Token: "secret", Recovery: true, RecoveryClusterId: request.GetClusterId()}, nil
}

func (c *enrollmentAdminClientStub) RevokeEnrollmentToken(_ context.Context, request *controlv1.RevokeEnrollmentTokenRequest) (*controlv1.RevokeEnrollmentTokenResponse, error) {
	c.revokeRequest = request
	return &controlv1.RevokeEnrollmentTokenResponse{}, nil
}

func (c *enrollmentAdminClientStub) RevokeAgentAccess(_ context.Context, request *controlv1.RevokeAgentAccessRequest) (*controlv1.RevokeAgentAccessResponse, error) {
	c.revokeAccess = request
	return &controlv1.RevokeAgentAccessResponse{
		ClusterId:        request.GetClusterId(),
		Phase:            controlv1.RemoteClusterRegistrationPhase_REMOTE_CLUSTER_REGISTRATION_PHASE_REVOKED,
		IdentityRevision: 1, LifecycleGeneration: 2,
	}, nil
}

// visibilityRemoverStub records the visibility hook's calls.
type visibilityRemoverStub struct {
	mu        sync.Mutex
	calls     []string // clusterID/provider
	deadlines []time.Time
	ctxErr    []error
	err       error
}

func (r *visibilityRemoverStub) DeleteIf(ctx context.Context, clusterID string, provider visibility.Provider) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	deadline, _ := ctx.Deadline()
	r.calls = append(r.calls, clusterID+"/"+string(provider))
	r.deadlines = append(r.deadlines, deadline)
	r.ctxErr = append(r.ctxErr, ctx.Err())
	return r.err == nil, r.err
}

func (r *visibilityRemoverStub) recorded() ([]string, []time.Time, []error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.calls...), append([]time.Time(nil), r.deadlines...), append([]error(nil), r.ctxErr...)
}

// cancelOnRemoveClient cancels the request (the client went away) while the
// registry removes the registration successfully.
type cancelOnRemoveClient struct {
	*enrollmentAdminClientStub
	cancel context.CancelFunc
}

func (c *cancelOnRemoveClient) RemoveAgentRegistration(ctx context.Context, clusterID string) error {
	c.cancel()
	return c.enrollmentAdminClientStub.RemoveAgentRegistration(ctx, clusterID)
}

func enrollmentAdminContext() context.Context {
	return identity.ContextWithIdentity(context.Background(), "admin@example.com", []string{"admins"})
}

// TestAgentEnrollmentRemove_VisibilityHookAfterRegistryReply: the hook runs
// only after the registry removed the registration, deletes only an agent
// entry, and its failure leaves the RPC answer unchanged.
func TestAgentEnrollmentRemove_VisibilityHookAfterRegistryReply(t *testing.T) {
	client := &enrollmentAdminClientStub{}
	service := newReadsService(t, client)
	remover := &visibilityRemoverStub{}
	if err := service.SetVisibilityRemover(remover, time.Second); err != nil {
		t.Fatal(err)
	}
	userCtx := identity.ContextWithIdentity(context.Background(), "user@example.com", []string{"dev"})
	if _, err := service.RemoveAgentRegistration(userCtx, &sescoutv1.RemoveAgentRegistrationRequest{ClusterId: "rc-1"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("non-admin status = %s", status.Code(err))
	}
	client.readErr = status.Error(codes.FailedPrecondition, "agent registration is not revoked")
	if _, err := service.RemoveAgentRegistration(enrollmentAdminContext(), &sescoutv1.RemoveAgentRegistrationRequest{ClusterId: "rc-1"}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("refused removal status = %s", status.Code(err))
	}
	if calls, _, _ := remover.recorded(); len(calls) != 0 {
		t.Fatalf("hook ran without a removal: %v", calls)
	}

	client.readErr = nil
	if _, err := service.RemoveAgentRegistration(enrollmentAdminContext(), &sescoutv1.RemoveAgentRegistrationRequest{ClusterId: "rc-1"}); err != nil {
		t.Fatal(err)
	}
	remover.err = errors.New("secrets is forbidden")
	if _, err := service.RemoveAgentRegistration(enrollmentAdminContext(), &sescoutv1.RemoveAgentRegistrationRequest{ClusterId: "rc-2"}); err != nil {
		t.Fatalf("a hook failure changed the answer: %v", err)
	}
	if calls, _, _ := remover.recorded(); strings.Join(calls, ",") != "rc-1/agent,rc-2/agent" {
		t.Fatalf("hook calls = %v", calls)
	}

	if err := service.SetVisibilityRemover(remover, 0); err == nil {
		t.Fatal("a non-positive hook timeout was accepted")
	}
	if err := service.SetVisibilityRemover(nil, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := service.RemoveAgentRegistration(enrollmentAdminContext(), &sescoutv1.RemoveAgentRegistrationRequest{ClusterId: "rc-3"}); err != nil {
		t.Fatal(err)
	}
	if calls, _, _ := remover.recorded(); len(calls) != 2 {
		t.Fatalf("hook ran after it was removed: %v", calls)
	}
}

// TestAgentEnrollmentRemove_VisibilityHookBudget: the hook's deadline is
// min(hook timeout, remaining request deadline), and a request cancelled by
// its client does not cancel the cleanup of a removal that already happened.
func TestAgentEnrollmentRemove_VisibilityHookBudget(t *testing.T) {
	client := &enrollmentAdminClientStub{}
	service := newReadsService(t, client)
	remover := &visibilityRemoverStub{}

	if err := service.SetVisibilityRemover(remover, time.Hour); err != nil {
		t.Fatal(err)
	}
	requestDeadline := time.Now().Add(5 * time.Second)
	short, cancelShort := context.WithDeadline(enrollmentAdminContext(), requestDeadline)
	defer cancelShort()
	if _, err := service.RemoveAgentRegistration(short, &sescoutv1.RemoveAgentRegistrationRequest{ClusterId: "rc-1"}); err != nil {
		t.Fatal(err)
	}

	if err := service.SetVisibilityRemover(remover, 2*time.Second); err != nil {
		t.Fatal(err)
	}
	long, cancelLong := context.WithTimeout(enrollmentAdminContext(), time.Hour)
	defer cancelLong()
	before := time.Now()
	if _, err := service.RemoveAgentRegistration(long, &sescoutv1.RemoveAgentRegistrationRequest{ClusterId: "rc-2"}); err != nil {
		t.Fatal(err)
	}

	cancelled, cancel := context.WithCancel(enrollmentAdminContext())
	defer cancel()
	goneClient, err := NewAgentEnrollmentAdminService(&cancelOnRemoveClient{enrollmentAdminClientStub: client, cancel: cancel},
		oidcconfig.ForAdminGroups("admins"), "vorpilot:", newTestLogger(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := goneClient.SetVisibilityRemover(remover, 2*time.Second); err != nil {
		t.Fatal(err)
	}
	if _, err := goneClient.RemoveAgentRegistration(cancelled, &sescoutv1.RemoveAgentRegistrationRequest{ClusterId: "rc-3"}); err != nil {
		t.Fatal(err)
	}

	_, deadlines, ctxErrs := remover.recorded()
	if len(deadlines) != 3 {
		t.Fatalf("hook calls = %d", len(deadlines))
	}
	if deadlines[0].After(requestDeadline) {
		t.Fatalf("hook deadline %v outlives the request deadline %v", deadlines[0], requestDeadline)
	}
	if deadlines[1].Before(before) || deadlines[1].After(time.Now().Add(2*time.Second)) {
		t.Fatalf("hook deadline %v is not the hook timeout", deadlines[1])
	}
	if deadlines[2].IsZero() || ctxErrs[2] != nil {
		t.Fatalf("cancelled request: hook deadline %v, ctx error %v", deadlines[2], ctxErrs[2])
	}
}

// TestAgentEnrollmentRemove_VisibilityHookKeepsDirectEntryOnCollision: through
// a real visibility.Store, removing agent rc-X deletes its agent entry, while a
// kubeconfig context that owns the same rc-* id keeps its direct entry.
func TestAgentEnrollmentRemove_VisibilityHookKeepsDirectEntryOnCollision(t *testing.T) {
	api := newCVFakeAPI(t, cvDocument(
		cvEntry(cvCollision, "direct", "admin-only"),
		cvEntry(cvGoneAgent, "agent", "groups", "dev"),
		cvEntry("ctx-a", "direct", "groups", "ops"),
	))
	store := cvRunStore(t, api)
	service := newReadsService(t, &enrollmentAdminClientStub{})
	if err := service.SetVisibilityRemover(store, time.Second); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{cvCollision, cvGoneAgent, "rc-never-had-an-entry"} {
		if _, err := service.RemoveAgentRegistration(enrollmentAdminContext(), &sescoutv1.RemoveAgentRegistrationRequest{ClusterId: id}); err != nil {
			t.Fatalf("remove %s: %v", id, err)
		}
	}
	want := cvDocument(cvEntry("ctx-a", "direct", "groups", "ops"), cvEntry(cvCollision, "direct", "admin-only"))
	if got := api.document(t); got != want {
		t.Fatalf("document = %s, want %s", got, want)
	}
}

// TestAgentEnrollmentAdmin_GroupVisibilityDoesNotOpenAdminRPCs: a non-admin
// that a group policy shows agent clusters to is still refused by every
// agent-registration admin RPC.
func TestAgentEnrollmentAdmin_GroupVisibilityDoesNotOpenAdminRPCs(t *testing.T) {
	client := &enrollmentAdminClientStub{}
	service := newReadsService(t, client)
	ctx := identity.ContextWithIdentity(context.Background(), "user@example.com", []string{"dev", "ops"})
	calls := map[string]func() error{
		"CreateEnrollmentToken": func() error {
			_, err := service.CreateEnrollmentToken(ctx, &sescoutv1.CreateEnrollmentTokenRequest{})
			return err
		},
		"CreateAgentRecoveryToken": func() error {
			_, err := service.CreateAgentRecoveryToken(ctx, &sescoutv1.CreateAgentRecoveryTokenRequest{ClusterId: cvAgentKey})
			return err
		},
		"RevokeEnrollmentToken": func() error {
			_, err := service.RevokeEnrollmentToken(ctx, &sescoutv1.RevokeEnrollmentTokenRequest{TokenId: "id"})
			return err
		},
		"RevokeAgentAccess": func() error {
			_, err := service.RevokeAgentAccess(ctx, &sescoutv1.RevokeAgentAccessRequest{ClusterId: cvAgentKey})
			return err
		},
		"GetAgentInstallParameters": func() error {
			_, err := service.GetAgentInstallParameters(ctx, &sescoutv1.GetAgentInstallParametersRequest{})
			return err
		},
		"ListEnrollmentTokens": func() error {
			_, err := service.ListEnrollmentTokens(ctx, &sescoutv1.ListEnrollmentTokensRequest{})
			return err
		},
		"GetAgentRegistration": func() error {
			_, err := service.GetAgentRegistration(ctx, &sescoutv1.GetAgentRegistrationRequest{ClusterId: cvAgentKey})
			return err
		},
		"RemoveAgentRegistration": func() error {
			_, err := service.RemoveAgentRegistration(ctx, &sescoutv1.RemoveAgentRegistrationRequest{ClusterId: cvAgentKey})
			return err
		},
		"SetAgentDisplayName": func() error {
			_, err := service.SetAgentDisplayName(ctx, &sescoutv1.SetAgentDisplayNameRequest{ClusterId: cvAgentKey, DisplayName: "x"})
			return err
		},
	}
	if methods := sescoutv1.AgentEnrollmentAdminService_ServiceDesc.Methods; len(methods) != len(calls) {
		t.Fatalf("service has %d methods, the test covers %d", len(methods), len(calls))
	}
	for name, call := range calls {
		if code := status.Code(call()); code != codes.PermissionDenied {
			t.Errorf("%s: status = %s, want PermissionDenied", name, code)
		}
	}
	if client.createRequest != nil || client.recoveryRequest != nil || client.revokeRequest != nil ||
		client.revokeAccess != nil || client.listRequest != nil || client.registrationID != "" {
		t.Fatal("a non-admin call reached the gateway")
	}
}

func TestAgentEnrollmentAdminService_RequiresVerifiedAdminAndForwardsIdentity(t *testing.T) {
	client := &enrollmentAdminClientStub{}
	cfg := oidcconfig.ForAdminGroups("admins")
	service, err := NewAgentEnrollmentAdminService(client, cfg, "vorpilot:", newTestLogger(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.CreateEnrollmentToken(context.Background(), &sescoutv1.CreateEnrollmentTokenRequest{}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("anonymous status = %s", status.Code(err))
	}
	userCtx := identity.ContextWithIdentity(context.Background(), "user@example.com", []string{"users"})
	if _, err := service.CreateEnrollmentToken(userCtx, &sescoutv1.CreateEnrollmentTokenRequest{}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("non-admin status = %s", status.Code(err))
	}
	adminCtx := identity.ContextWithIdentity(context.Background(), "admin@example.com", []string{"admins"})
	response, err := service.CreateEnrollmentToken(adminCtx, &sescoutv1.CreateEnrollmentTokenRequest{TtlSeconds: 120, MaxInstallations: 7})
	if err != nil {
		t.Fatal(err)
	}
	if response.GetToken() != "secret" || client.createRequest.GetCreatedBy() != "admin@example.com" || client.createRequest.GetTtlSeconds() != 120 {
		t.Fatalf("response = %#v, forwarded = %#v", response, client.createRequest)
	}
	if _, err := service.CreateAgentRecoveryToken(adminCtx, &sescoutv1.CreateAgentRecoveryTokenRequest{ClusterId: "rc-target", TtlSeconds: 60}); err != nil {
		t.Fatal(err)
	}
	if client.recoveryRequest.GetClusterId() != "rc-target" || client.recoveryRequest.GetCreatedBy() != "admin@example.com" {
		t.Fatalf("recovery request = %#v", client.recoveryRequest)
	}
	if _, err := service.RevokeEnrollmentToken(adminCtx, &sescoutv1.RevokeEnrollmentTokenRequest{TokenId: "id"}); err != nil {
		t.Fatal(err)
	}
	if client.revokeRequest.GetTokenId() != "id" {
		t.Fatalf("revoke request = %#v", client.revokeRequest)
	}
	revoked, err := service.RevokeAgentAccess(adminCtx, &sescoutv1.RevokeAgentAccessRequest{ClusterId: "rc-target"})
	if err != nil {
		t.Fatal(err)
	}
	if client.revokeAccess.GetClusterId() != "rc-target" || revoked.GetPhase() != "Revoked" || revoked.GetLifecycleGeneration() != 2 {
		t.Fatalf("revoke access request = %#v, response = %#v", client.revokeAccess, revoked)
	}
}
