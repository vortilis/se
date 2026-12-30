// kubernetes_agent_removal_test.go verifies the admin Remove of an agent
// registration: refused unless REVOKED, then the registration is
// gone and only the recovery tokens bound to it are deleted with it.
package registry

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
)

func TestKubernetesStore_RemoveRevokedRegistration(t *testing.T) {
	store, _, _ := newFakeKubernetesStore(t)
	ctx := context.Background()
	registration, _, err := store.Resolve(ctx, ResolveRequest{
		InstallationID: "installation-identity-remove", ClusterFingerprint: "k8suid:v1:" + strings.Repeat("c", 64), DisplayName: "spoke",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.RemoveRevokedRegistration(ctx, registration.ClusterID); !errors.Is(err, ErrRegistrationNotRevoked) {
		t.Fatalf("removing a live registration: %v", err)
	}
	if _, err := store.RevokeAgentAccess(ctx, registration.ClusterID); err != nil {
		t.Fatal(err)
	}
	recovery, err := store.CreateEnrollmentToken(ctx, EnrollmentTokenRequest{
		Kind: EnrollmentTokenKindRecovery, TTL: time.Hour, MaxInstallations: 1, RecoveryClusterID: registration.ClusterID,
	})
	if err != nil {
		t.Fatal(err)
	}
	standard, err := store.CreateEnrollmentToken(ctx, EnrollmentTokenRequest{Kind: EnrollmentTokenKindStandard, TTL: time.Hour, MaxInstallations: 2})
	if err != nil {
		t.Fatal(err)
	}

	if err := store.RemoveRevokedRegistration(ctx, registration.ClusterID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Get(ctx, registration.ClusterID); !apierrors.IsNotFound(err) {
		t.Fatalf("registration after removal: %v", err)
	}
	page, err := store.ListEnrollmentTokens(ctx, 100, "")
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	for _, token := range page.Tokens {
		ids[token.ID] = true
	}
	if ids[recovery.ID] || !ids[standard.ID] {
		t.Fatalf("tokens after removal = %v (recovery %s, standard %s)", ids, recovery.ID, standard.ID)
	}
	if err := store.RemoveRevokedRegistration(ctx, registration.ClusterID); !apierrors.IsNotFound(err) {
		t.Fatalf("second removal: %v", err)
	}
	if err := store.RemoveRevokedRegistration(ctx, " padded "); !errors.Is(err, ErrInvalidRegistrationInput) {
		t.Fatalf("non-canonical id: %v", err)
	}
}

func TestService_RemoveAgentRegistrationMapsErrors(t *testing.T) {
	store, _, _ := newFakeKubernetesStore(t)
	disabled := newTestRegistryService(t, store)
	if _, err := disabled.RemoveAgentRegistration(context.Background(), &controlv1.RemoveAgentRegistrationRequest{ClusterId: "rc-1"}); status.Code(err) != codes.Unimplemented {
		t.Fatalf("disabled status = %s", status.Code(err))
	}
	service := newTestRegistryServiceWithOptions(t, store, WithRegistrationRemover(store))
	if _, err := service.RemoveAgentRegistration(context.Background(), &controlv1.RemoveAgentRegistrationRequest{}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("empty id status = %s", status.Code(err))
	}
	if _, err := service.RemoveAgentRegistration(context.Background(), &controlv1.RemoveAgentRegistrationRequest{ClusterId: "rc-missing"}); status.Code(err) != codes.NotFound {
		t.Fatalf("missing status = %s", status.Code(err))
	}
	registration, _, err := store.Resolve(context.Background(), ResolveRequest{
		InstallationID: "installation-identity-active", ClusterFingerprint: "k8suid:v1:" + strings.Repeat("d", 64), DisplayName: "live",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.RemoveAgentRegistration(context.Background(), &controlv1.RemoveAgentRegistrationRequest{ClusterId: registration.ClusterID}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("live registration status = %s", status.Code(err))
	}
	if code := status.Code(registryStatusError(ErrRegistrationChanged)); code != codes.Aborted {
		t.Fatalf("changed registration code = %s", code)
	}
}
