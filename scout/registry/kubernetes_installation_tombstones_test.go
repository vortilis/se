// kubernetes_installation_tombstones_test.go pins the removed-installation
// guard: after Remove the installation
// never enrolls again — not with the token that lists it, not with a fresh
// one, not after its tokens expire — while a reinstall does. Also the edge
// paths: a delete whose outcome is unclear, a delete lost to recovery (an
// inert mark), a recovery in progress, bootstrap racing the removal, the
// maintenance Delete, a failed recovery-token sweep, and paged sweeps.
package registry

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	kubernetesfake "k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

var tombstoneTestFingerprint = "k8suid:v1:" + strings.Repeat("e", 64)

// standardEnroll mirrors enrollment.Service.Bootstrap for a standard token up
// to the registration; certificate binding is not what these tests pin.
func standardEnroll(ctx context.Context, store *KubernetesStore, token, installation string) (Registration, error) {
	if _, err := store.AuthorizeEnrollment(ctx, token, installation, tombstoneTestFingerprint); err != nil {
		return Registration{}, err
	}
	registration, _, err := store.Resolve(ctx, ResolveRequest{
		InstallationID: installation, ClusterFingerprint: tombstoneTestFingerprint, DisplayName: "spoke",
	})
	return registration, err
}

func revokedRegistration(t *testing.T, store *KubernetesStore, installation string) Registration {
	t.Helper()
	registration, _, err := store.Resolve(context.Background(), ResolveRequest{
		InstallationID: installation, ClusterFingerprint: tombstoneTestFingerprint, DisplayName: "spoke",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.RevokeAgentAccess(context.Background(), registration.ClusterID); err != nil {
		t.Fatal(err)
	}
	return registration
}

func usedInstallations(t *testing.T, store *KubernetesStore, tokenID string) int {
	t.Helper()
	page, err := store.ListEnrollmentTokens(context.Background(), 100, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, token := range page.Tokens {
		if token.ID == tokenID {
			return token.UsedInstallations
		}
	}
	t.Fatalf("token %s is not listed", tokenID)
	return 0
}

func TestKubernetesStore_RemovedInstallationCannotEnrollAgain(t *testing.T) {
	store, _, kube := newFakeKubernetesStore(t)
	now := time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return now }
	ctx := context.Background()
	token, err := store.CreateEnrollmentToken(ctx, EnrollmentTokenRequest{Kind: EnrollmentTokenKindStandard, TTL: time.Hour, MaxInstallations: 3})
	if err != nil {
		t.Fatal(err)
	}
	original, err := standardEnroll(ctx, store, token.Value, "installation-identity-removed")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.RevokeAgentAccess(ctx, original.ClusterID); err != nil {
		t.Fatal(err)
	}
	if err := store.RemoveRevokedRegistration(ctx, original.ClusterID); err != nil {
		t.Fatal(err)
	}

	claim, err := kube.CoreV1().Secrets("vorp-system").Get(ctx, original.CredentialSecretName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("claim after removal: %v", err)
	}
	if len(claim.OwnerReferences) != 0 || !claimMarkedRemoved(claim) {
		t.Fatalf("claim must be a tombstone out of GC reach: owners=%v labels=%v", claim.OwnerReferences, claim.Labels)
	}
	if _, err := standardEnroll(ctx, store, token.Value, "installation-identity-removed"); !errors.Is(err, ErrInstallationRemoved) {
		t.Fatalf("same installation, same token after Remove: %v", err)
	}
	if used := usedInstallations(t, store, token.ID); used != 1 {
		t.Fatalf("refused bootstrap spent a slot: used = %d", used)
	}
	if _, _, err := store.Resolve(ctx, ResolveRequest{
		InstallationID: "installation-identity-removed", ClusterFingerprint: tombstoneTestFingerprint, DisplayName: "spoke",
	}); !errors.Is(err, ErrInstallationRemoved) {
		t.Fatalf("Resolve must refuse the removed installation too: %v", err)
	}

	reinstalled, err := standardEnroll(ctx, store, token.Value, "installation-identity-reinstalled")
	if err != nil || reinstalled.ClusterID == original.ClusterID {
		t.Fatalf("a reinstall (new installation ID) must enroll as a new cluster: %v, %s", err, reinstalled.ClusterID)
	}

	// The mark is permanent. After the listing token is gone,
	// a fresh token still cannot bring the same installation back.
	now = now.Add(2 * time.Hour)
	if _, err := store.CleanupExpiredEnrollmentTokens(ctx, 10); err != nil {
		t.Fatal(err)
	}
	if _, err := kube.CoreV1().Secrets("vorp-system").Get(ctx, claim.Name, metav1.GetOptions{}); err != nil {
		t.Fatalf("tombstone must outlive its tokens: %v", err)
	}
	fresh, err := store.CreateEnrollmentToken(ctx, EnrollmentTokenRequest{Kind: EnrollmentTokenKindStandard, TTL: time.Hour, MaxInstallations: 1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := standardEnroll(ctx, store, fresh.Value, "installation-identity-removed"); !errors.Is(err, ErrInstallationRemoved) {
		t.Fatalf("removed installation with a fresh token: %v", err)
	}
	if used := usedInstallations(t, store, fresh.ID); used != 0 {
		t.Fatalf("refused bootstrap spent a fresh slot: used = %d", used)
	}
}

// assertStillRemoved checks that the removed installation keeps being
// refused even after garbage collection has done whatever it can.
func assertStillRemoved(t *testing.T, store *KubernetesStore, kube *kubernetesfake.Clientset, registration Registration, installation string) {
	t.Helper()
	ctx := context.Background()
	claim, err := kube.CoreV1().Secrets("vorp-system").Get(ctx, registration.CredentialSecretName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("tombstone gone: %v", err)
	}
	if !claimMarkedRemoved(claim) || len(claim.OwnerReferences) != 0 {
		t.Fatalf("claim must stay a tombstone out of GC reach: owners=%v labels=%v", claim.OwnerReferences, claim.Labels)
	}
	token, err := store.CreateEnrollmentToken(ctx, EnrollmentTokenRequest{Kind: EnrollmentTokenKindStandard, TTL: time.Hour, MaxInstallations: 2})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := standardEnroll(ctx, store, token.Value, installation); !errors.Is(err, ErrInstallationRemoved) {
		t.Fatalf("removed installation enrolled again: %v", err)
	}
}

// A delete that happened although the call failed (a concurrent
// Remove won, or the answer was lost) must not undo the mark.
func TestKubernetesStore_RemovalKeepsTheMarkWhenTheDeleteOutcomeIsUnclear(t *testing.T) {
	for _, tc := range []struct {
		name   string
		answer error
	}{
		{"concurrent Remove won", apierrors.NewNotFound(RegistrationGVR.GroupResource(), "x")},
		{"answer lost after the delete", apierrors.NewTimeoutError("request timed out", 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, dynamicClient, kube := newFakeKubernetesStore(t)
			installation := "installation-identity-unclear"
			registration := revokedRegistration(t, store, installation)
			dynamicClient.PrependReactor("delete", "remoteclusterregistrations", func(action k8stesting.Action) (bool, runtime.Object, error) {
				name := action.(k8stesting.DeleteAction).GetName()
				_ = dynamicClient.Tracker().Delete(RegistrationGVR, "vorp-system", name)
				return true, nil, tc.answer
			})
			if err := store.RemoveRevokedRegistration(context.Background(), registration.ClusterID); err == nil {
				t.Fatal("the failed delete answer must surface")
			}
			assertStillRemoved(t, store, kube, registration, installation)
		})
	}
}

func TestKubernetesStore_RemovalLostToRecoveryLeavesAnInertMark(t *testing.T) {
	store, dynamicClient, kube := newFakeKubernetesStore(t)
	ctx := context.Background()
	registration := revokedRegistration(t, store, "installation-identity-raced")
	dynamicClient.PrependReactor("delete", "remoteclusterregistrations", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewConflict(RegistrationGVR.GroupResource(), registration.ClusterID, errors.New("precondition failed"))
	})

	if err := store.RemoveRevokedRegistration(ctx, registration.ClusterID); !errors.Is(err, ErrRegistrationChanged) {
		t.Fatalf("delete lost to a recovery: %v", err)
	}
	claim, err := kube.CoreV1().Secrets("vorp-system").Get(ctx, registration.CredentialSecretName, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !claimMarkedRemoved(claim) {
		t.Fatal("the mark is never undone")
	}
	if err := store.checkInstallationNotRemoved(ctx, registration.Identity.InstallationIDHash); err != nil {
		t.Fatalf("a mark on a live registration's claim must not block it: %v", err)
	}
}

// interruptedRecovery leaves a REVOKED registration whose recovery replaced
// the claim but never reached PENDING (its agent went away).
func interruptedRecovery(t *testing.T, store *KubernetesStore) Registration {
	t.Helper()
	ctx := context.Background()
	original := resolveLifecycleTestRegistration(t, store)
	revoked, err := store.RevokeAgentAccess(ctx, original.ClusterID)
	if err != nil {
		t.Fatal(err)
	}
	store.beforeRecoveryStatusUpdate = func() error { return errors.New("agent went away") }
	if _, err := store.RecoverRegistration(ctx, revoked.ClusterID, recoveryRequestAt(revoked, ResolveRequest{
		InstallationID: "installation-identity-recovering", ClusterFingerprint: revoked.Identity.ClusterFingerprint, DisplayName: "cluster",
	})); err == nil {
		t.Fatal("the recovery was meant to stop half-way")
	}
	store.beforeRecoveryStatusUpdate = nil
	resource, err := store.registrations.Get(ctx, revoked.ClusterID, metav1.GetOptions{})
	if err != nil || resource.GetAnnotations()[recoverySupersededClaimKey] == "" {
		t.Fatalf("no unfinished recovery journal: %v", err)
	}
	return revoked
}

// An unfinished recovery must not block Remove for ever with
// "retry"; Remove finishes it like Revoke, and revoke → remove works.
func TestKubernetesStore_RemoveFinishesAnInterruptedRecovery(t *testing.T) {
	store, _, _ := newFakeKubernetesStore(t)
	ctx := context.Background()
	revoked := interruptedRecovery(t, store)

	if err := store.RemoveRevokedRegistration(ctx, revoked.ClusterID); !errors.Is(err, ErrRegistrationNotRevoked) {
		t.Fatalf("removal over an interrupted recovery: %v", err)
	}
	resource, err := store.registrations.Get(ctx, revoked.ClusterID, metav1.GetOptions{})
	if err != nil || resource.GetAnnotations()[recoverySupersededClaimKey] != "" {
		t.Fatalf("recovery journal must be finished: %v %v", err, resource.GetAnnotations())
	}
	if _, err := store.RevokeAgentAccess(ctx, revoked.ClusterID); err != nil {
		t.Fatal(err)
	}
	if err := store.RemoveRevokedRegistration(ctx, revoked.ClusterID); err != nil {
		t.Fatalf("revoke, then remove: %v", err)
	}
}

// A recovery that finished between Remove's read and its mark
// deleted the superseded claim; no bare tombstone may block that installation.
func TestKubernetesStore_NoBareTombstoneForAClaimARecoverySuperseded(t *testing.T) {
	store, dynamicClient, kube := newFakeKubernetesStore(t)
	ctx := context.Background()
	stale := revokedRegistration(t, store, "installation-identity-superseded")
	// The recovery's outcome: the registration points at another claim and the
	// superseded one is gone.
	resource, err := dynamicClient.Resource(RegistrationGVR).Namespace("vorp-system").Get(ctx, stale.ClusterID, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err := unstructured.SetNestedField(resource.Object, "rci-recovered", "spec", "secretRef", "name"); err != nil {
		t.Fatal(err)
	}
	if _, err := dynamicClient.Resource(RegistrationGVR).Namespace("vorp-system").Update(ctx, resource, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := kube.CoreV1().Secrets("vorp-system").Delete(ctx, stale.CredentialSecretName, metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}

	if err := store.markInstallationRemoved(ctx, stale); !errors.Is(err, ErrRegistrationChanged) {
		t.Fatalf("mark of a superseded claim: %v", err)
	}
	if _, err := kube.CoreV1().Secrets("vorp-system").Get(ctx, stale.CredentialSecretName, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("a bare tombstone was created for the superseded installation: %v", err)
	}
}

// The re-assert after the delete restores the tombstone if something gave
// the claim an owner meanwhile (with the ensureClaimOwner guard nothing
// should, but the delete would otherwise hand it to garbage collection).
func TestKubernetesStore_RemovalReassertsTheMarkAfterTheDelete(t *testing.T) {
	store, dynamicClient, kube := newFakeKubernetesStore(t)
	ctx := context.Background()
	installation := "installation-identity-reassert"
	registration := revokedRegistration(t, store, installation)
	dynamicClient.PrependReactor("delete", "remoteclusterregistrations", func(action k8stesting.Action) (bool, runtime.Object, error) {
		claim, err := kube.CoreV1().Secrets("vorp-system").Get(ctx, registration.CredentialSecretName, metav1.GetOptions{})
		if err == nil {
			claim.OwnerReferences = []metav1.OwnerReference{{APIVersion: APIVersion, Kind: Kind, Name: registration.ClusterID, UID: types.UID(registration.UID)}}
			_, _ = kube.CoreV1().Secrets("vorp-system").Update(ctx, claim, metav1.UpdateOptions{})
		}
		return false, nil, nil
	})
	if err := store.RemoveRevokedRegistration(ctx, registration.ClusterID); err != nil {
		t.Fatal(err)
	}
	assertStillRemoved(t, store, kube, registration, installation)
}

// A failed re-assert is its own outcome: the registration is gone, the
// service reports success, and the gateway logs it as an error.
func TestService_RemoveReportsAnUnconfirmedMarkAsDone(t *testing.T) {
	store, dynamicClient, kube := newFakeKubernetesStore(t)
	ctx := context.Background()
	registration := revokedRegistration(t, store, "installation-identity-unconfirmed")
	service := newTestRegistryServiceWithOptions(t, store, WithRegistrationRemover(store))
	path := filepath.Join(t.TempDir(), "gateway.log")
	logger, err := logpkg.New(&logpkg.Config{Level: logpkg.LevelError, Format: "json", Output: path})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = logger.Close() })
	service.logger = logger
	dynamicClient.PrependReactor("delete", "remoteclusterregistrations", func(k8stesting.Action) (bool, runtime.Object, error) {
		kube.Fake.PrependReactor("get", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewServiceUnavailable("etcd is busy")
		})
		return false, nil, nil
	})
	if _, err := service.RemoveAgentRegistration(ctx, &controlv1.RemoveAgentRegistrationRequest{ClusterId: registration.ClusterID}); err != nil {
		t.Fatalf("removal with an unconfirmed mark: %s", status.Code(err))
	}
	if _, err := store.Get(ctx, registration.ClusterID); !apierrors.IsNotFound(err) {
		t.Fatalf("registration must be gone: %v", err)
	}
	lines, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(lines), "mark was not re-confirmed") || !strings.Contains(string(lines), registration.ClusterID) {
		t.Fatalf("log = %q, want the unconfirmed mark of the cluster", lines)
	}
}

// Bootstrap read the claim before a Remove marked it
// and deleted the registration; the registration must not be recreated.
func TestKubernetesStore_EnsureRegistrationRefusesAClaimRemovedMeanwhile(t *testing.T) {
	store, _, kube := newFakeKubernetesStore(t)
	ctx := context.Background()
	installation := "installation-identity-race-c"
	registration := revokedRegistration(t, store, installation)
	staleClaim, err := kube.CoreV1().Secrets("vorp-system").Get(ctx, registration.CredentialSecretName, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.RemoveRevokedRegistration(ctx, registration.ClusterID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.ensureRegistration(ctx, staleClaim, "spoke"); !errors.Is(err, ErrInstallationRemoved) {
		t.Fatalf("registration recreated from a stale claim: %v", err)
	}
	if _, err := store.Get(ctx, registration.ClusterID); !apierrors.IsNotFound(err) {
		t.Fatalf("removed registration came back: %v", err)
	}
}

// A bootstrap between the mark and the delete must
// not hand the marked claim an owner that garbage collection would follow.
func TestKubernetesStore_MarkedClaimNeverGetsAnOwnerBack(t *testing.T) {
	store, dynamicClient, kube := newFakeKubernetesStore(t)
	ctx := context.Background()
	installation := "installation-identity-race-d"
	registration := revokedRegistration(t, store, installation)
	if err := store.markInstallationRemoved(ctx, registration); err != nil {
		t.Fatal(err)
	}
	resource, err := dynamicClient.Resource(RegistrationGVR).Namespace("vorp-system").Get(ctx, registration.ClusterID, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ensureClaimOwner(ctx, registration.CredentialSecretName, resource); err != nil {
		t.Fatal(err)
	}
	// Checked here, not only after Remove: Remove's own re-assert would mask a
	// missing guard.
	claim, err := kube.CoreV1().Secrets("vorp-system").Get(ctx, registration.CredentialSecretName, metav1.GetOptions{})
	if err != nil || len(claim.OwnerReferences) != 0 {
		t.Fatalf("ensureClaimOwner gave a marked claim an owner: %v %v", err, claim.OwnerReferences)
	}
	if err := store.RemoveRevokedRegistration(ctx, registration.ClusterID); err != nil {
		t.Fatal(err)
	}
	assertStillRemoved(t, store, kube, registration, installation)
}

func TestService_RemoveSucceedsWhenRecoveryTokenSweepFails(t *testing.T) {
	store, _, kube := newFakeKubernetesStore(t)
	ctx := context.Background()
	registration := revokedRegistration(t, store, "installation-identity-sweep")
	service := newTestRegistryServiceWithOptions(t, store, WithRegistrationRemover(store))
	kube.Fake.PrependReactor("list", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewServiceUnavailable("etcd is busy")
	})

	if err := store.RemoveRevokedRegistration(ctx, registration.ClusterID); !errors.Is(err, ErrRemovalCleanupIncomplete) {
		t.Fatalf("store result: %v", err)
	}
	if _, err := store.Get(ctx, registration.ClusterID); !apierrors.IsNotFound(err) {
		t.Fatalf("registration must be gone despite the failed sweep: %v", err)
	}

	second := revokedRegistration(t, store, "installation-identity-sweep-2")
	if _, err := service.RemoveAgentRegistration(ctx, &controlv1.RemoveAgentRegistrationRequest{ClusterId: second.ClusterID}); err != nil {
		t.Fatalf("service must report the completed removal: %s", status.Code(err))
	}
}

func TestKubernetesStore_CleanupDropsRecoveryTokensOfRemovedClusters(t *testing.T) {
	store, _, _ := newFakeKubernetesStore(t)
	ctx := context.Background()
	registration := revokedRegistration(t, store, "installation-identity-orphan")
	recovery, err := store.CreateEnrollmentToken(ctx, EnrollmentTokenRequest{
		Kind: EnrollmentTokenKindRecovery, TTL: time.Hour, MaxInstallations: 1, RecoveryClusterID: registration.ClusterID,
	})
	if err != nil {
		t.Fatal(err)
	}
	live := revokedRegistration(t, store, "installation-identity-live")
	kept, err := store.CreateEnrollmentToken(ctx, EnrollmentTokenRequest{
		Kind: EnrollmentTokenKindRecovery, TTL: time.Hour, MaxInstallations: 1, RecoveryClusterID: live.ClusterID,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Deleted without Remove's sweep (a failed or raced sweep).
	if err := store.registrations.Delete(ctx, registration.ClusterID, metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CleanupExpiredEnrollmentTokens(ctx, 10); err != nil {
		t.Fatal(err)
	}
	page, err := store.ListEnrollmentTokens(ctx, 100, "")
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	for _, token := range page.Tokens {
		ids[token.ID] = true
	}
	if ids[recovery.ID] || !ids[kept.ID] {
		t.Fatalf("tokens after cleanup = %v (orphan %s, live %s)", ids, recovery.ID, kept.ID)
	}
}

func TestKubernetesStore_RemovalSweepWalksEveryPage(t *testing.T) {
	store, _, kube := newFakeKubernetesStore(t)
	paginateSecretLists(kube, 2)
	ctx := context.Background()
	registration := revokedRegistration(t, store, "installation-identity-paged")
	for range 3 {
		if _, err := store.CreateEnrollmentToken(ctx, EnrollmentTokenRequest{
			Kind: EnrollmentTokenKindRecovery, TTL: time.Hour, MaxInstallations: 1, RecoveryClusterID: registration.ClusterID,
		}); err != nil {
			t.Fatal(err)
		}
	}
	standard, err := store.CreateEnrollmentToken(ctx, EnrollmentTokenRequest{Kind: EnrollmentTokenKindStandard, TTL: time.Hour, MaxInstallations: 1})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.RemoveRevokedRegistration(ctx, registration.ClusterID); err != nil {
		t.Fatal(err)
	}
	var ids []string
	cursor := ""
	for {
		page, err := store.ListEnrollmentTokens(ctx, 2, cursor)
		if err != nil {
			t.Fatal(err)
		}
		for _, token := range page.Tokens {
			ids = append(ids, token.ID)
		}
		if page.Continue == "" {
			break
		}
		cursor = page.Continue
	}
	if len(ids) != 1 || ids[0] != standard.ID {
		t.Fatalf("tokens after a paged sweep = %v, want only %s", ids, standard.ID)
	}
}

func TestRegistryStatusError_InstallationRemoved(t *testing.T) {
	if code := status.Code(registryStatusError(ErrInstallationRemoved)); code != codes.FailedPrecondition {
		t.Fatalf("removed installation code = %s", code)
	}
}

// paginateSecretLists makes the fake clientset honor Continue and return at
// most pageSize Secrets per call, as a real API server may.
func paginateSecretLists(kube *kubernetesfake.Clientset, pageSize int) {
	kube.Fake.PrependReactor("list", "secrets", func(action k8stesting.Action) (bool, runtime.Object, error) {
		list := action.(k8stesting.ListActionImpl)
		objects, err := kube.Tracker().List(corev1.SchemeGroupVersion.WithResource("secrets"), corev1.SchemeGroupVersion.WithKind("Secret"), list.GetNamespace())
		if err != nil {
			return true, nil, err
		}
		selector := list.ListRestrictions.Labels
		var matched []corev1.Secret
		for _, secret := range objects.(*corev1.SecretList).Items {
			if selector == nil || selector.Matches(labels.Set(secret.Labels)) {
				matched = append(matched, secret)
			}
		}
		sort.Slice(matched, func(i, j int) bool { return matched[i].Name < matched[j].Name })
		// Like etcd, continue after the last returned key, so deletions
		// between pages never shift the walk.
		start := sort.Search(len(matched), func(i int) bool { return matched[i].Name > list.ListOptions.Continue })
		end := min(start+pageSize, len(matched))
		page := &corev1.SecretList{Items: matched[start:end]}
		if end < len(matched) {
			page.Continue = matched[end-1].Name
		}
		return true, page, nil
	})
}
