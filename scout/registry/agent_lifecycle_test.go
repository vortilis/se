// agent_lifecycle_test.go verifies monotonic trust epochs and revoke/recovery
// fencing without a tunnel.
package registry

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	k8stesting "k8s.io/client-go/testing"
)

func TestKubernetesStore_RevokeIsMonotonicAndIdempotent(t *testing.T) {
	store, _, _ := newFakeKubernetesStore(t)
	registration := resolveLifecycleTestRegistration(t, store)
	if registration.LifecycleGeneration != 1 {
		t.Fatalf("initial lifecycle generation = %d, want 1", registration.LifecycleGeneration)
	}

	const callers = 16
	results := make(chan Registration, callers)
	errorsCh := make(chan error, callers)
	var workers sync.WaitGroup
	for range callers {
		workers.Add(1)
		go func() {
			defer workers.Done()
			revoked, err := store.RevokeAgentAccess(context.Background(), registration.ClusterID)
			if err != nil {
				errorsCh <- err
				return
			}
			results <- revoked
		}()
	}
	workers.Wait()
	close(results)
	close(errorsCh)
	for err := range errorsCh {
		t.Fatalf("RevokeAgentAccess() failed: %v", err)
	}
	for revoked := range results {
		if revoked.Phase != RegistrationPhaseRevoked || revoked.LifecycleGeneration != 2 || revoked.IdentityRevision != 1 {
			t.Fatalf("revoked registration = %#v", revoked)
		}
	}
	current, err := store.Get(context.Background(), registration.ClusterID)
	if err != nil || current.Phase != RegistrationPhaseRevoked || current.LifecycleGeneration != 2 {
		t.Fatalf("persisted revoked registration = %#v, %v", current, err)
	}
}

func TestKubernetesStore_RevokeReconcilesCommittedStatusWithLostResponse(t *testing.T) {
	store, dynamicClient, _ := newFakeKubernetesStore(t)
	registration := resolveLifecycleTestRegistration(t, store)
	var once sync.Once
	dynamicClient.PrependReactor("update", "remoteclusterregistrations", func(action k8stesting.Action) (bool, runtime.Object, error) {
		update := action.(k8stesting.UpdateAction)
		if update.GetSubresource() != "status" {
			return false, nil, nil
		}
		resource := update.GetObject().(*unstructured.Unstructured)
		intercepted := false
		once.Do(func() { intercepted = true })
		if !intercepted {
			return false, nil, nil
		}
		if err := dynamicClient.Tracker().Update(RegistrationGVR, resource.DeepCopy(), "vorp-system"); err != nil {
			t.Fatalf("commit intercepted revoke status update: %v", err)
		}
		return true, nil, errors.New("simulated revoke response loss after commit")
	})

	revoked, err := store.RevokeAgentAccess(context.Background(), registration.ClusterID)
	if err != nil {
		t.Fatal(err)
	}
	if revoked.Phase != RegistrationPhaseRevoked || revoked.LifecycleGeneration != 2 {
		t.Fatalf("reconciled revoke = %#v", revoked)
	}
}

func TestKubernetesStore_RevokedRecoveryAdvancesBothEpochs(t *testing.T) {
	store, _, _ := newFakeKubernetesStore(t)
	original := resolveLifecycleTestRegistration(t, store)
	revoked, err := store.RevokeAgentAccess(context.Background(), original.ClusterID)
	if err != nil {
		t.Fatal(err)
	}
	token, err := store.CreateEnrollmentToken(context.Background(), EnrollmentTokenRequest{
		Kind: EnrollmentTokenKindRecovery, TTL: time.Hour, MaxInstallations: 1, RecoveryClusterID: original.ClusterID,
	})
	if err != nil {
		t.Fatal(err)
	}
	authorization, err := store.AuthorizeEnrollment(context.Background(), token.Value, "installation-identity-new", original.Identity.ClusterFingerprint)
	if err != nil {
		t.Fatal(err)
	}
	if authorization.RecoveryIdentityRevision != revoked.IdentityRevision || authorization.RecoveryLifecycleGeneration != revoked.LifecycleGeneration {
		t.Fatalf("recovery authorization = %#v, revoked = %#v", authorization, revoked)
	}

	recovered, err := store.RecoverRegistration(context.Background(), original.ClusterID, RecoveryRequest{
		ResolveRequest: ResolveRequest{
			InstallationID: "installation-identity-new", ClusterFingerprint: original.Identity.ClusterFingerprint, DisplayName: "cluster",
		},
		ExpectedIdentityRevision: authorization.RecoveryIdentityRevision, ExpectedLifecycleGeneration: authorization.RecoveryLifecycleGeneration,
	})
	if err != nil {
		t.Fatal(err)
	}
	if recovered.Phase != RegistrationPhasePending || recovered.IdentityRevision != 2 || recovered.LifecycleGeneration != 3 {
		t.Fatalf("recovered registration = %#v", recovered)
	}

	retry, err := store.RecoverRegistration(context.Background(), original.ClusterID, RecoveryRequest{
		ResolveRequest: ResolveRequest{
			InstallationID: "installation-identity-new", ClusterFingerprint: original.Identity.ClusterFingerprint, DisplayName: "cluster",
		},
		ExpectedIdentityRevision: authorization.RecoveryIdentityRevision, ExpectedLifecycleGeneration: authorization.RecoveryLifecycleGeneration,
	})
	if err != nil || retry.IdentityRevision != 2 || retry.LifecycleGeneration != 3 {
		t.Fatalf("idempotent recovery = %#v, %v", retry, err)
	}
}

func TestKubernetesStore_SameInstallationRecoveryAdvancesBothEpochs(t *testing.T) {
	store, _, _ := newFakeKubernetesStore(t)
	original := resolveLifecycleTestRegistration(t, store)
	revoked, err := store.RevokeAgentAccess(context.Background(), original.ClusterID)
	if err != nil {
		t.Fatal(err)
	}
	recovered, err := store.RecoverRegistration(context.Background(), original.ClusterID, RecoveryRequest{
		ResolveRequest: ResolveRequest{
			InstallationID: "installation-identity-old", ClusterFingerprint: original.Identity.ClusterFingerprint, DisplayName: "cluster",
		},
		ExpectedIdentityRevision: revoked.IdentityRevision, ExpectedLifecycleGeneration: revoked.LifecycleGeneration,
	})
	if err != nil {
		t.Fatal(err)
	}
	if recovered.Identity.InstallationIDHash != original.Identity.InstallationIDHash || recovered.CredentialSecretName != original.CredentialSecretName {
		t.Fatalf("same-installation recovery changed claim identity: %#v", recovered)
	}
	if recovered.Phase != RegistrationPhasePending || recovered.IdentityRevision != 2 || recovered.LifecycleGeneration != 3 {
		t.Fatalf("same-installation recovery = %#v", recovered)
	}
}

func TestKubernetesStore_StaleRecoveryTokenCannotUndoLaterRevoke(t *testing.T) {
	store, _, _ := newFakeKubernetesStore(t)
	original := resolveLifecycleTestRegistration(t, store)
	token, err := store.CreateEnrollmentToken(context.Background(), EnrollmentTokenRequest{
		Kind: EnrollmentTokenKindRecovery, TTL: time.Hour, MaxInstallations: 1, RecoveryClusterID: original.ClusterID,
	})
	if err != nil {
		t.Fatal(err)
	}
	authorization, err := store.AuthorizeEnrollment(context.Background(), token.Value, "installation-identity-new", original.Identity.ClusterFingerprint)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.RevokeAgentAccess(context.Background(), original.ClusterID); err != nil {
		t.Fatal(err)
	}
	_, err = store.RecoverRegistration(context.Background(), original.ClusterID, RecoveryRequest{
		ResolveRequest: ResolveRequest{
			InstallationID: "installation-identity-new", ClusterFingerprint: original.Identity.ClusterFingerprint, DisplayName: "cluster",
		},
		ExpectedIdentityRevision: authorization.RecoveryIdentityRevision, ExpectedLifecycleGeneration: authorization.RecoveryLifecycleGeneration,
	})
	if !errors.Is(err, ErrStaleAgentLifecycle) {
		t.Fatalf("stale recovery error = %v, want ErrStaleAgentLifecycle", err)
	}
}

func TestKubernetesStore_RevokeWinsCertificateBindRace(t *testing.T) {
	store, _, _ := newFakeKubernetesStore(t)
	now := time.Date(2026, 9, 24, 12, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return now }
	registration := resolveLifecycleTestRegistration(t, store)
	_, linked, err := store.BindAgentCertificate(context.Background(), registration, lifecycleTestCertificate("key-old", now), 2)
	if err != nil {
		t.Fatal(err)
	}

	blocked := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	store.beforeAgentCertificateUpdate = func() error {
		once.Do(func() {
			close(blocked)
			<-release
		})
		return apierrors.NewConflict(corev1.Resource("secrets"), linked.AgentCredentialSecretName, errors.New("revoke won"))
	}
	bindResult := make(chan error, 1)
	go func() {
		_, _, bindErr := store.BindAgentCertificate(context.Background(), linked, lifecycleTestCertificate("key-stale", now), 2)
		bindResult <- bindErr
	}()
	<-blocked
	if _, err := store.RevokeAgentAccess(context.Background(), linked.ClusterID); err != nil {
		t.Fatal(err)
	}
	close(release)
	if bindErr := <-bindResult; !errors.Is(bindErr, ErrStaleAgentLifecycle) {
		t.Fatalf("stale certificate bind error = %v, want ErrStaleAgentLifecycle", bindErr)
	}
	secret, err := store.secrets.Get(context.Background(), linked.AgentCredentialSecretName, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	_, generation, records, err := decodeAgentCredentialData(secret)
	if err != nil || generation != 1 || len(records) != 1 || records[0].PublicKeyHash != "key-old" {
		t.Fatalf("credential state after revoke race = generation %d, records %#v, err=%v", generation, records, err)
	}
}

func TestKubernetesStore_RevokeFinalizesConcurrentRecoveryBeforeAdvancingEpoch(t *testing.T) {
	store, _, _ := newFakeKubernetesStore(t)
	original := resolveLifecycleTestRegistration(t, store)
	blocked := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int32
	store.beforeRecoveryStatusUpdate = func() error {
		if calls.Add(1) == 1 {
			close(blocked)
			<-release
			return apierrors.NewConflict(RegistrationGVR.GroupResource(), original.ClusterID, errors.New("revoke won"))
		}
		return nil
	}

	recoveryResult := make(chan error, 1)
	go func() {
		_, recoverErr := store.RecoverRegistration(context.Background(), original.ClusterID, recoveryRequestAt(original, ResolveRequest{
			InstallationID: "installation-identity-new", ClusterFingerprint: original.Identity.ClusterFingerprint, DisplayName: "cluster",
		}))
		recoveryResult <- recoverErr
	}()
	<-blocked
	revoked, err := store.RevokeAgentAccess(context.Background(), original.ClusterID)
	if err != nil {
		close(release)
		t.Fatal(err)
	}
	close(release)
	if recoverErr := <-recoveryResult; !errors.Is(recoverErr, ErrStaleAgentLifecycle) {
		t.Fatalf("concurrent recovery error = %v, want ErrStaleAgentLifecycle", recoverErr)
	}
	if revoked.Phase != RegistrationPhaseRevoked || revoked.IdentityRevision != 2 || revoked.LifecycleGeneration != 3 {
		t.Fatalf("revoke after recovery = %#v", revoked)
	}
	resource, err := store.registrations.Get(context.Background(), original.ClusterID, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if resource.GetAnnotations()[recoverySupersededClaimKey] != "" {
		t.Fatalf("recovery journal was not finalized before revoke: %#v", resource.GetAnnotations())
	}
}

func TestKubernetesStore_BindMigratesSchemaTwoCredentialSecret(t *testing.T) {
	store, dynamicClient, _ := newFakeKubernetesStore(t)
	now := time.Date(2026, 9, 24, 12, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return now }
	registration := resolveLifecycleTestRegistration(t, store)
	resource, err := dynamicClient.Resource(RegistrationGVR).Namespace("vorp-system").Get(context.Background(), registration.ClusterID, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	record := lifecycleTestCertificate("key-old", now)
	record.IdentityRevision = 1
	record.LifecycleGeneration = 0
	encoded, err := json.Marshal([]AgentCertificateRecord{record})
	if err != nil {
		t.Fatal(err)
	}
	secretName := agentCredentialSecretPrefix + registration.ClusterID
	if _, err = store.secrets.Create(context.Background(), &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: secretName, Namespace: "vorp-system", OwnerReferences: []metav1.OwnerReference{registrationOwnerReference(resource)}},
		Type:       corev1.SecretTypeOpaque,
		Data: map[string][]byte{
			agentCredentialSchemaKey: []byte(previousAgentCredentialSchema), agentCredentialRevisionKey: []byte("1"), agentCertificatesKey: encoded,
		},
	}, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}

	selected, _, err := store.BindAgentCertificate(context.Background(), registration, lifecycleTestCertificate("key-old", now), 2)
	if err != nil || selected.SerialNumber != "key-old" {
		t.Fatalf("schema-2 bind = %#v, %v", selected, err)
	}
	secret, err := store.secrets.Get(context.Background(), secretName, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	revision, generation, records, err := decodeAgentCredentialData(secret)
	if err != nil || revision != 1 || generation != 1 || len(records) != 1 || records[0].LifecycleGeneration != 1 {
		t.Fatalf("migrated schema-2 credential = revision %d, generation %d, records %#v, err=%v", revision, generation, records, err)
	}
}

func resolveLifecycleTestRegistration(t *testing.T, store *KubernetesStore) Registration {
	t.Helper()
	registration, _, err := store.Resolve(context.Background(), ResolveRequest{
		InstallationID: "installation-identity-old", ClusterFingerprint: "k8suid:v1:" + strings.Repeat("a", 64), DisplayName: "cluster",
	})
	if err != nil {
		t.Fatal(err)
	}
	return registration
}

func lifecycleTestCertificate(key string, now time.Time) AgentCertificateRecord {
	return AgentCertificateRecord{
		PublicKeyHash: key, SerialNumber: key, CertificatePEM: []byte("certificate-" + key),
		CABundlePEM: []byte("ca"), ExpiresAt: now.Add(time.Hour),
	}
}
