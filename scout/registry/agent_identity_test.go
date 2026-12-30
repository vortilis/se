// agent_identity_test.go verifies recovery and bounded certificate persistence.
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
	dynamicfake "k8s.io/client-go/dynamic/fake"
	k8stesting "k8s.io/client-go/testing"
)

func TestKubernetesStore_RecoveryReplacesClaimAndPreservesStableIdentity(t *testing.T) {
	store, dynamicClient, _ := newFakeKubernetesStore(t)
	fingerprint := "k8suid:v1:" + strings.Repeat("a", 64)
	original, _, err := store.Resolve(context.Background(), ResolveRequest{InstallationID: "installation-identity-old", ClusterFingerprint: fingerprint, DisplayName: "cluster"})
	if err != nil {
		t.Fatal(err)
	}
	recoveryRequest := recoveryRequestAt(original, ResolveRequest{InstallationID: "installation-identity-new", ClusterFingerprint: fingerprint, DisplayName: "cluster"})
	recovered, err := store.RecoverRegistration(context.Background(), original.ClusterID, recoveryRequest)
	if err != nil {
		t.Fatal(err)
	}
	if recovered.ClusterID != original.ClusterID || recovered.RouteHost != original.RouteHost || recovered.IdentityRevision != 2 {
		t.Fatalf("recovered identity = %#v, original = %#v", recovered, original)
	}
	if recovered.CredentialSecretName == original.CredentialSecretName {
		t.Fatal("recovery retained the old claim")
	}
	if _, err := store.secrets.Get(context.Background(), original.CredentialSecretName, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("superseded claim still exists: %v", err)
	}
	resource, err := dynamicClient.Resource(RegistrationGVR).Namespace("vorp-system").Get(context.Background(), original.ClusterID, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if resource.GetLabels()[installationHashLabel] != installationHash("installation-identity-new") {
		t.Fatalf("registration label = %q", resource.GetLabels()[installationHashLabel])
	}
	if resource.GetAnnotations()[recoverySupersededClaimKey] != "" {
		t.Fatalf("recovery journal was not cleared: %#v", resource.GetAnnotations())
	}
	retry, err := store.RecoverRegistration(context.Background(), original.ClusterID, recoveryRequest)
	if err != nil || retry.IdentityRevision != 2 {
		t.Fatalf("idempotent recovery = %#v, %v", retry, err)
	}
}

func TestKubernetesStore_RecoveryRejectsWrongFingerprint(t *testing.T) {
	store, _, _ := newFakeKubernetesStore(t)
	original, _, err := store.Resolve(context.Background(), ResolveRequest{InstallationID: "installation-identity-old", ClusterFingerprint: "fingerprint-a", DisplayName: "cluster"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = store.RecoverRegistration(context.Background(), original.ClusterID, recoveryRequestAt(original, ResolveRequest{InstallationID: "installation-identity-new", ClusterFingerprint: "fingerprint-b", DisplayName: "cluster"}))
	if !errors.Is(err, ErrRecoveryFingerprint) {
		t.Fatalf("recovery error = %v", err)
	}
}

func TestKubernetesStore_RecoveryReconcilesCommittedUpdateWithLostResponse(t *testing.T) {
	store, dynamicClient, _ := newFakeKubernetesStore(t)
	fingerprint := "k8suid:v1:" + strings.Repeat("a", 64)
	original, _, err := store.Resolve(context.Background(), ResolveRequest{InstallationID: "installation-identity-old", ClusterFingerprint: fingerprint, DisplayName: "cluster"})
	if err != nil {
		t.Fatal(err)
	}
	newHash := installationHash("installation-identity-new")
	var once sync.Once
	dynamicClient.PrependReactor("update", "remoteclusterregistrations", func(action k8stesting.Action) (bool, runtime.Object, error) {
		update := action.(k8stesting.UpdateAction)
		resource := update.GetObject().(*unstructured.Unstructured)
		if resource.GetLabels()[installationHashLabel] != newHash {
			return false, nil, nil
		}
		intercepted := false
		once.Do(func() { intercepted = true })
		if !intercepted {
			return false, nil, nil
		}
		if err := dynamicClient.Tracker().Update(RegistrationGVR, resource.DeepCopy(), "vorp-system"); err != nil {
			t.Fatalf("commit intercepted recovery update: %v", err)
		}
		return true, nil, errors.New("simulated response loss after commit")
	})
	recovered, err := store.RecoverRegistration(context.Background(), original.ClusterID, recoveryRequestAt(original, ResolveRequest{InstallationID: "installation-identity-new", ClusterFingerprint: fingerprint, DisplayName: "cluster"}))
	if err != nil {
		t.Fatal(err)
	}
	if recovered.Identity.InstallationIDHash != newHash || recovered.IdentityRevision != 2 || recovered.Phase != RegistrationPhasePending {
		t.Fatalf("reconciled recovery = %#v", recovered)
	}
	if _, err := store.secrets.Get(context.Background(), recovered.CredentialSecretName, metav1.GetOptions{}); err != nil {
		t.Fatalf("current claim was removed after ambiguous update: %v", err)
	}
}

func TestKubernetesStore_RecoveryReconcilesLegacyRevisionWithLostResponse(t *testing.T) {
	store, dynamicClient, _ := newFakeKubernetesStore(t)
	fingerprint := "k8suid:v1:" + strings.Repeat("a", 64)
	original, _, err := store.Resolve(context.Background(), ResolveRequest{InstallationID: "installation-identity-old", ClusterFingerprint: fingerprint, DisplayName: "cluster"})
	if err != nil {
		t.Fatal(err)
	}
	registrations := dynamicClient.Resource(RegistrationGVR).Namespace("vorp-system")
	resource, err := registrations.Get(context.Background(), original.ClusterID, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	typed, err := registrationResourceFromUnstructured(resource)
	if err != nil {
		t.Fatal(err)
	}
	typed.Spec.IdentityRevision = 0
	object, err := runtime.DefaultUnstructuredConverter.ToUnstructured(typed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = registrations.Update(context.Background(), &unstructured.Unstructured{Object: object}, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}

	newHash := installationHash("installation-identity-new")
	var once sync.Once
	dynamicClient.PrependReactor("update", "remoteclusterregistrations", func(action k8stesting.Action) (bool, runtime.Object, error) {
		update := action.(k8stesting.UpdateAction)
		updated := update.GetObject().(*unstructured.Unstructured)
		if updated.GetLabels()[installationHashLabel] != newHash {
			return false, nil, nil
		}
		intercepted := false
		once.Do(func() { intercepted = true })
		if !intercepted {
			return false, nil, nil
		}
		if err := dynamicClient.Tracker().Update(RegistrationGVR, updated.DeepCopy(), "vorp-system"); err != nil {
			t.Fatalf("commit intercepted legacy recovery update: %v", err)
		}
		return true, nil, errors.New("simulated response loss after legacy migration commit")
	})
	recovered, err := store.RecoverRegistration(context.Background(), original.ClusterID, recoveryRequestAt(original, ResolveRequest{InstallationID: "installation-identity-new", ClusterFingerprint: fingerprint, DisplayName: "cluster"}))
	if err != nil {
		t.Fatal(err)
	}
	if recovered.Identity.InstallationIDHash != newHash || recovered.IdentityRevision != 2 || recovered.LifecycleGeneration != 2 || recovered.Phase != RegistrationPhasePending {
		t.Fatalf("reconciled legacy recovery = %#v", recovered)
	}
	retry, err := store.RecoverRegistration(context.Background(), original.ClusterID, recoveryRequestAt(original, ResolveRequest{InstallationID: "installation-identity-new", ClusterFingerprint: fingerprint, DisplayName: "cluster"}))
	if err != nil || retry.IdentityRevision != 2 || retry.LifecycleGeneration != 2 {
		t.Fatalf("idempotent legacy recovery = %#v, %v", retry, err)
	}
}

func TestKubernetesStore_RecoveryReconcilesCommittedPendingStatusWithLostResponse(t *testing.T) {
	store, dynamicClient, _ := newFakeKubernetesStore(t)
	fingerprint := "k8suid:v1:" + strings.Repeat("a", 64)
	original, _, err := store.Resolve(context.Background(), ResolveRequest{InstallationID: "installation-identity-old", ClusterFingerprint: fingerprint, DisplayName: "cluster"})
	if err != nil {
		t.Fatal(err)
	}
	setRegistrationPhase(t, dynamicClient, original.ClusterID, RegistrationPhaseActive)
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
			t.Fatalf("commit intercepted recovery status update: %v", err)
		}
		return true, nil, errors.New("simulated status response loss after commit")
	})
	recovered, err := store.RecoverRegistration(context.Background(), original.ClusterID, recoveryRequestAt(original, ResolveRequest{InstallationID: "installation-identity-new", ClusterFingerprint: fingerprint, DisplayName: "cluster"}))
	if err != nil {
		t.Fatal(err)
	}
	if recovered.Phase != RegistrationPhasePending || recovered.IdentityRevision != 2 {
		t.Fatalf("reconciled recovery = %#v", recovered)
	}
}

func TestKubernetesStore_RecoveryInvalidatesCertificatesAndRejectsStaleBind(t *testing.T) {
	store, dynamicClient, _ := newFakeKubernetesStore(t)
	now := time.Date(2026, 9, 21, 12, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return now }
	fingerprint := "k8suid:v1:" + strings.Repeat("a", 64)
	original, _, err := store.Resolve(context.Background(), ResolveRequest{InstallationID: "installation-identity-old", ClusterFingerprint: fingerprint, DisplayName: "cluster"})
	if err != nil {
		t.Fatal(err)
	}
	oldCertificate := AgentCertificateRecord{PublicKeyHash: "key-old", SerialNumber: "1", CertificatePEM: []byte("old"), CABundlePEM: []byte("ca"), ExpiresAt: now.Add(time.Hour)}
	_, linked, err := store.BindAgentCertificate(context.Background(), original, oldCertificate, 2)
	if err != nil {
		t.Fatal(err)
	}
	setRegistrationPhase(t, dynamicClient, linked.ClusterID, RegistrationPhaseActive)

	blocked := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	store.beforeAgentCertificateUpdate = func() error {
		once.Do(func() {
			close(blocked)
			<-release
		})
		return apierrors.NewConflict(corev1.Resource("secrets"), linked.AgentCredentialSecretName, errors.New("recovery won"))
	}

	bindResult := make(chan error, 1)
	go func() {
		_, _, bindErr := store.BindAgentCertificate(context.Background(), linked, AgentCertificateRecord{
			PublicKeyHash: "key-stale", SerialNumber: "2", CertificatePEM: []byte("stale"), CABundlePEM: []byte("ca"), ExpiresAt: now.Add(time.Hour),
		}, 2)
		bindResult <- bindErr
	}()
	<-blocked
	recovered, err := store.RecoverRegistration(context.Background(), linked.ClusterID, recoveryRequestAt(linked, ResolveRequest{InstallationID: "installation-identity-new", ClusterFingerprint: fingerprint, DisplayName: "cluster"}))
	if err != nil {
		t.Fatal(err)
	}
	close(release)
	if bindErr := <-bindResult; !errors.Is(bindErr, ErrStaleAgentIdentity) {
		t.Fatalf("stale certificate bind error = %v", bindErr)
	}
	if recovered.Phase != RegistrationPhasePending || recovered.IdentityRevision != 2 {
		t.Fatalf("recovered registration = %#v", recovered)
	}
	secret, err := store.secrets.Get(context.Background(), linked.AgentCredentialSecretName, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	revision, generation, records, err := decodeAgentCredentialData(secret)
	if err != nil {
		t.Fatal(err)
	}
	if revision != 2 || generation != 2 || len(records) != 0 {
		t.Fatalf("recovered credential state = revision %d, generation %d, records %#v", revision, generation, records)
	}
}

func TestKubernetesStore_OverlappingRecoveryCannotDeleteReusedCurrentClaim(t *testing.T) {
	store, _, _ := newFakeKubernetesStore(t)
	fingerprint := "k8suid:v1:" + strings.Repeat("a", 64)
	originalRequest := ResolveRequest{InstallationID: "installation-identity-old", ClusterFingerprint: fingerprint, DisplayName: "cluster"}
	original, _, err := store.Resolve(context.Background(), originalRequest)
	if err != nil {
		t.Fatal(err)
	}
	originalClaim, err := store.secrets.Get(context.Background(), original.CredentialSecretName, metav1.GetOptions{})
	if err != nil || originalClaim.UID == "" {
		t.Fatalf("fake installation claim UID = %q, err=%v", originalClaim.UID, err)
	}

	blocked := make(chan struct{})
	release := make(chan struct{})
	var deleteCalls atomic.Int32
	store.beforeSupersededClaimDelete = func() error {
		if deleteCalls.Add(1) == 1 {
			close(blocked)
			<-release
		}
		return nil
	}
	firstResult := make(chan error, 1)
	go func() {
		_, recoverErr := store.RecoverRegistration(context.Background(), original.ClusterID, recoveryRequestAt(original, ResolveRequest{
			InstallationID: "installation-identity-middle", ClusterFingerprint: fingerprint, DisplayName: "cluster",
		}))
		firstResult <- recoverErr
	}()
	select {
	case <-blocked:
	case firstErr := <-firstResult:
		t.Fatalf("first recovery finished before delete hook: %v", firstErr)
	case <-time.After(5 * time.Second):
		t.Fatal("first recovery did not reach superseded claim deletion")
	}

	middle, err := store.Get(context.Background(), original.ClusterID)
	if err != nil {
		close(release)
		t.Fatal(err)
	}
	second, err := store.RecoverRegistration(context.Background(), original.ClusterID, recoveryRequestAt(middle, originalRequest))
	if err != nil {
		close(release)
		t.Fatal(err)
	}
	close(release)
	if firstErr := <-firstResult; !errors.Is(firstErr, ErrStaleAgentIdentity) {
		t.Fatalf("stale recovery error = %v, want ErrStaleAgentIdentity", firstErr)
	}
	if second.CredentialSecretName != original.CredentialSecretName || second.IdentityRevision != 3 {
		t.Fatalf("second recovery = %#v", second)
	}
	if _, err := store.secrets.Get(context.Background(), second.CredentialSecretName, metav1.GetOptions{}); err != nil {
		t.Fatalf("current reused claim was deleted: %v", err)
	}
}

func TestKubernetesStore_BindAgentCertificateIsSeparateAndIdempotent(t *testing.T) {
	store, _, _ := newFakeKubernetesStore(t)
	now := time.Date(2026, 9, 21, 12, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return now }
	registration, _, err := store.Resolve(context.Background(), ResolveRequest{InstallationID: "installation-identity-0001", ClusterFingerprint: "fingerprint-a", DisplayName: "cluster"})
	if err != nil {
		t.Fatal(err)
	}
	candidate := AgentCertificateRecord{PublicKeyHash: "key-a", SerialNumber: "1", CertificatePEM: []byte("certificate"), CABundlePEM: []byte("ca"), ExpiresAt: now.Add(time.Hour)}
	selected, linked, err := store.BindAgentCertificate(context.Background(), registration, candidate, 1)
	if err != nil {
		t.Fatal(err)
	}
	if selected.PublicKeyHash != candidate.PublicKeyHash || linked.AgentCredentialSecretName == "" || linked.AgentCredentialSecretName == linked.CredentialSecretName {
		t.Fatalf("certificate binding = %#v, registration = %#v", selected, linked)
	}
	selected, _, err = store.BindAgentCertificate(context.Background(), linked, AgentCertificateRecord{PublicKeyHash: "key-a", SerialNumber: "2", CertificatePEM: []byte("new"), CABundlePEM: []byte("new-ca"), ExpiresAt: now.Add(2 * time.Hour)}, 1)
	if err != nil || selected.SerialNumber != "1" || string(selected.CABundlePEM) != "ca" {
		t.Fatalf("same-key retry selected = %#v, %v", selected, err)
	}
	_, _, err = store.BindAgentCertificate(context.Background(), linked, AgentCertificateRecord{PublicKeyHash: "key-b", SerialNumber: "3", CertificatePEM: []byte("other"), CABundlePEM: []byte("ca"), ExpiresAt: now.Add(time.Hour)}, 1)
	if !errors.Is(err, ErrAgentCertificateLimit) {
		t.Fatalf("certificate bound error = %v", err)
	}
	now = now.Add(2 * time.Hour)
	replaced, _, err := store.BindAgentCertificate(context.Background(), linked, AgentCertificateRecord{PublicKeyHash: "key-b", SerialNumber: "4", CertificatePEM: []byte("replacement"), CABundlePEM: []byte("rotated-ca"), ExpiresAt: now.Add(time.Hour)}, 1)
	if err != nil || replaced.SerialNumber != "4" {
		t.Fatalf("expired certificate replacement = %#v, %v", replaced, err)
	}
}

func TestKubernetesStore_BindAllowsPreExpiryRenewalOverlap(t *testing.T) {
	store, _, _ := newFakeKubernetesStore(t)
	now := time.Date(2026, 9, 24, 12, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return now }
	registration, _, err := store.Resolve(context.Background(), ResolveRequest{
		InstallationID: "installation-identity-overlap", ClusterFingerprint: "fingerprint-a", DisplayName: "cluster",
	})
	if err != nil {
		t.Fatal(err)
	}
	first := AgentCertificateRecord{PublicKeyHash: "key-a", SerialNumber: "1", CertificatePEM: []byte("certificate-a"), CABundlePEM: []byte("ca"), ExpiresAt: now.Add(time.Hour)}
	_, linked, err := store.BindAgentCertificate(context.Background(), registration, first, 2)
	if err != nil {
		t.Fatal(err)
	}
	second := AgentCertificateRecord{PublicKeyHash: "key-b", SerialNumber: "2", CertificatePEM: []byte("certificate-b"), CABundlePEM: []byte("ca"), ExpiresAt: now.Add(2 * time.Hour)}
	selected, _, err := store.BindAgentCertificate(context.Background(), linked, second, 2)
	if err != nil || selected.PublicKeyHash != second.PublicKeyHash {
		t.Fatalf("pre-expiry overlap binding = %#v, %v", selected, err)
	}
	secret, err := store.secrets.Get(context.Background(), linked.AgentCredentialSecretName, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	_, _, records, err := decodeAgentCredentialData(secret)
	if err != nil || len(records) != 2 {
		t.Fatalf("overlap records = %#v, %v", records, err)
	}
}

func TestKubernetesStore_BindMigratesLegacyAgentCredentialSecret(t *testing.T) {
	store, dynamicClient, _ := newFakeKubernetesStore(t)
	now := time.Date(2026, 9, 21, 12, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return now }
	registration, _, err := store.Resolve(context.Background(), ResolveRequest{InstallationID: "installation-identity-0001", ClusterFingerprint: "fingerprint-a", DisplayName: "cluster"})
	if err != nil {
		t.Fatal(err)
	}
	legacyRecord := AgentCertificateRecord{PublicKeyHash: "key-a", SerialNumber: "1", CertificatePEM: []byte("certificate"), CABundlePEM: []byte("ca"), ExpiresAt: now.Add(time.Hour)}
	encoded, err := json.Marshal([]AgentCertificateRecord{legacyRecord})
	if err != nil {
		t.Fatal(err)
	}
	resource, err := dynamicClient.Resource(RegistrationGVR).Namespace("vorp-system").Get(context.Background(), registration.ClusterID, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	secretName := agentCredentialSecretPrefix + registration.ClusterID
	if _, err = store.secrets.Create(context.Background(), &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: secretName, Namespace: "vorp-system", OwnerReferences: []metav1.OwnerReference{registrationOwnerReference(resource)}},
		Type:       corev1.SecretTypeOpaque,
		Data:       map[string][]byte{agentCredentialSchemaKey: []byte(legacyAgentCredentialSchema), agentCertificatesKey: encoded},
	}, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	selected, linked, err := store.BindAgentCertificate(context.Background(), registration, AgentCertificateRecord{
		PublicKeyHash: "key-a", SerialNumber: "2", CertificatePEM: []byte("new"), CABundlePEM: []byte("new-ca"), ExpiresAt: now.Add(2 * time.Hour),
	}, 2)
	if err != nil {
		t.Fatal(err)
	}
	if selected.SerialNumber != "1" || linked.IdentityRevision != 1 {
		t.Fatalf("migrated binding = %#v, registration = %#v", selected, linked)
	}
	secret, err := store.secrets.Get(context.Background(), secretName, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	revision, generation, records, err := decodeAgentCredentialData(secret)
	if err != nil || revision != 1 || generation != 1 || len(records) != 1 || records[0].IdentityRevision != 1 || records[0].LifecycleGeneration != 1 || records[0].SerialNumber != "1" {
		t.Fatalf("migrated credential state = revision %d, generation %d, records %#v, err=%v", revision, generation, records, err)
	}
}

func TestKubernetesStore_RecoveryRejectsUnknownAgentCredentialSchema(t *testing.T) {
	store, dynamicClient, _ := newFakeKubernetesStore(t)
	fingerprint := "k8suid:v1:" + strings.Repeat("a", 64)
	original, _, err := store.Resolve(context.Background(), ResolveRequest{InstallationID: "installation-identity-old", ClusterFingerprint: fingerprint, DisplayName: "cluster"})
	if err != nil {
		t.Fatal(err)
	}
	resource, err := dynamicClient.Resource(RegistrationGVR).Namespace("vorp-system").Get(context.Background(), original.ClusterID, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	secretName := agentCredentialSecretPrefix + original.ClusterID
	if _, err = store.secrets.Create(context.Background(), &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: secretName, Namespace: "vorp-system", OwnerReferences: []metav1.OwnerReference{registrationOwnerReference(resource)}},
		Type:       corev1.SecretTypeOpaque,
		Data:       map[string][]byte{agentCredentialSchemaKey: []byte("future")},
	}, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	_, err = store.RecoverRegistration(context.Background(), original.ClusterID, recoveryRequestAt(original, ResolveRequest{InstallationID: "installation-identity-new", ClusterFingerprint: fingerprint, DisplayName: "cluster"}))
	if !errors.Is(err, ErrRegistryInvariant) {
		t.Fatalf("unknown credential schema recovery error = %v", err)
	}
	persisted, getErr := store.Get(context.Background(), original.ClusterID)
	if getErr != nil || !sameAgentIdentity(persisted, original) {
		t.Fatalf("unknown credential schema changed registration: %#v, %v", persisted, getErr)
	}
	secret, getErr := store.secrets.Get(context.Background(), secretName, metav1.GetOptions{})
	if getErr != nil || string(secret.Data[agentCredentialSchemaKey]) != "future" {
		t.Fatalf("unknown credential schema was overwritten: %#v, %v", secret, getErr)
	}
}

func setRegistrationPhase(t *testing.T, dynamicClient *dynamicfake.FakeDynamicClient, clusterID string, phase RegistrationPhase) {
	t.Helper()
	registrations := dynamicClient.Resource(RegistrationGVR).Namespace("vorp-system")
	resource, err := registrations.Get(context.Background(), clusterID, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	typed, err := registrationResourceFromUnstructured(resource)
	if err != nil {
		t.Fatal(err)
	}
	typed.Status.Phase = string(phase)
	typed.Status.ObservedGeneration = typed.Generation
	object, err := runtime.DefaultUnstructuredConverter.ToUnstructured(typed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := registrations.UpdateStatus(context.Background(), &unstructured.Unstructured{Object: object}, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
}

func recoveryRequestAt(registration Registration, request ResolveRequest) RecoveryRequest {
	return RecoveryRequest{
		ResolveRequest: request, ExpectedIdentityRevision: registration.IdentityRevision,
		ExpectedLifecycleGeneration: registration.LifecycleGeneration,
	}
}
