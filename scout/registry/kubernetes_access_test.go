// kubernetes_access_test.go verifies Kubernetes-backed credential ownership,
// revision, lifecycle, and registration identity fences.
package registry

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/dynamic"
	k8stesting "k8s.io/client-go/testing"
)

type scriptedRegistrationListResource struct {
	dynamic.ResourceInterface
	list func(context.Context, metav1.ListOptions) (*unstructured.UnstructuredList, error)
}

func (r *scriptedRegistrationListResource) List(ctx context.Context, options metav1.ListOptions) (*unstructured.UnstructuredList, error) {
	return r.list(ctx, options)
}

func TestKubernetesStore_AccessCredentialRotationIsSeparateIdempotentAndMonotonic(t *testing.T) {
	store, _, _ := newFakeKubernetesStore(t)
	now := time.Date(2026, 9, 24, 12, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return now }
	store.SetCurrentAgentCAKeyHash("ca-key-a")
	registration, _, err := store.Resolve(context.Background(), ResolveRequest{
		InstallationID: "installation-access-0001", ClusterFingerprint: "fingerprint-a", DisplayName: "cluster-a",
	})
	if err != nil {
		t.Fatal(err)
	}
	principal := accessTestPrincipal(registration, "ca-key-a")
	firstInput := accessTestInput(t, now, "token-a", time.Hour)
	first, err := store.PublishAccessCredential(context.Background(), principal, firstInput)
	if err != nil {
		t.Fatal(err)
	}
	if first.AccessRevision != 1 || first.RouteHost != registration.RouteHost || first.BearerToken != "token-a" {
		t.Fatalf("first credential = %#v", first)
	}
	linked, err := store.Get(context.Background(), registration.ClusterID)
	if err != nil {
		t.Fatal(err)
	}
	if linked.AccessCredentialSecretName == "" || linked.AccessCredentialSecretName == linked.CredentialSecretName || linked.AccessCredentialSecretName == linked.AgentCredentialSecretName {
		t.Fatalf("access Secret linkage = %#v", linked)
	}
	retryResult, err := store.PublishAccessCredential(context.Background(), principal, firstInput)
	if err != nil || retryResult.AccessRevision != 1 {
		t.Fatalf("idempotent publish = %#v, %v", retryResult, err)
	}
	stale := accessTestInput(t, now, "token-stale", 30*time.Minute)
	// A lowered token TTL: not newer, which is still a stale rotation.
	if _, err := store.PublishAccessCredential(context.Background(), principal, stale); !errors.Is(err, ErrAccessCredentialNotNewer) || !errors.Is(err, ErrAccessCredentialStale) {
		t.Fatalf("stale rotation error = %v, want ErrAccessCredentialNotNewer (an ErrAccessCredentialStale)", err)
	}
	rotatedInput := accessTestInput(t, now, "token-b", 2*time.Hour)
	rotated, err := store.PublishAccessCredential(context.Background(), principal, rotatedInput)
	if err != nil || rotated.AccessRevision != 2 || rotated.BearerToken != "token-b" {
		t.Fatalf("rotated credential = %#v, %v", rotated, err)
	}
	read, err := store.GetAccessCredential(context.Background(), registration.ClusterID)
	if err != nil || read.AccessRevision != 2 || read.BearerToken != "token-b" {
		t.Fatalf("read credential = %#v, %v", read, err)
	}
	// Past its expiry it reads as stale, and the cause says why.
	store.now = func() time.Time { return now.Add(3 * time.Hour) }
	if _, err := store.GetAccessCredential(context.Background(), registration.ClusterID); !errors.Is(err, ErrAccessCredentialStale) || !errors.Is(err, ErrAccessCredentialExpired) {
		t.Fatalf("expired read error = %v, want a stale read caused by the expiry", err)
	}
	store.now = func() time.Time { return now }
	registrationProto := registrationToProto(linked)
	encoded, err := proto.Marshal(registrationProto)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(encoded, []byte("token-b")) {
		t.Fatal("registry projection exposed the bearer token")
	}
}

func TestKubernetesStore_RevokeClearsPayloadAndPublishesTombstone(t *testing.T) {
	store, _, _ := newFakeKubernetesStore(t)
	now := time.Date(2026, 9, 24, 12, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return now }
	store.SetCurrentAgentCAKeyHash("ca-key-a")
	registration, _, err := store.Resolve(context.Background(), ResolveRequest{
		InstallationID: "installation-access-0002", ClusterFingerprint: "fingerprint-b", DisplayName: "cluster-b",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.PublishAccessCredential(context.Background(), accessTestPrincipal(registration, "ca-key-a"), accessTestInput(t, now, "sensitive-token", time.Hour)); err != nil {
		t.Fatal(err)
	}
	revoked, err := store.RevokeAgentAccess(context.Background(), registration.ClusterID)
	if err != nil {
		t.Fatal(err)
	}
	if revoked.Phase != RegistrationPhaseRevoked || revoked.LifecycleGeneration != 2 {
		t.Fatalf("revoked registration = %#v", revoked)
	}
	tombstone, err := store.GetAccessCredential(context.Background(), registration.ClusterID)
	if err != nil {
		t.Fatal(err)
	}
	if tombstone.State != AccessCredentialStateTombstone || tombstone.AccessRevision != 2 || tombstone.BearerToken != "" || len(tombstone.CABundlePEM) != 0 || tombstone.LifecycleGeneration != 2 {
		t.Fatalf("tombstone = %#v", tombstone)
	}
	secret, err := store.secrets.Get(context.Background(), revoked.AccessCredentialSecretName, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if containsSecretValue(secret.Data, "sensitive-token") {
		t.Fatal("revoked Secret retained the bearer token")
	}
	again, err := store.RevokeAgentAccess(context.Background(), registration.ClusterID)
	if err != nil || again.LifecycleGeneration != 2 {
		t.Fatalf("idempotent revoke = %#v, %v", again, err)
	}
	againTombstone, err := store.GetAccessCredential(context.Background(), registration.ClusterID)
	if err != nil || againTombstone.AccessRevision != 2 {
		t.Fatalf("idempotent tombstone = %#v, %v", againTombstone, err)
	}
}

func TestKubernetesStore_CAKeyReplacementInvalidatesCurrentPayload(t *testing.T) {
	store, _, _ := newFakeKubernetesStore(t)
	now := time.Date(2026, 9, 24, 12, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return now }
	store.SetCurrentAgentCAKeyHash("ca-key-a")
	registration, _, err := store.Resolve(context.Background(), ResolveRequest{
		InstallationID: "installation-access-0003", ClusterFingerprint: "fingerprint-c", DisplayName: "cluster-c",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.PublishAccessCredential(context.Background(), accessTestPrincipal(registration, "ca-key-a"), accessTestInput(t, now, "token-a", time.Hour)); err != nil {
		t.Fatal(err)
	}
	store.SetCurrentAgentCAKeyHash("ca-key-b")
	if _, err := store.GetAccessCredential(context.Background(), registration.ClusterID); !errors.Is(err, ErrAgentCAKeyChanged) {
		t.Fatalf("pre-reconcile read error = %v", err)
	}
	if err := store.ReconcileAccessCredentials(context.Background(), 10); err != nil {
		t.Fatal(err)
	}
	tombstone, err := store.GetAccessCredential(context.Background(), registration.ClusterID)
	if err != nil || tombstone.State != AccessCredentialStateTombstone || tombstone.AccessRevision != 2 || tombstone.AgentCAKeyHash != "ca-key-b" {
		t.Fatalf("CA replacement tombstone = %#v, %v", tombstone, err)
	}
	if _, err := store.PublishAccessCredential(context.Background(), accessTestPrincipal(registration, "ca-key-a"), accessTestInput(t, now, "token-old-ca", 2*time.Hour)); !errors.Is(err, ErrAgentCAKeyChanged) {
		t.Fatalf("old CA publish error = %v", err)
	}
}

func TestKubernetesStore_CAReconcileDoesNotTombstoneConcurrentCurrentCAPublish(t *testing.T) {
	store, _, _ := newFakeKubernetesStore(t)
	now := time.Date(2026, 9, 24, 12, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return now }
	store.SetCurrentAgentCAKeyHash("ca-key-a")
	registration, _, err := store.Resolve(context.Background(), ResolveRequest{
		InstallationID: "installation-access-ca-race", ClusterFingerprint: "fingerprint-ca-race", DisplayName: "cluster-ca-race",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.PublishAccessCredential(context.Background(), accessTestPrincipal(registration, "ca-key-a"), accessTestInput(t, now, "old-ca-token", time.Hour)); err != nil {
		t.Fatal(err)
	}
	store.SetCurrentAgentCAKeyHash("ca-key-b")
	reached := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	store.beforeAccessReconcileUpdate = func() error {
		once.Do(func() {
			close(reached)
			<-release
		})
		return nil
	}
	reconciled := make(chan error, 1)
	go func() {
		reconciled <- store.ReconcileAccessCredentials(context.Background(), 10)
	}()
	<-reached
	published, err := store.PublishAccessCredential(context.Background(), accessTestPrincipal(registration, "ca-key-b"), accessTestInput(t, now, "current-ca-token", 2*time.Hour))
	if err != nil || published.AccessRevision != 2 {
		close(release)
		t.Fatalf("current-CA publish = %#v, %v", published, err)
	}
	close(release)
	if err := <-reconciled; err != nil {
		t.Fatal(err)
	}
	current, err := store.GetAccessCredential(context.Background(), registration.ClusterID)
	if err != nil || current.State != AccessCredentialStateCurrent || current.AccessRevision != 2 || current.BearerToken != "current-ca-token" || current.AgentCAKeyHash != "ca-key-b" {
		t.Fatalf("post-reconcile credential = %#v, %v", current, err)
	}
}

func TestKubernetesStore_ReconcileDoesNotTombstoneConcurrentIdempotentPublish(t *testing.T) {
	store, dynamicClient, kubeClient := newFakeKubernetesStore(t)
	now := time.Date(2026, 9, 24, 12, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return now }
	store.SetCurrentAgentCAKeyHash("ca-key-a")
	registration, _, err := store.Resolve(context.Background(), ResolveRequest{
		InstallationID: "installation-access-idempotent-race", ClusterFingerprint: "fingerprint-idempotent-race", DisplayName: "cluster-idempotent-race",
	})
	if err != nil {
		t.Fatal(err)
	}
	principal := accessTestPrincipal(registration, "ca-key-a")
	input := accessTestInput(t, now, "same-token", time.Hour)
	if _, err := store.PublishAccessCredential(context.Background(), principal, input); err != nil {
		t.Fatal(err)
	}
	linked, err := store.Get(context.Background(), registration.ClusterID)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := store.secrets.Get(context.Background(), linked.AccessCredentialSecretName, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	secret.ResourceVersion = "1"
	if err := kubeClient.Tracker().Update(corev1.SchemeGroupVersion.WithResource("secrets"), secret, secret.Namespace); err != nil {
		t.Fatal(err)
	}
	kubeClient.Fake.PrependReactor("update", "secrets", func(action k8stesting.Action) (bool, runtime.Object, error) {
		incoming := action.(k8stesting.UpdateAction).GetObject().(*corev1.Secret).DeepCopy()
		currentObject, getErr := kubeClient.Tracker().Get(corev1.SchemeGroupVersion.WithResource("secrets"), incoming.Namespace, incoming.Name)
		if getErr != nil {
			return true, nil, getErr
		}
		current := currentObject.(*corev1.Secret)
		if incoming.ResourceVersion != current.ResourceVersion {
			return true, nil, apierrors.NewConflict(corev1.Resource("secrets"), incoming.Name, errors.New("stale resource version"))
		}
		version, parseErr := strconv.ParseUint(current.ResourceVersion, 10, 64)
		if parseErr != nil {
			return true, nil, parseErr
		}
		incoming.ResourceVersion = strconv.FormatUint(version+1, 10)
		if updateErr := kubeClient.Tracker().Update(corev1.SchemeGroupVersion.WithResource("secrets"), incoming, incoming.Namespace); updateErr != nil {
			return true, nil, updateErr
		}
		return true, incoming, nil
	})
	setRegistrationPhase(t, dynamicClient, registration.ClusterID, RegistrationPhaseError)
	reached := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	store.beforeAccessReconcileCAS = func() error {
		once.Do(func() {
			close(reached)
			<-release
		})
		return nil
	}
	reconciled := make(chan error, 1)
	go func() {
		reconciled <- store.ReconcileAccessCredentials(context.Background(), 10)
	}()
	<-reached
	setRegistrationPhase(t, dynamicClient, registration.ClusterID, RegistrationPhaseActive)
	published, err := store.PublishAccessCredential(context.Background(), principal, input)
	if err != nil || published.AccessRevision != 1 {
		close(release)
		t.Fatalf("idempotent publish = %#v, %v", published, err)
	}
	close(release)
	if err := <-reconciled; err != nil {
		t.Fatal(err)
	}
	current, err := store.GetAccessCredential(context.Background(), registration.ClusterID)
	if err != nil || current.State != AccessCredentialStateCurrent || current.AccessRevision != 1 || current.BearerToken != "same-token" {
		t.Fatalf("post-reconcile credential = %#v, %v", current, err)
	}
	persisted, err := store.secrets.Get(context.Background(), linked.AccessCredentialSecretName, metav1.GetOptions{})
	if err != nil || string(persisted.Data[accessSecretPublishFenceKey]) != "2" {
		t.Fatalf("idempotent publish fence = %q, %v", persisted.Data[accessSecretPublishFenceKey], err)
	}
}

func TestKubernetesStore_CAReconcileContinuesAfterMalformedEarlierCredential(t *testing.T) {
	store, _, _ := newFakeKubernetesStore(t)
	now := time.Date(2026, 9, 24, 12, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return now }
	store.SetCurrentAgentCAKeyHash("ca-key-a")
	uuids := []string{"00000000-0000-4000-8000-000000000001", "00000000-0000-4000-8000-000000000002"}
	store.newUUID = func() string {
		value := uuids[0]
		uuids = uuids[1:]
		return value
	}
	first, _, err := store.Resolve(context.Background(), ResolveRequest{
		InstallationID: "installation-access-bad-a", ClusterFingerprint: "fingerprint-bad-a", DisplayName: "cluster-bad-a",
	})
	if err != nil {
		t.Fatal(err)
	}
	second, _, err := store.Resolve(context.Background(), ResolveRequest{
		InstallationID: "installation-access-good-b", ClusterFingerprint: "fingerprint-good-b", DisplayName: "cluster-good-b",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, registration := range []Registration{first, second} {
		if _, err := store.PublishAccessCredential(context.Background(), accessTestPrincipal(registration, "ca-key-a"), accessTestInput(t, now, registration.ClusterID+"-token", time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	first, err = store.Get(context.Background(), first.ClusterID)
	if err != nil {
		t.Fatal(err)
	}
	malformed, err := store.secrets.Get(context.Background(), first.AccessCredentialSecretName, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	malformed.Data[secretSchemaVersionKey] = []byte("broken")
	if _, err := store.secrets.Update(context.Background(), malformed, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	store.SetCurrentAgentCAKeyHash("ca-key-b")
	if err := store.ReconcileAccessCredentials(context.Background(), 1); err == nil {
		t.Fatal("reconciliation unexpectedly ignored malformed credential")
	}
	credential, err := store.GetAccessCredential(context.Background(), second.ClusterID)
	if err != nil || credential.State != AccessCredentialStateTombstone || credential.AgentCAKeyHash != "ca-key-b" {
		t.Fatalf("later registration was not reconciled = %#v, %v", credential, err)
	}
}

func TestKubernetesStore_CAReconcileContinuesAfterMalformedEarlierRegistration(t *testing.T) {
	store, _, _ := newFakeKubernetesStore(t)
	now := time.Date(2026, 9, 24, 12, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return now }
	store.SetCurrentAgentCAKeyHash("ca-key-a")
	uuids := []string{"00000000-0000-4000-8000-000000000011", "00000000-0000-4000-8000-000000000012"}
	store.newUUID = func() string {
		value := uuids[0]
		uuids = uuids[1:]
		return value
	}
	first, _, err := store.Resolve(context.Background(), ResolveRequest{
		InstallationID: "installation-access-bad-registration-a", ClusterFingerprint: "fingerprint-bad-registration-a", DisplayName: "cluster-bad-registration-a",
	})
	if err != nil {
		t.Fatal(err)
	}
	second, _, err := store.Resolve(context.Background(), ResolveRequest{
		InstallationID: "installation-access-good-registration-b", ClusterFingerprint: "fingerprint-good-registration-b", DisplayName: "cluster-good-registration-b",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, registration := range []Registration{first, second} {
		if _, err := store.PublishAccessCredential(context.Background(), accessTestPrincipal(registration, "ca-key-a"), accessTestInput(t, now, registration.ClusterID+"-token", time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	malformed, err := store.registrations.Get(context.Background(), first.ClusterID, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err := unstructured.SetNestedField(malformed.Object, "broken", "spec", "schemaVersion"); err != nil {
		t.Fatal(err)
	}
	malformed, err = store.registrations.Update(context.Background(), malformed, metav1.UpdateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	secondResource, err := store.registrations.Get(context.Background(), second.ClusterID, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	baseRegistrations := store.registrations
	var listOptions []metav1.ListOptions
	store.registrations = &scriptedRegistrationListResource{
		ResourceInterface: baseRegistrations,
		list: func(_ context.Context, options metav1.ListOptions) (*unstructured.UnstructuredList, error) {
			listOptions = append(listOptions, options)
			switch options.Continue {
			case "":
				return &unstructured.UnstructuredList{
					Object: map[string]any{
						"apiVersion": APIVersion, "kind": Kind + "List",
						"metadata": map[string]any{"resourceVersion": "snapshot-rv", "continue": "next-registration-page"},
					},
					Items: []unstructured.Unstructured{*malformed.DeepCopy()},
				}, nil
			case "next-registration-page":
				return &unstructured.UnstructuredList{
					Object: map[string]any{
						"apiVersion": APIVersion, "kind": Kind + "List",
						"metadata": map[string]any{"resourceVersion": "snapshot-rv"},
					},
					Items: []unstructured.Unstructured{*secondResource.DeepCopy()},
				}, nil
			default:
				return nil, fmt.Errorf("unexpected continuation token %q", options.Continue)
			}
		},
	}
	store.SetCurrentAgentCAKeyHash("ca-key-b")
	reconcileErr := store.ReconcileAccessCredentials(context.Background(), 1)
	if reconcileErr == nil || !strings.Contains(reconcileErr.Error(), first.ClusterID) {
		t.Fatalf("malformed registration reconciliation error = %v", reconcileErr)
	}
	if len(listOptions) != 2 || listOptions[0].Limit != 1 || listOptions[0].Continue != "" || listOptions[1].Limit != 1 || listOptions[1].Continue != "next-registration-page" {
		t.Fatalf("registration pagination = %#v", listOptions)
	}
	credential, err := store.GetAccessCredential(context.Background(), second.ClusterID)
	if err != nil || credential.State != AccessCredentialStateTombstone || credential.AgentCAKeyHash != "ca-key-b" {
		t.Fatalf("later registration was not reconciled = %#v, %v", credential, err)
	}
}

func TestAccessReconciliationErrorsRetainBoundedSample(t *testing.T) {
	var summary accessReconciliationErrors
	for i := 0; i < 100; i++ {
		summary.add(fmt.Errorf("failure-%03d", i))
	}
	if summary.total != 100 || len(summary.samples) != maxAccessReconciliationErrorSamples {
		t.Fatalf("summary bounds = total %d, samples %d", summary.total, len(summary.samples))
	}
	err := summary.err()
	if err == nil || !strings.Contains(err.Error(), "failed for 100 item(s); showing 16") || strings.Contains(err.Error(), "failure-099") {
		t.Fatalf("bounded summary error = %v", err)
	}
}

func TestKubernetesStore_RecoveryInvalidatesThenAllowsNewExactEpoch(t *testing.T) {
	store, _, _ := newFakeKubernetesStore(t)
	now := time.Date(2026, 9, 24, 12, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return now }
	store.SetCurrentAgentCAKeyHash("ca-key-a")
	originalRequest := ResolveRequest{
		InstallationID: "installation-access-old", ClusterFingerprint: "fingerprint-recovery", DisplayName: "cluster-recovery",
	}
	original, _, err := store.Resolve(context.Background(), originalRequest)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.PublishAccessCredential(context.Background(), accessTestPrincipal(original, "ca-key-a"), accessTestInput(t, now, "old-token", time.Hour)); err != nil {
		t.Fatal(err)
	}
	recovered, err := store.RecoverRegistration(context.Background(), original.ClusterID, RecoveryRequest{
		ResolveRequest: ResolveRequest{
			InstallationID: "installation-access-new", ClusterFingerprint: originalRequest.ClusterFingerprint, DisplayName: originalRequest.DisplayName,
		},
		ExpectedIdentityRevision: original.IdentityRevision, ExpectedLifecycleGeneration: original.LifecycleGeneration,
	})
	if err != nil {
		t.Fatal(err)
	}
	if recovered.IdentityRevision != 2 || recovered.LifecycleGeneration != 2 || recovered.Phase != RegistrationPhasePending {
		t.Fatalf("recovered registration = %#v", recovered)
	}
	tombstone, err := store.GetAccessCredential(context.Background(), original.ClusterID)
	if err != nil || tombstone.State != AccessCredentialStateTombstone || tombstone.AccessRevision != 2 || tombstone.IdentityRevision != 2 || tombstone.LifecycleGeneration != 2 {
		t.Fatalf("recovery tombstone = %#v, %v", tombstone, err)
	}
	if _, err := store.PublishAccessCredential(context.Background(), accessTestPrincipal(original, "ca-key-a"), accessTestInput(t, now, "stale-token", 2*time.Hour)); !errors.Is(err, ErrStaleAgentIdentity) {
		t.Fatalf("old identity publish error = %v", err)
	}
	current, err := store.PublishAccessCredential(context.Background(), accessTestPrincipal(recovered, "ca-key-a"), accessTestInput(t, now, "new-token", 2*time.Hour))
	if err != nil || current.State != AccessCredentialStateCurrent || current.AccessRevision != 3 || current.BearerToken != "new-token" {
		t.Fatalf("new identity publish = %#v, %v", current, err)
	}
}

func TestKubernetesStore_RevokeWinsPublishRotationRace(t *testing.T) {
	store, _, _ := newFakeKubernetesStore(t)
	now := time.Date(2026, 9, 24, 12, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return now }
	store.SetCurrentAgentCAKeyHash("ca-key-a")
	registration, _, err := store.Resolve(context.Background(), ResolveRequest{
		InstallationID: "installation-access-race", ClusterFingerprint: "fingerprint-race", DisplayName: "cluster-race",
	})
	if err != nil {
		t.Fatal(err)
	}
	principal := accessTestPrincipal(registration, "ca-key-a")
	if _, err := store.PublishAccessCredential(context.Background(), principal, accessTestInput(t, now, "token-a", time.Hour)); err != nil {
		t.Fatal(err)
	}
	reached := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	store.beforeAccessCredentialUpdate = func() error {
		once.Do(func() {
			close(reached)
			<-release
		})
		return nil
	}
	result := make(chan error, 1)
	go func() {
		_, rotateErr := store.PublishAccessCredential(context.Background(), principal, accessTestInput(t, now, "token-b", 2*time.Hour))
		result <- rotateErr
	}()
	<-reached
	if _, err := store.RevokeAgentAccess(context.Background(), registration.ClusterID); err != nil {
		close(release)
		t.Fatal(err)
	}
	close(release)
	if err := <-result; !errors.Is(err, ErrStaleAgentLifecycle) {
		t.Fatalf("racing publish error = %v", err)
	}
	tombstone, err := store.GetAccessCredential(context.Background(), registration.ClusterID)
	if err != nil || tombstone.State != AccessCredentialStateTombstone || tombstone.AccessRevision < 2 || tombstone.BearerToken != "" {
		t.Fatalf("race result = %#v, %v", tombstone, err)
	}
}

func TestKubernetesStore_InterruptedInitialPublishRecoversWithoutRevisionABA(t *testing.T) {
	store, _, _ := newFakeKubernetesStore(t)
	now := time.Date(2026, 9, 24, 12, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return now }
	store.SetCurrentAgentCAKeyHash("ca-key-a")
	registration, _, err := store.Resolve(context.Background(), ResolveRequest{
		InstallationID: "installation-access-interrupted", ClusterFingerprint: "fingerprint-interrupted", DisplayName: "cluster-interrupted",
	})
	if err != nil {
		t.Fatal(err)
	}
	secretName := accessCredentialSecretPrefix + registration.ClusterID
	linked, mayCreate, err := store.ensureAccessCredentialLink(context.Background(), registration, secretName)
	if err != nil || !mayCreate || linked.accessCredentialInitialization != secretName {
		t.Fatalf("initial link = %#v, mayCreate=%v, err=%v", linked, mayCreate, err)
	}
	if err := store.ReconcileAccessCredentials(context.Background(), 10); err != nil {
		t.Fatal(err)
	}
	linked, err = store.Get(context.Background(), registration.ClusterID)
	if err != nil || linked.accessCredentialInitialization != secretName {
		t.Fatalf("reconciled missing credential cleared initialization journal: %#v, %v", linked, err)
	}

	credential, err := store.PublishAccessCredential(context.Background(), accessTestPrincipal(registration, "ca-key-a"), accessTestInput(t, now, "recovered-token", time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if credential.State != AccessCredentialStateCurrent || credential.AccessRevision != 3 || credential.BearerToken != "recovered-token" {
		t.Fatalf("recovered credential = %#v", credential)
	}
	finalRegistration, err := store.Get(context.Background(), registration.ClusterID)
	if err != nil || finalRegistration.accessCredentialInitialization != "" {
		t.Fatalf("final registration = %#v, %v", finalRegistration, err)
	}
}

func TestKubernetesStore_InitialCredentialEventIsReadableBeforeJournalFinalization(t *testing.T) {
	store, _, _ := newFakeKubernetesStore(t)
	now := time.Date(2026, 9, 24, 12, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return now }
	store.SetCurrentAgentCAKeyHash("ca-key-a")
	registration, _, err := store.Resolve(context.Background(), ResolveRequest{
		InstallationID: "installation-access-visible", ClusterFingerprint: "fingerprint-visible", DisplayName: "cluster-visible",
	})
	if err != nil {
		t.Fatal(err)
	}
	secretName := accessCredentialSecretPrefix + registration.ClusterID
	linked, mayCreate, err := store.ensureAccessCredentialLink(context.Background(), registration, secretName)
	if err != nil || !mayCreate {
		t.Fatalf("initial link = %#v, mayCreate=%v, err=%v", linked, mayCreate, err)
	}
	resource, err := store.registrations.Get(context.Background(), registration.ClusterID, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	principal := accessTestPrincipal(registration, "ca-key-a")
	created, err := store.createAccessCredential(context.Background(), resource, linked, principal, accessTestInput(t, now, "visible-token", time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	read, err := store.GetAccessCredential(context.Background(), registration.ClusterID)
	if err != nil || read.AccessRevision != created.AccessRevision || read.BearerToken != "visible-token" {
		t.Fatalf("credential before journal finalization = %#v, %v", read, err)
	}
	if err := store.finalizeAccessCredentialInitialization(context.Background(), principal, secretName); err != nil {
		t.Fatal(err)
	}
}

func TestKubernetesStore_MissingEstablishedSecretFailsClosedWithoutRevisionReset(t *testing.T) {
	store, _, _ := newFakeKubernetesStore(t)
	now := time.Date(2026, 9, 24, 12, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return now }
	store.SetCurrentAgentCAKeyHash("ca-key-a")
	registration, _, err := store.Resolve(context.Background(), ResolveRequest{
		InstallationID: "installation-access-missing", ClusterFingerprint: "fingerprint-missing", DisplayName: "cluster-missing",
	})
	if err != nil {
		t.Fatal(err)
	}
	principal := accessTestPrincipal(registration, "ca-key-a")
	if _, err := store.PublishAccessCredential(context.Background(), principal, accessTestInput(t, now, "deleted-token", time.Hour)); err != nil {
		t.Fatal(err)
	}
	linked, err := store.Get(context.Background(), registration.ClusterID)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.secrets.Delete(context.Background(), linked.AccessCredentialSecretName, metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}

	snapshot, err := store.SnapshotAccessCredential(context.Background(), registration.ClusterID)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Present || snapshot.Credential.State != AccessCredentialStateTombstone || snapshot.Credential.AccessRevision != 0 {
		t.Fatalf("missing snapshot = %#v", snapshot)
	}
	if _, err := store.PublishAccessCredential(context.Background(), principal, accessTestInput(t, now, "replacement-token", 2*time.Hour)); !errors.Is(err, ErrRegistryInvariant) {
		t.Fatalf("missing Secret publish error = %v", err)
	}
	if _, err := store.secrets.Get(context.Background(), linked.AccessCredentialSecretName, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("missing Secret was recreated: %v", err)
	}
}

func TestKubernetesStore_ErrorPhaseRejectsCurrentAndReconcilesTombstoneEvent(t *testing.T) {
	store, dynamicClient, _ := newFakeKubernetesStore(t)
	now := time.Date(2026, 9, 24, 12, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return now }
	store.SetCurrentAgentCAKeyHash("ca-key-a")
	registration, _, err := store.Resolve(context.Background(), ResolveRequest{
		InstallationID: "installation-access-error", ClusterFingerprint: "fingerprint-error", DisplayName: "cluster-error",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.PublishAccessCredential(context.Background(), accessTestPrincipal(registration, "ca-key-a"), accessTestInput(t, now, "error-token", time.Hour)); err != nil {
		t.Fatal(err)
	}
	// The fake tracker keeps resource versions of its own and leaves the
	// object's empty, and since client-go 0.35 a watch from "" replays the
	// current Secret as ADDED — what an API server does for an unset version.
	// Watch from the version a List reports: the one the fake supports.
	secrets, err := store.secrets.List(context.Background(), metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	credentialWatch, err := store.WatchAccessCredential(context.Background(), registration.ClusterID, secrets.ResourceVersion)
	if err != nil {
		t.Fatal(err)
	}
	defer credentialWatch.Stop()

	setRegistrationPhase(t, dynamicClient, registration.ClusterID, RegistrationPhaseError)
	if _, err := store.GetAccessCredential(context.Background(), registration.ClusterID); !errors.Is(err, ErrAccessCredentialStale) {
		t.Fatalf("Error-phase read error = %v", err)
	}
	if err := store.ReconcileAccessCredentials(context.Background(), 10); err != nil {
		t.Fatal(err)
	}

	select {
	case event := <-credentialWatch.ResultChan():
		if event.Type != watch.Modified {
			t.Fatalf("credential event type = %v", event.Type)
		}
		credential, decodeErr := store.DecodeAccessCredential(context.Background(), event.Object, event.Type, registration.UID)
		if decodeErr != nil || credential.State != AccessCredentialStateTombstone || credential.AccessRevision != 2 {
			t.Fatalf("tombstone event = %#v, %v", credential, decodeErr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for Error-phase tombstone")
	}
	credential, err := store.GetAccessCredential(context.Background(), registration.ClusterID)
	if err != nil || credential.State != AccessCredentialStateTombstone || credential.BearerToken != "" {
		t.Fatalf("reconciled credential = %#v, %v", credential, err)
	}
}

// A cluster with no registration is ErrClusterNotRegistered (the NotFound kept);
// a registered one without its credential yet is a plain NotFound — an
// existing agent, never "not registered".
func TestKubernetesStore_MissingRegistrationIsNotRegistered(t *testing.T) {
	store, _, _ := newFakeKubernetesStore(t)
	_, err := store.GetAccessCredential(context.Background(), "rc-ghost")
	if !errors.Is(err, ErrClusterNotRegistered) || !apierrors.IsNotFound(err) {
		t.Fatalf("missing registration = %v, want ErrClusterNotRegistered with the NotFound", err)
	}
	_, err = store.SnapshotAccessCredential(context.Background(), "rc-ghost")
	if !errors.Is(err, ErrClusterNotRegistered) || !apierrors.IsNotFound(err) {
		t.Fatalf("missing registration snapshot = %v", err)
	}

	registration, _, err := store.Resolve(context.Background(), ResolveRequest{
		InstallationID: "installation-access-pending", ClusterFingerprint: "fingerprint-pending", DisplayName: "cluster-pending",
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = store.GetAccessCredential(context.Background(), registration.ClusterID)
	if errors.Is(err, ErrClusterNotRegistered) || !apierrors.IsNotFound(err) {
		t.Fatalf("registered without a credential = %v, want a NotFound that is not ErrClusterNotRegistered", err)
	}
}

func TestKubernetesStore_ActivePhaseAllowsAccessCredential(t *testing.T) {
	store, dynamicClient, _ := newFakeKubernetesStore(t)
	now := time.Date(2026, 9, 24, 12, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return now }
	store.SetCurrentAgentCAKeyHash("ca-key-a")
	registration, _, err := store.Resolve(context.Background(), ResolveRequest{
		InstallationID: "installation-access-active", ClusterFingerprint: "fingerprint-active", DisplayName: "cluster-active",
	})
	if err != nil {
		t.Fatal(err)
	}
	setRegistrationPhase(t, dynamicClient, registration.ClusterID, RegistrationPhaseActive)
	credential, err := store.PublishAccessCredential(context.Background(), accessTestPrincipal(registration, "ca-key-a"), accessTestInput(t, now, "active-token", time.Hour))
	if err != nil || credential.State != AccessCredentialStateCurrent {
		t.Fatalf("Active-phase publish = %#v, %v", credential, err)
	}
}

func TestKubernetesStore_RegistrationWatchRejectsSnapshotUIDReplacement(t *testing.T) {
	store, _, _ := newFakeKubernetesStore(t)
	registration, _, err := store.Resolve(context.Background(), ResolveRequest{
		InstallationID: "installation-access-uid", ClusterFingerprint: "fingerprint-uid", DisplayName: "cluster-uid",
	})
	if err != nil {
		t.Fatal(err)
	}
	resource, err := store.registrations.Get(context.Background(), registration.ClusterID, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	resource.SetUID(types.UID("registration-r1"))
	resource, err = store.registrations.Update(context.Background(), resource, metav1.UpdateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := store.SnapshotAccessCredential(context.Background(), registration.ClusterID)
	if err != nil || snapshot.RegistrationUID != "registration-r1" {
		t.Fatalf("first registration's snapshot = %#v, %v", snapshot, err)
	}
	if err := store.registrations.Delete(context.Background(), registration.ClusterID, metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	replacement := resource.DeepCopy()
	replacement.SetResourceVersion("")
	replacement.SetUID(types.UID("registration-r2"))
	if _, err := store.registrations.Create(context.Background(), replacement, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.WatchAccessCredentialRegistration(context.Background(), registration.ClusterID, snapshot.RegistrationUID); !apierrors.IsNotFound(err) {
		t.Fatalf("replacement registration watch error = %v", err)
	}
}

// The registration watch starts at the list's revision: the object's own is the
// revision of its last change, and from one older than the API server's watch
// window it is refused with 410 at once.
func TestKubernetesStore_RegistrationWatchStartsAtTheListRevision(t *testing.T) {
	store, dynamicClient, _ := newFakeKubernetesStore(t)
	registration, _, err := store.Resolve(context.Background(), ResolveRequest{
		InstallationID: "installation-access-rv", ClusterFingerprint: "fingerprint-rv", DisplayName: "cluster-rv",
	})
	if err != nil {
		t.Fatal(err)
	}
	resource, err := store.registrations.Get(context.Background(), registration.ClusterID, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	resource.SetUID(types.UID("registration-r1"))
	resource.SetResourceVersion("5") // last changed long ago
	dynamicClient.PrependReactor("list", "remoteclusterregistrations", func(k8stesting.Action) (bool, runtime.Object, error) {
		list := &unstructured.UnstructuredList{Items: []unstructured.Unstructured{*resource}}
		list.SetResourceVersion("900")
		return true, list, nil
	})
	var watchedFrom string
	dynamicClient.PrependWatchReactor("remoteclusterregistrations", func(action k8stesting.Action) (bool, watch.Interface, error) {
		watchedFrom = action.(k8stesting.WatchAction).GetWatchRestrictions().ResourceVersion
		return true, watch.NewFake(), nil
	})
	watcher, err := store.WatchAccessCredentialRegistration(context.Background(), registration.ClusterID, "registration-r1")
	if err != nil {
		t.Fatal(err)
	}
	watcher.Stop()
	if watchedFrom != "900" {
		t.Fatalf("registration watch started at %q, want the list's revision 900 (the object's is 5)", watchedFrom)
	}
	// A list without the registration, or with another incarnation, is NotFound.
	if _, err := store.WatchAccessCredentialRegistration(context.Background(), registration.ClusterID, "registration-r2"); !apierrors.IsNotFound(err) {
		t.Fatalf("other incarnation = %v, want NotFound", err)
	}
	if _, err := store.WatchAccessCredentialRegistration(context.Background(), "rc-missing", "registration-r1"); !apierrors.IsNotFound(err) {
		t.Fatalf("absent registration = %v, want NotFound", err)
	}
}

func TestKubernetesStore_AccessSecretOwnerUIDRejectsRegistrationReplacement(t *testing.T) {
	store, _, _ := newFakeKubernetesStore(t)
	now := time.Date(2026, 9, 24, 12, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return now }
	store.SetCurrentAgentCAKeyHash("ca-key-a")
	registration, _, err := store.Resolve(context.Background(), ResolveRequest{
		InstallationID: "installation-access-owner", ClusterFingerprint: "fingerprint-owner", DisplayName: "cluster-owner",
	})
	if err != nil {
		t.Fatal(err)
	}
	input := accessTestInput(t, now, "owner-token", time.Hour)
	if _, err := store.PublishAccessCredential(context.Background(), accessTestPrincipal(registration, "ca-key-a"), input); err != nil {
		t.Fatal(err)
	}
	secret, err := store.secrets.Get(context.Background(), accessCredentialSecretPrefix+registration.ClusterID, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	resource, err := store.registrations.Get(context.Background(), registration.ClusterID, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.registrations.Delete(context.Background(), registration.ClusterID, metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	replacement := resource.DeepCopy()
	replacement.SetResourceVersion("")
	replacement.SetUID(types.UID("registration-r2"))
	if _, err := store.registrations.Create(context.Background(), replacement, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	replaced, err := store.Get(context.Background(), registration.ClusterID)
	if err != nil {
		t.Fatal(err)
	}
	for name, check := range map[string]func() error{
		"get": func() error {
			_, err := store.GetAccessCredential(context.Background(), registration.ClusterID)
			return err
		},
		"snapshot": func() error {
			_, err := store.SnapshotAccessCredential(context.Background(), registration.ClusterID)
			return err
		},
		"decode-old-cursor": func() error {
			_, err := store.DecodeAccessCredential(context.Background(), secret, watch.Modified, registration.UID)
			return err
		},
		"decode-new-cursor": func() error {
			_, err := store.DecodeAccessCredential(context.Background(), secret, watch.Modified, replaced.UID)
			return err
		},
		"publish": func() error {
			_, err := store.PublishAccessCredential(context.Background(), accessTestPrincipal(replaced, "ca-key-a"), input)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			if err := check(); !errors.Is(err, ErrAccessRegistrationReplaced) {
				t.Fatalf("owner replacement error = %v", err)
			}
		})
	}
}

func accessTestPrincipal(registration Registration, caHash string) AgentPrincipal {
	return AgentPrincipal{
		ClusterID: registration.ClusterID, IdentityRevision: registration.IdentityRevision,
		LifecycleGeneration: registration.LifecycleGeneration, CertificateSerial: "1",
		PublicKeyHash: "leaf", CAKeyHash: caHash, ExpiresAt: time.Now().Add(time.Hour),
	}
}

func accessTestInput(t *testing.T, now time.Time, token string, ttl time.Duration) AccessCredentialInput {
	t.Helper()
	return AccessCredentialInput{
		APIHost: "kubernetes.default.svc", APIPort: 443, TLSServerName: "kubernetes.default.svc",
		CABundlePEM: accessTestCAPEM(t), BearerToken: token, ExpiresAt: now.Add(ttl), Audience: "https://kubernetes.default.svc",
	}
}

func accessTestCAPEM(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}
