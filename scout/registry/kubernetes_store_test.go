// kubernetes_store_test.go verifies atomic identity claims, durable restart
// semantics, collision handling, and public/secret separation.
package registry

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	kubernetesfake "k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

const testRouteDomain = "tunnel.test.internal"

func TestKubernetesStore_ConcurrentResolveCreatesOneRegistration(t *testing.T) {
	store, dynamicClient, kubeClient := newFakeKubernetesStore(t)
	request := ResolveRequest{
		InstallationID:     "installation-identity-0001",
		ClusterFingerprint: "cluster-fingerprint-a",
		DisplayName:        "shared-name",
	}

	const callers = 24
	registrations := make(chan Registration, callers)
	errorsCh := make(chan error, callers)
	createdCh := make(chan bool, callers)
	var workers sync.WaitGroup
	for range callers {
		workers.Add(1)
		go func() {
			defer workers.Done()
			registration, created, err := store.Resolve(context.Background(), request)
			if err != nil {
				errorsCh <- err
				return
			}
			registrations <- registration
			createdCh <- created
		}()
	}
	workers.Wait()
	close(registrations)
	close(errorsCh)
	close(createdCh)
	for err := range errorsCh {
		t.Fatalf("Resolve() failed: %v", err)
	}

	clusterIDs := map[string]struct{}{}
	for registration := range registrations {
		clusterIDs[registration.ClusterID] = struct{}{}
		if registration.Phase != RegistrationPhasePending {
			t.Fatalf("phase = %q, want Pending", registration.Phase)
		}
	}
	if len(clusterIDs) != 1 {
		t.Fatalf("cluster IDs = %v, want one", clusterIDs)
	}
	createdCount := 0
	for created := range createdCh {
		if created {
			createdCount++
		}
	}
	if createdCount != 1 {
		t.Fatalf("created responses = %d, want 1", createdCount)
	}

	snapshot, err := store.List(context.Background(), ListOptions{PageSize: 16})
	if err != nil || len(snapshot.Registrations) != 1 {
		t.Fatalf("List() = %#v, %v", snapshot, err)
	}
	secrets, err := kubeClient.CoreV1().Secrets("vorp-system").List(context.Background(), metav1.ListOptions{})
	if err != nil || len(secrets.Items) != 1 {
		t.Fatalf("claim Secrets = %d, %v", len(secrets.Items), err)
	}
	if containsSecretValue(secrets.Items[0].Data, request.InstallationID) {
		t.Fatal("installation ID was stored verbatim")
	}

	restarted, err := NewKubernetesStore(dynamicClient, kubeClient, "vorp-system", testRouteDomain)
	if err != nil {
		t.Fatalf("restart store: %v", err)
	}
	again, created, err := restarted.Resolve(context.Background(), request)
	if err != nil || created || again.ClusterID != snapshot.Registrations[0].ClusterID {
		t.Fatalf("restart Resolve() = %#v, created=%v, err=%v", again, created, err)
	}
}

func TestKubernetesStore_DisplayNameCollisionDoesNotMerge(t *testing.T) {
	store, _, _ := newFakeKubernetesStore(t)
	first, _, err := store.Resolve(context.Background(), ResolveRequest{
		InstallationID: "installation-identity-0001", ClusterFingerprint: "fingerprint-a", DisplayName: "production",
	})
	if err != nil {
		t.Fatal(err)
	}
	second, _, err := store.Resolve(context.Background(), ResolveRequest{
		InstallationID: "installation-identity-0002", ClusterFingerprint: "fingerprint-b", DisplayName: "production",
	})
	if err != nil {
		t.Fatal(err)
	}
	if first.ClusterID == second.ClusterID {
		t.Fatalf("display-name collision merged cluster %s", first.ClusterID)
	}
}

func TestKubernetesStore_ClonedIdentityIsRejected(t *testing.T) {
	store, _, _ := newFakeKubernetesStore(t)
	request := ResolveRequest{
		InstallationID: "installation-identity-0001", ClusterFingerprint: "fingerprint-a", DisplayName: "cluster-a",
	}
	if _, _, err := store.Resolve(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	request.ClusterFingerprint = "fingerprint-b"
	request.DisplayName = "cluster-b"
	if _, _, err := store.Resolve(context.Background(), request); !errors.Is(err, ErrIdentityConflict) {
		t.Fatalf("Resolve() error = %v, want ErrIdentityConflict", err)
	}
}

func TestKubernetesStore_LostSpokeIdentityCreatesNewRegistration(t *testing.T) {
	store, _, _ := newFakeKubernetesStore(t)
	first, _, err := store.Resolve(context.Background(), ResolveRequest{
		InstallationID: "installation-identity-old", ClusterFingerprint: "same-fingerprint", DisplayName: "cluster",
	})
	if err != nil {
		t.Fatal(err)
	}
	second, _, err := store.Resolve(context.Background(), ResolveRequest{
		InstallationID: "installation-identity-new", ClusterFingerprint: "same-fingerprint", DisplayName: "cluster",
	})
	if err != nil {
		t.Fatal(err)
	}
	if first.ClusterID == second.ClusterID {
		t.Fatal("new installation identity reclaimed the old registration")
	}
}

func TestValidateResolveRequest_PreservesOpaqueIdentityAndUnicodeLengths(t *testing.T) {
	request := ResolveRequest{
		InstallationID:     "  installation-identity-0001  ",
		ClusterFingerprint: strings.Repeat("界", 512),
		DisplayName:        strings.Repeat("😀", 253),
	}
	validated, err := validateResolveRequest(request)
	if err != nil {
		t.Fatalf("validateResolveRequest() rejected CRD-valid Unicode fields: %v", err)
	}
	if validated != request {
		t.Fatalf("validateResolveRequest() transformed opaque input: got %#v, want %#v", validated, request)
	}
	trimmedIdentity := strings.TrimSpace(request.InstallationID)
	if installationHash(validated.InstallationID) == installationHash(trimmedIdentity) {
		t.Fatal("surrounding whitespace was lost before hashing the opaque installation identity")
	}

	request.DisplayName += "x"
	if _, err := validateResolveRequest(request); !errors.Is(err, ErrInvalidRegistrationInput) {
		t.Fatalf("254-character display name error = %v, want ErrInvalidRegistrationInput", err)
	}
}

func TestKubernetesStore_WhitespaceDistinctInstallationIDsDoNotMerge(t *testing.T) {
	store, _, _ := newFakeKubernetesStore(t)
	base := "installation-identity-0001"
	first, _, err := store.Resolve(context.Background(), ResolveRequest{
		InstallationID: base, ClusterFingerprint: "same-fingerprint", DisplayName: "cluster",
	})
	if err != nil {
		t.Fatal(err)
	}
	second, _, err := store.Resolve(context.Background(), ResolveRequest{
		InstallationID: " " + base, ClusterFingerprint: "same-fingerprint", DisplayName: "cluster",
	})
	if err != nil {
		t.Fatal(err)
	}
	if first.ClusterID == second.ClusterID {
		t.Fatal("distinct opaque installation IDs merged after whitespace canonicalization")
	}
}

func TestKubernetesStore_RejectsUnknownPersistedSchema(t *testing.T) {
	store, dynamicClient, _ := newFakeKubernetesStore(t)
	resource := newRegistrationResource(
		"vorp-system",
		"rc-00000000-0000-0000-0000-000000000001",
		"r-00000000000000000000000000000001."+testRouteDomain,
		"rci-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"fingerprint-a",
		"future",
	)
	resource.Spec.SchemaVersion = 2
	object, err := runtime.DefaultUnstructuredConverter.ToUnstructured(resource)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dynamicClient.Resource(RegistrationGVR).Namespace("vorp-system").Create(context.Background(), &unstructured.Unstructured{Object: object}, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Get(context.Background(), resource.Name); !errors.Is(err, ErrRegistryInvariant) {
		t.Fatalf("Get() error = %v, want ErrRegistryInvariant", err)
	}
}

func TestKubernetesStore_RepairsSecretOnlyRetry(t *testing.T) {
	store, dynamicClient, _ := newFakeKubernetesStore(t)
	request := ResolveRequest{
		InstallationID:     "installation-secret-only",
		ClusterFingerprint: "fingerprint-secret-only",
		DisplayName:        "secret-only",
	}
	hash := installationHash(request.InstallationID)
	claim, created, err := store.resolveClaim(context.Background(), hash, request.ClusterFingerprint)
	if err != nil || !created {
		t.Fatalf("resolveClaim() = %#v, created=%t, err=%v", claim, created, err)
	}
	before, err := dynamicClient.Resource(RegistrationGVR).Namespace("vorp-system").List(context.Background(), metav1.ListOptions{})
	if err != nil || len(before.Items) != 0 {
		t.Fatalf("registrations before retry = %d, err=%v", len(before.Items), err)
	}
	registration, created, err := store.Resolve(context.Background(), request)
	if err != nil || created || registration.ClusterID != string(claim.Data[secretClusterIDKey]) {
		t.Fatalf("Resolve() = %#v, created=%t, err=%v", registration, created, err)
	}
	repaired, err := store.secrets.Get(context.Background(), claim.Name, metav1.GetOptions{})
	if err != nil || len(repaired.OwnerReferences) != 1 || repaired.OwnerReferences[0].Name != registration.ClusterID {
		t.Fatalf("repaired claim owner = %#v, err=%v", repaired.OwnerReferences, err)
	}
}

func TestKubernetesStore_RepairsRegistrationOnlyRetry(t *testing.T) {
	store, dynamicClient, _ := newFakeKubernetesStore(t)
	request := ResolveRequest{
		InstallationID:     "installation-registration-only",
		ClusterFingerprint: "fingerprint-registration-only",
		DisplayName:        "registration-only",
	}
	hash := installationHash(request.InstallationID)
	clusterID := "rc-00000000-0000-0000-0000-000000000001"
	resource := newRegistrationResource(
		"vorp-system",
		clusterID,
		"r-00000000000000000000000000000001."+testRouteDomain,
		claimSecretPrefix+hash,
		hash,
		request.ClusterFingerprint,
		request.DisplayName,
	)
	object, err := runtime.DefaultUnstructuredConverter.ToUnstructured(resource)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dynamicClient.Resource(RegistrationGVR).Namespace("vorp-system").Create(context.Background(), &unstructured.Unstructured{Object: object}, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	registration, created, err := store.Resolve(context.Background(), request)
	if err != nil || !created || registration.ClusterID != clusterID {
		t.Fatalf("Resolve() = %#v, created=%t, err=%v", registration, created, err)
	}
	claim, err := store.secrets.Get(context.Background(), claimSecretPrefix+hash, metav1.GetOptions{})
	if err != nil || len(claim.OwnerReferences) != 1 || claim.OwnerReferences[0].Name != clusterID {
		t.Fatalf("repaired claim = %#v, err=%v", claim, err)
	}
}

func TestNewKubernetesStore_RejectsRouteDomainThatCannotFitGeneratedHost(t *testing.T) {
	dynamicClient := dynamicfake.NewSimpleDynamicClient(runtime.NewScheme())
	kubeClient := kubernetesfake.NewSimpleClientset()
	if _, err := NewKubernetesStore(dynamicClient, kubeClient, "vorp-system", strings.Repeat("a", 219)); err == nil {
		t.Fatal("NewKubernetesStore() accepted a route domain that would poison a claim")
	}
}

func newFakeKubernetesStore(t *testing.T) (*KubernetesStore, *dynamicfake.FakeDynamicClient, *kubernetesfake.Clientset) {
	t.Helper()
	scheme := runtime.NewScheme()
	dynamicClient := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(scheme, map[schema.GroupVersionResource]string{
		RegistrationGVR: "RemoteClusterRegistrationList",
	})
	dynamicClient.PrependReactor("create", "remoteclusterregistrations", func(action k8stesting.Action) (bool, runtime.Object, error) {
		create := action.(k8stesting.CreateAction)
		resource := create.GetObject().(*unstructured.Unstructured).DeepCopy()
		if resource.GetUID() == "" {
			resource.SetUID(types.UID(uuid.NewString()))
		}
		err := dynamicClient.Tracker().Create(RegistrationGVR, resource, "vorp-system")
		return true, resource, err
	})
	kubeClient := kubernetesfake.NewSimpleClientset()
	kubeClient.Fake.PrependReactor("create", "secrets", func(action k8stesting.Action) (bool, runtime.Object, error) {
		create := action.(k8stesting.CreateAction)
		secret := create.GetObject().(*corev1.Secret).DeepCopy()
		if secret.UID == "" {
			secret.UID = types.UID(uuid.NewString())
		}
		err := kubeClient.Tracker().Create(corev1.SchemeGroupVersion.WithResource("secrets"), secret, secret.Namespace)
		return true, secret, err
	})
	store, err := NewKubernetesStore(dynamicClient, kubeClient, "vorp-system", testRouteDomain, WithRecoveryReconcileTimeout(time.Second))
	if err != nil {
		t.Fatalf("NewKubernetesStore() failed: %v", err)
	}
	return store, dynamicClient, kubeClient
}

func containsSecretValue(data map[string][]byte, value string) bool {
	for _, candidate := range data {
		if string(candidate) == value {
			return true
		}
	}
	return false
}
