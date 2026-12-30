// kubernetes_store.go implements durable registration membership with a
// namespaced CRD and one immutable claim Secret per installation.
package registry

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	utilvalidation "k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	typedcorev1 "k8s.io/client-go/kubernetes/typed/core/v1"
	"k8s.io/client-go/util/retry"
	"k8s.io/utils/ptr"

	"vortilis.com/vorpilot/internal/enterprise/agentconfig"
)

var RegistrationGVR = schema.GroupVersionResource{
	Group:    "agents.vortilis.com",
	Version:  "v1alpha1",
	Resource: "remoteclusterregistrations",
}

const (
	claimSecretPrefix         = "rci-"
	secretSchemaVersionKey    = "schema-version"
	secretClusterIDKey        = "cluster-id"
	secretRouteHostKey        = "route-host"
	secretInstallationHashKey = "installation-id-hash"
	secretFingerprintKey      = "cluster-fingerprint"
)

// KubernetesStore persists registrations using the Kubernetes API already
// available to VorPilot Server deployments.
type KubernetesStore struct {
	registrations                dynamic.ResourceInterface
	secrets                      typedcorev1.SecretInterface
	namespace                    string
	routeDomain                  string
	recoveryReconcileTimeout     time.Duration
	accessCredentialMaxTTL       time.Duration
	accessCredentialMaxBytes     int
	accessCAMu                   sync.RWMutex
	currentAgentCAKeyHash        string
	beforeAgentCertificateUpdate func() error
	beforeAccessCredentialUpdate func() error
	beforeAccessReconcileUpdate  func() error
	beforeAccessReconcileCAS     func() error
	beforeRecoveryStatusUpdate   func() error
	beforeSupersededClaimDelete  func() error
	newUUID                      func() string
	random                       io.Reader
	now                          func() time.Time
}

// WithAccessCredentialLimits bounds agent-published short-lived Kubernetes
// credentials before they reach Secret storage.
func WithAccessCredentialLimits(maxTTL time.Duration, maxBytes int) KubernetesStoreOption {
	return func(store *KubernetesStore) error {
		if maxTTL <= 0 || maxTTL > 24*time.Hour || maxBytes < 64*1024 || maxBytes > 4*1024*1024 {
			return fmt.Errorf("access credential TTL/size limits are invalid")
		}
		store.accessCredentialMaxTTL = maxTTL
		store.accessCredentialMaxBytes = maxBytes
		return nil
	}
}

// KubernetesStoreOption configures optional enrollment-only store behavior.
type KubernetesStoreOption func(*KubernetesStore) error

// WithRecoveryReconcileTimeout bounds the independent read used to resolve an
// ambiguous Kubernetes recovery update response.
func WithRecoveryReconcileTimeout(timeout time.Duration) KubernetesStoreOption {
	return func(store *KubernetesStore) error {
		if timeout <= 0 || timeout > time.Minute {
			return fmt.Errorf("recovery reconcile timeout must be between 1ns and 1m")
		}
		store.recoveryReconcileTimeout = timeout
		return nil
	}
}

// NewKubernetesStore constructs a namespaced store. The chart owns the CRD and
// RBAC; the runtime creates only registration instances and their Secrets.
func NewKubernetesStore(dynamicClient dynamic.Interface, kubeClient kubernetes.Interface, namespace, routeDomain string, options ...KubernetesStoreOption) (*KubernetesStore, error) {
	if dynamicClient == nil || kubeClient == nil {
		return nil, fmt.Errorf("dynamic and typed Kubernetes clients are required")
	}
	namespace = strings.TrimSpace(namespace)
	routeDomain = strings.TrimSpace(routeDomain)
	if namespace == "" || routeDomain == "" {
		return nil, fmt.Errorf("registry namespace and route domain are required")
	}
	if len(routeDomain) > 218 {
		return nil, fmt.Errorf("route domain must not exceed 218 characters")
	}
	if validationErrors := utilvalidation.IsDNS1123Subdomain(routeDomain); len(validationErrors) > 0 {
		return nil, fmt.Errorf("route domain must be a DNS subdomain: %s", strings.Join(validationErrors, "; "))
	}
	store := &KubernetesStore{
		registrations:            dynamicClient.Resource(RegistrationGVR).Namespace(namespace),
		secrets:                  kubeClient.CoreV1().Secrets(namespace),
		namespace:                namespace,
		routeDomain:              routeDomain,
		newUUID:                  uuid.NewString,
		random:                   rand.Reader,
		now:                      time.Now,
		accessCredentialMaxTTL:   24 * time.Hour,
		accessCredentialMaxBytes: 256 * 1024,
	}
	for _, option := range options {
		if option != nil {
			if err := option(store); err != nil {
				return nil, err
			}
		}
	}
	return store, nil
}

// Check verifies that the chart-managed CRD is established and reachable.
func (s *KubernetesStore) Check(ctx context.Context) error {
	_, err := s.registrations.List(ctx, metav1.ListOptions{Limit: 1})
	if err != nil {
		return fmt.Errorf("list remote cluster registrations: %w", err)
	}
	return nil
}

// Resolve atomically claims an installation identity and creates or returns its
// single durable registration.
func (s *KubernetesStore) Resolve(ctx context.Context, request ResolveRequest) (Registration, bool, error) {
	request, err := validateResolveRequest(request)
	if err != nil {
		return Registration{}, false, err
	}
	hash := installationHash(request.InstallationID)
	claim, claimCreated, err := s.resolveClaim(ctx, hash, request.ClusterFingerprint)
	if err != nil {
		return Registration{}, false, err
	}
	resource, _, err := s.ensureRegistration(ctx, claim, request.DisplayName)
	if err != nil {
		return Registration{}, false, err
	}
	if err := s.ensureClaimOwner(ctx, claim.Name, resource); err != nil {
		return Registration{}, false, err
	}
	registration, err := decodeRegistration(resource)
	if err != nil {
		return Registration{}, false, err
	}
	return registration, claimCreated, nil
}

// Get returns one durable registration without reading its credential Secret.
func (s *KubernetesStore) Get(ctx context.Context, clusterID string) (Registration, error) {
	clusterID = strings.TrimSpace(clusterID)
	if clusterID == "" {
		return Registration{}, fmt.Errorf("cluster_id is required")
	}
	resource, err := s.registrations.Get(ctx, clusterID, metav1.GetOptions{})
	if err != nil {
		return Registration{}, err
	}
	return decodeRegistration(resource)
}

// List returns one bounded page from a consistent snapshot. Kubernetes continue
// tokens and resource versions remain opaque to every caller.
func (s *KubernetesStore) List(ctx context.Context, options ListOptions) (Snapshot, error) {
	if options.PageSize <= 0 {
		return Snapshot{}, fmt.Errorf("%w: page size must be positive", ErrInvalidRegistrationInput)
	}
	list, err := s.registrations.List(ctx, metav1.ListOptions{Limit: options.PageSize, Continue: options.ContinueToken})
	if err != nil {
		return Snapshot{}, fmt.Errorf("list remote cluster registrations: %w", err)
	}
	registrations := make([]Registration, 0, len(list.Items))
	for i := range list.Items {
		registration, decodeErr := decodeRegistration(&list.Items[i])
		if decodeErr != nil {
			return Snapshot{}, decodeErr
		}
		registrations = append(registrations, registration)
	}
	sort.Slice(registrations, func(i, j int) bool { return registrations[i].ClusterID < registrations[j].ClusterID })
	return Snapshot{
		Registrations:   registrations,
		ResourceVersion: list.GetResourceVersion(),
		ContinueToken:   list.GetContinue(),
	}, nil
}

// Watch resumes strictly after an opaque Kubernetes resourceVersion.
func (s *KubernetesStore) Watch(ctx context.Context, resourceVersion string) (watch.Interface, error) {
	return s.registrations.Watch(ctx, metav1.ListOptions{
		ResourceVersion:     resourceVersion,
		AllowWatchBookmarks: true,
	})
}

// Decode converts one watch object into the public durable model.
func (s *KubernetesStore) Decode(object runtime.Object) (Registration, error) {
	resource, ok := object.(*unstructured.Unstructured)
	if !ok {
		return Registration{}, fmt.Errorf("%w: watch object has type %T", ErrRegistryInvariant, object)
	}
	return decodeRegistration(resource)
}

func (s *KubernetesStore) resolveClaim(ctx context.Context, hash, fingerprint string) (*corev1.Secret, bool, error) {
	name := claimSecretPrefix + hash
	claim, err := s.secrets.Get(ctx, name, metav1.GetOptions{})
	if err == nil {
		if err := s.usableClaim(ctx, claim, hash, fingerprint); err != nil {
			return nil, false, err
		}
		return claim, false, nil
	}
	if !apierrors.IsNotFound(err) {
		return nil, false, fmt.Errorf("get installation claim %s: %w", name, err)
	}

	clusterID, routeHost, owner, err := s.recoverOrGenerateIdentity(ctx, hash, fingerprint)
	if err != nil {
		return nil, false, err
	}
	claim = &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: s.namespace,
			Labels: map[string]string{
				installationHashLabel: hash,
				managedByLabel:        managedByValue,
			},
		},
		Immutable: ptr.To(true),
		Type:      corev1.SecretTypeOpaque,
		Data: map[string][]byte{
			secretSchemaVersionKey:    []byte("1"),
			secretClusterIDKey:        []byte(clusterID),
			secretRouteHostKey:        []byte(routeHost),
			secretInstallationHashKey: []byte(hash),
			secretFingerprintKey:      []byte(fingerprint),
		},
	}
	if owner != nil {
		claim.OwnerReferences = []metav1.OwnerReference{registrationOwnerReference(owner)}
	}
	created, err := s.secrets.Create(ctx, claim, metav1.CreateOptions{})
	if apierrors.IsAlreadyExists(err) {
		created, err = s.secrets.Get(ctx, name, metav1.GetOptions{})
		if err == nil {
			if err = s.usableClaim(ctx, created, hash, fingerprint); err != nil {
				return nil, false, err
			}
			return created, false, nil
		}
	}
	if err != nil {
		return nil, false, fmt.Errorf("create installation claim %s: %w", name, err)
	}
	return created, true, nil
}

func (s *KubernetesStore) recoverOrGenerateIdentity(ctx context.Context, hash, fingerprint string) (string, string, *unstructured.Unstructured, error) {
	selector := labels.Set{installationHashLabel: hash}.AsSelector().String()
	list, err := s.registrations.List(ctx, metav1.ListOptions{LabelSelector: selector})
	if err != nil {
		return "", "", nil, fmt.Errorf("find registration for installation claim: %w", err)
	}
	if len(list.Items) > 1 {
		return "", "", nil, fmt.Errorf("%w: installation hash maps to %d registrations", ErrRegistryInvariant, len(list.Items))
	}
	if len(list.Items) == 1 {
		resource := list.Items[0].DeepCopy()
		registration, decodeErr := decodeRegistration(resource)
		if decodeErr != nil {
			return "", "", nil, decodeErr
		}
		if registration.Identity.ClusterFingerprint != fingerprint {
			return "", "", nil, fmt.Errorf("%w: fingerprint differs for installation hash", ErrIdentityConflict)
		}
		return registration.ClusterID, registration.RouteHost, resource, nil
	}
	id := strings.ToLower(s.newUUID())
	clusterID := agentconfig.AgentClusterKeyPrefix + id
	routeToken := strings.ReplaceAll(id, "-", "")
	routeHost := "r-" + routeToken + "." + s.routeDomain
	if validationErrors := utilvalidation.IsDNS1123Subdomain(routeHost); len(validationErrors) > 0 {
		return "", "", nil, fmt.Errorf("%w: generated route host is invalid: %s", ErrRegistryInvariant, strings.Join(validationErrors, "; "))
	}
	return clusterID, routeHost, nil, nil
}

func (s *KubernetesStore) ensureRegistration(ctx context.Context, claim *corev1.Secret, displayName string) (*unstructured.Unstructured, bool, error) {
	clusterID, routeHost, hash, fingerprint, err := claimIdentity(claim)
	if err != nil {
		return nil, false, err
	}
	resource, err := s.registrations.Get(ctx, clusterID, metav1.GetOptions{})
	created := false
	if apierrors.IsNotFound(err) {
		// The claim was read before this Get; a Remove may have marked it and
		// deleted the registration in between. Remove marks
		// before it deletes, so a fresh read after NotFound sees the mark.
		if err := s.refuseRemovedClaim(ctx, claim.Name); err != nil {
			return nil, false, err
		}
		desired := newRegistrationResource(s.namespace, clusterID, routeHost, claim.Name, hash, fingerprint, displayName)
		object, convertErr := runtime.DefaultUnstructuredConverter.ToUnstructured(desired)
		if convertErr != nil {
			return nil, false, fmt.Errorf("encode registration %s: %w", clusterID, convertErr)
		}
		resource, err = s.registrations.Create(ctx, &unstructured.Unstructured{Object: object}, metav1.CreateOptions{})
		if apierrors.IsAlreadyExists(err) {
			resource, err = s.registrations.Get(ctx, clusterID, metav1.GetOptions{})
		} else if err == nil {
			created = true
		}
	}
	if err != nil {
		return nil, false, fmt.Errorf("ensure registration %s: %w", clusterID, err)
	}
	registration, err := decodeRegistration(resource)
	if err != nil {
		return nil, false, err
	}
	if registration.Identity.InstallationIDHash != hash || registration.Identity.ClusterFingerprint != fingerprint || registration.RouteHost != routeHost || registration.CredentialSecretName != claim.Name {
		return nil, false, fmt.Errorf("%w: registration %s does not match installation claim", ErrRegistryInvariant, clusterID)
	}
	resource, err = s.ensurePendingStatus(ctx, resource)
	if err != nil {
		return nil, false, err
	}
	return resource, created, nil
}

func (s *KubernetesStore) ensurePendingStatus(ctx context.Context, resource *unstructured.Unstructured) (*unstructured.Unstructured, error) {
	typedResource, err := registrationResourceFromUnstructured(resource)
	if err != nil {
		return nil, err
	}
	if typedResource.Status.Phase != "" {
		return resource, nil
	}
	var updated *unstructured.Unstructured
	err = retry.RetryOnConflict(retry.DefaultBackoff, func() error {
		current, getErr := s.registrations.Get(ctx, resource.GetName(), metav1.GetOptions{})
		if getErr != nil {
			return getErr
		}
		typed, decodeErr := registrationResourceFromUnstructured(current)
		if decodeErr != nil {
			return decodeErr
		}
		if typed.Status.Phase != "" {
			updated = current
			return nil
		}
		typed.Status.Phase = string(RegistrationPhasePending)
		typed.Status.ObservedGeneration = typed.Generation
		typed.Status.LifecycleGeneration = 1
		object, convertErr := runtime.DefaultUnstructuredConverter.ToUnstructured(typed)
		if convertErr != nil {
			return convertErr
		}
		updated, getErr = s.registrations.UpdateStatus(ctx, &unstructured.Unstructured{Object: object}, metav1.UpdateOptions{})
		return getErr
	})
	if err != nil {
		return nil, fmt.Errorf("initialize registration %s status: %w", resource.GetName(), err)
	}
	return updated, nil
}

// refuseRemovedClaim re-reads a claim and refuses it if it is marked removed.
// Used where the registration was just found missing, so the mark holds.
func (s *KubernetesStore) refuseRemovedClaim(ctx context.Context, name string) error {
	claim, err := s.secrets.Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return fmt.Errorf("re-read installation claim %s: %w", name, err)
	}
	if claimMarkedRemoved(claim) {
		return ErrInstallationRemoved
	}
	return nil
}

// ensureClaimOwner binds the claim to its registration for garbage
// collection. A claim marked removed never gets an owner back: if a Remove
// marked it between our reads, an owner would let garbage collection take the
// tombstone once the registration is deleted. Update carries the
// read resourceVersion, so a mark that lands after the Get forces a re-read.
func (s *KubernetesStore) ensureClaimOwner(ctx context.Context, secretName string, resource *unstructured.Unstructured) error {
	want := registrationOwnerReference(resource)
	return retry.RetryOnConflict(retry.DefaultBackoff, func() error {
		claim, err := s.secrets.Get(ctx, secretName, metav1.GetOptions{})
		if err != nil {
			return err
		}
		if claimMarkedRemoved(claim) {
			return nil
		}
		if len(claim.OwnerReferences) == 1 && claim.OwnerReferences[0].UID == want.UID && claim.OwnerReferences[0].Name == want.Name {
			return nil
		}
		claim = claim.DeepCopy()
		claim.OwnerReferences = []metav1.OwnerReference{want}
		_, err = s.secrets.Update(ctx, claim, metav1.UpdateOptions{})
		return err
	})
}

func newRegistrationResource(namespace, clusterID, routeHost, secretName, hash, fingerprint, displayName string) *registrationResource {
	return &registrationResource{
		TypeMeta: metav1.TypeMeta{APIVersion: APIVersion, Kind: Kind},
		ObjectMeta: metav1.ObjectMeta{
			Name:      clusterID,
			Namespace: namespace,
			Labels: map[string]string{
				installationHashLabel: hash,
				managedByLabel:        managedByValue,
			},
		},
		Spec: registrationSpec{
			SchemaVersion:    int64(RegistrationSchemaVersion),
			IdentityRevision: 1,
			ClusterID:        clusterID,
			Provider:         "agent",
			DisplayName:      displayName,
			RouteHost:        routeHost,
			Identity: registrationIdentity{
				InstallationIDHash: hash,
				ClusterFingerprint: fingerprint,
			},
			Visibility: registrationVisibility{
				SchemaVersion: int64(VisibilitySchemaVersion),
				Mode:          string(VisibilityModeUnspecified),
			},
			Metadata:  registrationMetadata{SchemaVersion: int64(MetadataSchemaVersion)},
			SecretRef: registrationLocalObjectRef{Name: secretName},
		},
	}
}

func decodeRegistration(resource *unstructured.Unstructured) (Registration, error) {
	typed, err := registrationResourceFromUnstructured(resource)
	if err != nil {
		return Registration{}, err
	}
	if typed.APIVersion != APIVersion || typed.Kind != Kind || typed.Spec.ClusterID == "" || typed.Name != typed.Spec.ClusterID {
		return Registration{}, fmt.Errorf("%w: malformed registration %s", ErrRegistryInvariant, typed.Name)
	}
	if typed.Spec.SchemaVersion != int64(RegistrationSchemaVersion) || typed.Spec.Provider != "agent" || typed.Spec.Identity.InstallationIDHash == "" || typed.Spec.Identity.ClusterFingerprint == "" || typed.Spec.SecretRef.Name == "" || typed.Spec.RouteHost == "" {
		return Registration{}, fmt.Errorf("%w: unsupported or incomplete registration %s", ErrRegistryInvariant, typed.Name)
	}
	attributes := make(map[string]string, len(typed.Spec.Metadata.Attributes))
	for key, value := range typed.Spec.Metadata.Attributes {
		attributes[key] = value
	}
	phase := RegistrationPhase(typed.Status.Phase)
	if phase == "" {
		phase = RegistrationPhasePending
	}
	result := Registration{
		SchemaVersion:   uint32(typed.Spec.SchemaVersion),
		ClusterID:       typed.Spec.ClusterID,
		UID:             string(typed.UID),
		ResourceVersion: typed.ResourceVersion,
		Generation:      typed.Generation,
		Provider:        typed.Spec.Provider,
		DisplayName:     typed.Spec.DisplayName,
		RouteHost:       typed.Spec.RouteHost,
		Identity: InstallationIdentity{
			InstallationIDHash: typed.Spec.Identity.InstallationIDHash,
			ClusterFingerprint: typed.Spec.Identity.ClusterFingerprint,
		},
		Visibility: VisibilityPolicy{
			SchemaVersion: uint32(typed.Spec.Visibility.SchemaVersion),
			Mode:          VisibilityMode(typed.Spec.Visibility.Mode),
			Groups:        append([]string(nil), typed.Spec.Visibility.Groups...),
		},
		Metadata: ClusterMetadata{
			SchemaVersion: uint32(typed.Spec.Metadata.SchemaVersion),
			Attributes:    attributes,
		},
		CredentialSecretName: typed.Spec.SecretRef.Name,
		IdentityRevision:     uint64(max(typed.Spec.IdentityRevision, 1)),
		LifecycleGeneration:  uint64(max(typed.Status.LifecycleGeneration, 1)),
		Phase:                phase,
		CreatedAt:            typed.CreationTimestamp.Time,
	}
	result.AgentCredentialSecretName = registrationRefName(typed.Spec.AgentCredentialRef)
	result.AccessCredentialSecretName = registrationRefName(typed.Spec.AccessCredentialRef)
	result.accessCredentialInitialization = typed.Annotations[accessInitializationAnnotation]
	result.AgentUpgradeRequired = typed.Annotations[agentUpgradeRequiredAnnotation] == "true"
	result.AgentDisplayName = typed.Spec.DisplayName
	result.AgentDisplayNameStartedAt = parseStartedAt(typed.Annotations[agentDisplayNameStartedAnnotation])
	if override := typed.Annotations[displayNameOverrideAnnotation]; override != "" {
		result.DisplayName, result.DisplayNameOverridden = override, true
	}
	return result, nil
}

func registrationRefName(ref *registrationLocalObjectRef) string {
	if ref == nil {
		return ""
	}
	return ref.Name
}

func registrationResourceFromUnstructured(resource *unstructured.Unstructured) (*registrationResource, error) {
	if resource == nil {
		return nil, fmt.Errorf("%w: registration object is nil", ErrRegistryInvariant)
	}
	typed := &registrationResource{}
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(resource.Object, typed); err != nil {
		return nil, fmt.Errorf("decode registration %s: %w", resource.GetName(), err)
	}
	return typed, nil
}

// usableClaim verifies an existing claim and refuses one whose registration
// was removed: the second line behind the bootstrap check.
func (s *KubernetesStore) usableClaim(ctx context.Context, claim *corev1.Secret, hash, fingerprint string) error {
	if err := verifyClaim(claim, hash, fingerprint); err != nil {
		return err
	}
	return s.claimNotRemoved(ctx, claim)
}

func verifyClaim(claim *corev1.Secret, hash, fingerprint string) error {
	_, _, persistedHash, persistedFingerprint, err := claimIdentity(claim)
	if err != nil {
		return err
	}
	if persistedHash != hash {
		return fmt.Errorf("%w: claim hash differs", ErrRegistryInvariant)
	}
	if persistedFingerprint != fingerprint {
		return fmt.Errorf("%w: fingerprint differs for installation hash", ErrIdentityConflict)
	}
	return nil
}

func claimIdentity(claim *corev1.Secret) (clusterID, routeHost, hash, fingerprint string, err error) {
	if claim == nil || string(claim.Data[secretSchemaVersionKey]) != "1" {
		return "", "", "", "", fmt.Errorf("%w: installation claim schema is missing or unsupported", ErrRegistryInvariant)
	}
	clusterID = string(claim.Data[secretClusterIDKey])
	routeHost = string(claim.Data[secretRouteHostKey])
	hash = string(claim.Data[secretInstallationHashKey])
	fingerprint = string(claim.Data[secretFingerprintKey])
	if clusterID == "" || routeHost == "" || hash == "" || fingerprint == "" {
		return "", "", "", "", fmt.Errorf("%w: installation claim is incomplete", ErrRegistryInvariant)
	}
	return clusterID, routeHost, hash, fingerprint, nil
}

func registrationOwnerReference(resource *unstructured.Unstructured) metav1.OwnerReference {
	return metav1.OwnerReference{
		APIVersion:         APIVersion,
		Kind:               Kind,
		Name:               resource.GetName(),
		UID:                resource.GetUID(),
		Controller:         ptr.To(true),
		BlockOwnerDeletion: ptr.To(true),
	}
}
