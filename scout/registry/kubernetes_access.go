// kubernetes_access.go persists short-lived Kubernetes API credentials in a
// third, mutable Secret with exact trust-epoch and agent-CA fencing.
package registry

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	utilvalidation "k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/util/retry"
)

const (
	accessCredentialSecretPrefix = "rcx-"
	accessSecretStateKey         = "state"
	accessSecretRevisionKey      = "access-revision"
	accessSecretIdentityKey      = "identity-revision"
	accessSecretLifecycleKey     = "lifecycle-generation"
	accessSecretCAKeyHashKey     = "agent-ca-key-hash"
	accessSecretAPIHostKey       = "api-host"
	accessSecretAPIPortKey       = "api-port"
	accessSecretTLSServerNameKey = "tls-server-name"
	accessSecretCABundleKey      = "ca-bundle.pem"
	accessSecretBearerTokenKey   = "bearer-token"
	accessSecretExpiresAtKey     = "expires-at"
	accessSecretAudienceKey      = "audience"
	accessSecretReasonKey        = "tombstone-reason"
	accessSecretPublishFenceKey  = "publish-fence"
)

// SetCurrentAgentCAKeyHash changes the in-memory read/publish fence before
// durable reconciliation. Empty means fail closed while the CA is unavailable.
func (s *KubernetesStore) SetCurrentAgentCAKeyHash(hash string) {
	s.accessCAMu.Lock()
	s.currentAgentCAKeyHash = hash
	s.accessCAMu.Unlock()
}

func (s *KubernetesStore) currentAccessCAKeyHash() string {
	s.accessCAMu.RLock()
	defer s.accessCAMu.RUnlock()
	return s.currentAgentCAKeyHash
}

// PublishAccessCredential rotates the current payload with Kubernetes CAS.
// Equal retries are idempotent; older or ambiguous equal-expiry rotations fail.
func (s *KubernetesStore) PublishAccessCredential(ctx context.Context, principal AgentPrincipal, input AccessCredentialInput) (AccessCredential, error) {
	input, err := s.validateAccessCredentialInput(input)
	if err != nil {
		return AccessCredential{}, err
	}
	registration, err := s.Get(ctx, principal.ClusterID)
	if err != nil {
		return AccessCredential{}, err
	}
	if err := validateAccessPublisher(registration, principal, s.currentAccessCAKeyHash()); err != nil {
		return AccessCredential{}, err
	}
	secretName := accessCredentialSecretPrefix + principal.ClusterID
	_, mayCreateInitial, err := s.ensureAccessCredentialLink(ctx, registration, secretName)
	if err != nil {
		return AccessCredential{}, err
	}
	selected, err := s.persistAccessCredential(ctx, principal, input, secretName, mayCreateInitial)
	if err != nil {
		return AccessCredential{}, err
	}
	if err := s.finalizeAccessCredentialInitialization(ctx, principal, secretName); err != nil {
		_ = s.recheckPublishedAccessCredential(ctx, principal, secretName)
		return AccessCredential{}, err
	}
	if err := s.recheckPublishedAccessCredential(ctx, principal, secretName); err != nil {
		return AccessCredential{}, err
	}
	return selected, nil
}

func (s *KubernetesStore) persistAccessCredential(ctx context.Context, principal AgentPrincipal, input AccessCredentialInput, secretName string, mayCreateInitial bool) (AccessCredential, error) {
	var selected AccessCredential
	createInitial := mayCreateInitial
	err := retry.RetryOnConflict(retry.DefaultBackoff, func() error {
		candidate, attemptErr := s.publishAccessCredentialAttempt(ctx, principal, input, secretName, &createInitial)
		if attemptErr == nil {
			selected = candidate
		}
		return attemptErr
	})
	if err != nil {
		return AccessCredential{}, err
	}
	return selected, nil
}

func (s *KubernetesStore) publishAccessCredentialAttempt(ctx context.Context, principal AgentPrincipal, input AccessCredentialInput, secretName string, mayCreateInitial *bool) (AccessCredential, error) {
	resource, err := s.registrations.Get(ctx, principal.ClusterID, metav1.GetOptions{})
	if err != nil {
		return AccessCredential{}, err
	}
	registration, err := decodeRegistration(resource)
	if err != nil {
		return AccessCredential{}, err
	}
	if err := validateAccessPublisher(registration, principal, s.currentAccessCAKeyHash()); err != nil {
		return AccessCredential{}, err
	}
	if registration.AccessCredentialSecretName != secretName {
		return AccessCredential{}, ErrRegistryInvariant
	}
	secret, err := s.secrets.Get(ctx, secretName, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		if resource.GetAnnotations()[accessInitializationAnnotation] != secretName {
			return AccessCredential{}, fmt.Errorf("%w: linked access credential Secret is missing", ErrRegistryInvariant)
		}
		if *mayCreateInitial {
			*mayCreateInitial = false
			return s.createAccessCredential(ctx, resource, registration, principal, input)
		}
		if err := s.createAccessCredentialTombstoneAtRevision(ctx, resource, registration, secretName, "initialization-recovered", 2); err != nil {
			return AccessCredential{}, err
		}
		return AccessCredential{}, apierrors.NewConflict(corev1.Resource("secrets"), secretName, fmt.Errorf("recovered interrupted access credential initialization"))
	}
	if err != nil {
		return AccessCredential{}, err
	}
	return s.rotateAccessCredential(ctx, resource, secret, registration, principal, input)
}

func (s *KubernetesStore) createAccessCredential(ctx context.Context, resource *unstructured.Unstructured, registration Registration, principal AgentPrincipal, input AccessCredentialInput) (AccessCredential, error) {
	candidate := accessCredentialFromInput(registration, principal, input, 1)
	created, err := s.secrets.Create(ctx, accessCredentialSecret(s.namespace, registrationOwnerReference(resource), candidate), metav1.CreateOptions{})
	if apierrors.IsAlreadyExists(err) {
		return AccessCredential{}, apierrors.NewConflict(corev1.Resource("secrets"), accessCredentialSecretPrefix+registration.ClusterID, err)
	}
	if err != nil {
		return AccessCredential{}, err
	}
	candidate.ResourceVersion = created.ResourceVersion
	return candidate, nil
}

func (s *KubernetesStore) rotateAccessCredential(ctx context.Context, resource *unstructured.Unstructured, secret *corev1.Secret, registration Registration, principal AgentPrincipal, input AccessCredentialInput) (AccessCredential, error) {
	if !accessCredentialOwnerMatches(secret, registration) {
		return AccessCredential{}, ErrAccessRegistrationReplaced
	}
	persisted, err := decodeAccessCredentialSecret(secret)
	if err != nil {
		return AccessCredential{}, err
	}
	candidate, idempotent, err := rotatedAccessCredential(persisted, registration, principal, input)
	if err != nil {
		return AccessCredential{}, err
	}
	updated := secret.DeepCopy()
	updated.OwnerReferences = []metav1.OwnerReference{registrationOwnerReference(resource)}
	updated.Data = encodeAccessCredentialData(candidate, "")
	publishFence, err := nextAccessPublishFence(secret.Data)
	if err != nil {
		return AccessCredential{}, err
	}
	updated.Data[accessSecretPublishFenceKey] = []byte(strconv.FormatUint(publishFence, 10))
	if s.beforeAccessCredentialUpdate != nil {
		if err := s.beforeAccessCredentialUpdate(); err != nil {
			return AccessCredential{}, err
		}
	}
	updated, err = s.secrets.Update(ctx, updated, metav1.UpdateOptions{})
	if err != nil {
		return AccessCredential{}, err
	}
	if idempotent {
		persisted.ResourceVersion = updated.ResourceVersion
		persisted.RouteHost = registration.RouteHost
		return persisted, nil
	}
	candidate.ResourceVersion = updated.ResourceVersion
	return candidate, nil
}

func rotatedAccessCredential(persisted AccessCredential, registration Registration, principal AgentPrincipal, input AccessCredentialInput) (AccessCredential, bool, error) {
	if persisted.ClusterID != principal.ClusterID {
		return AccessCredential{}, false, ErrRegistryInvariant
	}
	if err := validatePersistedAccessEpoch(persisted, principal); err != nil {
		return AccessCredential{}, false, err
	}
	candidate := accessCredentialFromInput(registration, principal, input, persisted.AccessRevision)
	idempotent := persisted.State == AccessCredentialStateCurrent && sameAccessCredentialPayload(persisted, candidate) && persisted.AgentCAKeyHash == principal.CAKeyHash
	if !idempotent && persisted.State == AccessCredentialStateCurrent && !input.ExpiresAt.After(persisted.ExpiresAt) {
		return AccessCredential{}, false, ErrAccessCredentialNotNewer
	}
	if !idempotent && persisted.AccessRevision >= maxPersistedRevision {
		return AccessCredential{}, false, fmt.Errorf("%w: access revision is exhausted", ErrRegistryInvariant)
	}
	if !idempotent {
		candidate.AccessRevision = persisted.AccessRevision + 1
	}
	return candidate, idempotent, nil
}

func nextAccessPublishFence(data map[string][]byte) (uint64, error) {
	if len(data[accessSecretPublishFenceKey]) == 0 {
		return 1, nil
	}
	current, err := parseAccessCredentialRevision(data, accessSecretPublishFenceKey)
	if err != nil || current >= maxPersistedRevision {
		return 0, fmt.Errorf("%w: access credential publish fence is exhausted", ErrRegistryInvariant)
	}
	return current + 1, nil
}

func validatePersistedAccessEpoch(persisted AccessCredential, principal AgentPrincipal) error {
	if persisted.IdentityRevision > principal.IdentityRevision || persisted.LifecycleGeneration > principal.LifecycleGeneration {
		return ErrStaleAgentIdentity
	}
	if persisted.IdentityRevision != principal.IdentityRevision || persisted.LifecycleGeneration != principal.LifecycleGeneration {
		return ErrStaleAgentLifecycle
	}
	return nil
}

func (s *KubernetesStore) recheckPublishedAccessCredential(ctx context.Context, principal AgentPrincipal, secretName string) error {
	registration, err := s.Get(ctx, principal.ClusterID)
	if err == nil {
		err = validateAccessPublisher(registration, principal, s.currentAccessCAKeyHash())
	}
	if err == nil && registration.AccessCredentialSecretName == secretName {
		return nil
	}
	if err == nil {
		err = ErrRegistryInvariant
	}
	if registration.ClusterID != "" {
		_ = s.reconcileAccessCredential(ctx, registration)
	}
	return err
}

func validateAccessPublisher(registration Registration, principal AgentPrincipal, currentCAKeyHash string) error {
	if principal.ClusterID == "" || principal.IdentityRevision == 0 || principal.LifecycleGeneration == 0 || principal.CAKeyHash == "" {
		return ErrInvalidAgentCertificate
	}
	if principal.CAKeyHash != currentCAKeyHash {
		return ErrAgentCAKeyChanged
	}
	return validateAccessPrincipal(registration, principal)
}

func validateAccessPrincipal(registration Registration, principal AgentPrincipal) error {
	if registration.ClusterID != principal.ClusterID || registration.IdentityRevision != principal.IdentityRevision {
		return ErrStaleAgentIdentity
	}
	if registration.LifecycleGeneration != principal.LifecycleGeneration || !allowsAgentCredentials(registration.Phase) {
		return ErrStaleAgentLifecycle
	}
	return nil
}

func (s *KubernetesStore) validateAccessCredentialInput(input AccessCredentialInput) (AccessCredentialInput, error) {
	if !validAPIAddress(input.APIHost) || input.APIPort == 0 || input.APIPort > 65535 || !validAPIAddress(input.TLSServerName) {
		return AccessCredentialInput{}, fmt.Errorf("%w: valid Kubernetes API host, port, and TLS server name are required", ErrInvalidRegistrationInput)
	}
	if !utf8.ValidString(input.BearerToken) || input.BearerToken == "" || !utf8.ValidString(input.Audience) || input.Audience == "" {
		return AccessCredentialInput{}, fmt.Errorf("%w: bearer token and audience are required", ErrInvalidRegistrationInput)
	}
	if len(input.APIHost)+len(input.TLSServerName)+len(input.CABundlePEM)+len(input.BearerToken)+len(input.Audience) > s.accessCredentialMaxBytes {
		return AccessCredentialInput{}, fmt.Errorf("%w: access credential exceeds the configured size limit", ErrInvalidRegistrationInput)
	}
	if !validCertificateBundle(input.CABundlePEM) {
		return AccessCredentialInput{}, fmt.Errorf("%w: Kubernetes API CA bundle is invalid", ErrInvalidRegistrationInput)
	}
	now := s.now()
	if !input.ExpiresAt.After(now) || input.ExpiresAt.Sub(now) > s.accessCredentialMaxTTL {
		return AccessCredentialInput{}, fmt.Errorf("%w: access credential expiry exceeds the configured short-lived TTL", ErrInvalidRegistrationInput)
	}
	input.CABundlePEM = append([]byte(nil), input.CABundlePEM...)
	return input, nil
}

func validAPIAddress(value string) bool {
	if value == "" || value != strings.TrimSpace(value) || strings.ContainsAny(value, "/%") {
		return false
	}
	return net.ParseIP(value) != nil || len(utilvalidation.IsDNS1123Subdomain(value)) == 0
}

func validCertificateBundle(data []byte) bool {
	remaining := data
	found := false
	for len(remaining) > 0 {
		block, rest := pem.Decode(remaining)
		if block == nil {
			return false
		}
		if block.Type != "CERTIFICATE" {
			return false
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return false
		}
		found = true
		remaining = rest
	}
	return found
}

func accessCredentialFromInput(registration Registration, principal AgentPrincipal, input AccessCredentialInput, revision uint64) AccessCredential {
	return AccessCredential{
		SchemaVersion: AccessCredentialSchemaVersion, ClusterID: registration.ClusterID,
		State: AccessCredentialStateCurrent, AccessRevision: revision,
		IdentityRevision: principal.IdentityRevision, LifecycleGeneration: principal.LifecycleGeneration,
		AgentCAKeyHash: principal.CAKeyHash, RouteHost: registration.RouteHost,
		APIHost: input.APIHost, APIPort: input.APIPort, TLSServerName: input.TLSServerName,
		CABundlePEM: append([]byte(nil), input.CABundlePEM...), BearerToken: input.BearerToken,
		ExpiresAt: input.ExpiresAt, Audience: input.Audience,
	}
}

func sameAccessCredentialPayload(left, right AccessCredential) bool {
	return left.APIHost == right.APIHost && left.APIPort == right.APIPort && left.TLSServerName == right.TLSServerName &&
		bytes.Equal(left.CABundlePEM, right.CABundlePEM) && left.BearerToken == right.BearerToken &&
		left.ExpiresAt.Equal(right.ExpiresAt) && left.Audience == right.Audience
}

func accessCredentialSecret(namespace string, owner metav1.OwnerReference, credential AccessCredential) *corev1.Secret {
	data := encodeAccessCredentialData(credential, "")
	data[accessSecretPublishFenceKey] = []byte("1")
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name: accessCredentialSecretPrefix + credential.ClusterID, Namespace: namespace,
			Labels:          map[string]string{managedByLabel: managedByValue},
			OwnerReferences: []metav1.OwnerReference{owner},
		},
		Type: corev1.SecretTypeOpaque,
		Data: data,
	}
}

func encodeAccessCredentialData(credential AccessCredential, reason string) map[string][]byte {
	data := map[string][]byte{
		secretSchemaVersionKey:   []byte(strconv.FormatUint(uint64(credential.SchemaVersion), 10)),
		secretClusterIDKey:       []byte(credential.ClusterID),
		accessSecretStateKey:     []byte(credential.State),
		accessSecretRevisionKey:  []byte(strconv.FormatUint(credential.AccessRevision, 10)),
		accessSecretIdentityKey:  []byte(strconv.FormatUint(credential.IdentityRevision, 10)),
		accessSecretLifecycleKey: []byte(strconv.FormatUint(credential.LifecycleGeneration, 10)),
		accessSecretCAKeyHashKey: []byte(credential.AgentCAKeyHash),
	}
	if credential.State == AccessCredentialStateCurrent {
		data[accessSecretAPIHostKey] = []byte(credential.APIHost)
		data[accessSecretAPIPortKey] = []byte(strconv.FormatUint(uint64(credential.APIPort), 10))
		data[accessSecretTLSServerNameKey] = []byte(credential.TLSServerName)
		data[accessSecretCABundleKey] = append([]byte(nil), credential.CABundlePEM...)
		data[accessSecretBearerTokenKey] = []byte(credential.BearerToken)
		data[accessSecretExpiresAtKey] = []byte(credential.ExpiresAt.Format(time.RFC3339Nano))
		data[accessSecretAudienceKey] = []byte(credential.Audience)
	} else if reason != "" {
		data[accessSecretReasonKey] = []byte(reason)
	}
	return data
}

func decodeAccessCredentialSecret(secret *corev1.Secret) (AccessCredential, error) {
	if secret == nil {
		return AccessCredential{}, fmt.Errorf("%w: access credential Secret is nil", ErrRegistryInvariant)
	}
	schema, err := parseAccessCredentialRevision(secret.Data, secretSchemaVersionKey)
	if err != nil || schema != uint64(AccessCredentialSchemaVersion) {
		return AccessCredential{}, fmt.Errorf("%w: unsupported access credential schema", ErrRegistryInvariant)
	}
	revision, err := parseAccessCredentialRevision(secret.Data, accessSecretRevisionKey)
	if err != nil {
		return AccessCredential{}, err
	}
	identity, err := parseAccessCredentialRevision(secret.Data, accessSecretIdentityKey)
	if err != nil {
		return AccessCredential{}, err
	}
	lifecycle, err := parseAccessCredentialRevision(secret.Data, accessSecretLifecycleKey)
	if err != nil {
		return AccessCredential{}, err
	}
	credential := AccessCredential{
		SchemaVersion: uint32(schema), ClusterID: string(secret.Data[secretClusterIDKey]), ResourceVersion: secret.ResourceVersion,
		State: AccessCredentialState(secret.Data[accessSecretStateKey]), AccessRevision: revision,
		IdentityRevision: identity, LifecycleGeneration: lifecycle, AgentCAKeyHash: string(secret.Data[accessSecretCAKeyHashKey]),
	}
	if credential.ClusterID == "" || (credential.State == AccessCredentialStateCurrent && credential.AgentCAKeyHash == "") {
		return AccessCredential{}, fmt.Errorf("%w: access credential binding is incomplete", ErrRegistryInvariant)
	}
	if credential.State == AccessCredentialStateTombstone {
		return credential, nil
	}
	if credential.State != AccessCredentialStateCurrent {
		return AccessCredential{}, fmt.Errorf("%w: access credential state is invalid", ErrRegistryInvariant)
	}
	return decodeCurrentAccessCredentialPayload(secret.Data, credential)
}

func parseAccessCredentialRevision(data map[string][]byte, key string) (uint64, error) {
	value, err := strconv.ParseUint(string(data[key]), 10, 64)
	if err != nil || value == 0 || value > maxPersistedRevision {
		return 0, fmt.Errorf("%w: access credential %s is invalid", ErrRegistryInvariant, key)
	}
	return value, nil
}

func decodeCurrentAccessCredentialPayload(data map[string][]byte, credential AccessCredential) (AccessCredential, error) {
	port, err := strconv.ParseUint(string(data[accessSecretAPIPortKey]), 10, 32)
	if err != nil || port == 0 || port > 65535 {
		return AccessCredential{}, fmt.Errorf("%w: access credential API port is invalid", ErrRegistryInvariant)
	}
	expiresAt, err := time.Parse(time.RFC3339Nano, string(data[accessSecretExpiresAtKey]))
	if err != nil {
		return AccessCredential{}, fmt.Errorf("%w: access credential expiry is invalid", ErrRegistryInvariant)
	}
	credential.APIHost = string(data[accessSecretAPIHostKey])
	credential.APIPort = uint32(port)
	credential.TLSServerName = string(data[accessSecretTLSServerNameKey])
	credential.CABundlePEM = append([]byte(nil), data[accessSecretCABundleKey]...)
	credential.BearerToken = string(data[accessSecretBearerTokenKey])
	credential.ExpiresAt = expiresAt
	credential.Audience = string(data[accessSecretAudienceKey])
	if !validAPIAddress(credential.APIHost) || !validAPIAddress(credential.TLSServerName) || credential.BearerToken == "" || credential.Audience == "" || !validCertificateBundle(credential.CABundlePEM) {
		return AccessCredential{}, fmt.Errorf("%w: persisted access credential payload is invalid", ErrRegistryInvariant)
	}
	return credential, nil
}

func (s *KubernetesStore) ensureAccessCredentialLink(ctx context.Context, expected Registration, secretName string) (Registration, bool, error) {
	var updated *unstructured.Unstructured
	var initialized bool
	err := retry.RetryOnConflict(retry.DefaultBackoff, func() error {
		var attemptErr error
		updated, initialized, attemptErr = s.ensureAccessCredentialLinkAttempt(ctx, expected, secretName)
		return attemptErr
	})
	if err != nil {
		return Registration{}, false, err
	}
	registration, err := decodeRegistration(updated)
	if err != nil {
		return Registration{}, false, err
	}
	return registration, initialized, nil
}

func (s *KubernetesStore) ensureAccessCredentialLinkAttempt(ctx context.Context, expected Registration, secretName string) (*unstructured.Unstructured, bool, error) {
	current, err := s.registrations.Get(ctx, expected.ClusterID, metav1.GetOptions{})
	if err != nil {
		return nil, false, err
	}
	registration, err := decodeRegistration(current)
	if err != nil {
		return nil, false, err
	}
	if registration.IdentityRevision != expected.IdentityRevision || registration.LifecycleGeneration != expected.LifecycleGeneration || !allowsAgentCredentials(registration.Phase) {
		return nil, false, ErrStaleAgentLifecycle
	}
	if registration.AccessCredentialSecretName != "" && registration.AccessCredentialSecretName != secretName {
		return nil, false, ErrRegistryInvariant
	}
	if registration.AccessCredentialSecretName == secretName {
		journal := current.GetAnnotations()[accessInitializationAnnotation]
		if journal != "" && journal != secretName {
			return nil, false, ErrRegistryInvariant
		}
		return current, false, nil
	}
	typed, err := registrationResourceFromUnstructured(current)
	if err != nil {
		return nil, false, err
	}
	typed.Spec.AccessCredentialRef = &registrationLocalObjectRef{Name: secretName}
	if typed.Annotations == nil {
		typed.Annotations = make(map[string]string)
	}
	typed.Annotations[accessInitializationAnnotation] = secretName
	object, err := runtime.DefaultUnstructuredConverter.ToUnstructured(typed)
	if err != nil {
		return nil, false, err
	}
	updated, err := s.registrations.Update(ctx, &unstructured.Unstructured{Object: object}, metav1.UpdateOptions{})
	return updated, err == nil, err
}

func (s *KubernetesStore) finalizeAccessCredentialInitialization(ctx context.Context, principal AgentPrincipal, secretName string) error {
	registration, err := s.Get(ctx, principal.ClusterID)
	if err != nil {
		return err
	}
	if err := validateAccessPublisher(registration, principal, s.currentAccessCAKeyHash()); err != nil {
		return err
	}
	if _, err := s.secrets.Get(ctx, secretName, metav1.GetOptions{}); err != nil {
		return err
	}
	return s.clearAccessCredentialInitialization(ctx, registration, secretName)
}

func (s *KubernetesStore) clearAccessCredentialInitialization(ctx context.Context, expected Registration, secretName string) error {
	return retry.RetryOnConflict(retry.DefaultBackoff, func() error {
		current, err := s.registrations.Get(ctx, expected.ClusterID, metav1.GetOptions{})
		if err != nil {
			return err
		}
		registration, err := decodeRegistration(current)
		if err != nil {
			return err
		}
		if registration.IdentityRevision != expected.IdentityRevision || registration.LifecycleGeneration != expected.LifecycleGeneration {
			return ErrStaleAgentLifecycle
		}
		if registration.AccessCredentialSecretName != secretName {
			return ErrRegistryInvariant
		}
		journal := current.GetAnnotations()[accessInitializationAnnotation]
		if journal == "" {
			return nil
		}
		if journal != secretName {
			return ErrRegistryInvariant
		}
		updated := annotatedCopy(current, func(annotations map[string]string) map[string]string {
			delete(annotations, accessInitializationAnnotation)
			return annotations
		})
		_, err = s.registrations.Update(ctx, updated, metav1.UpdateOptions{})
		return err
	})
}

// accessRegistration is Get for the access credential reads: a missing
// registration is ErrClusterNotRegistered (the NotFound stays in the chain), so
// the service can tell it from a registered cluster without its credential yet.
func (s *KubernetesStore) accessRegistration(ctx context.Context, clusterID string) (Registration, error) {
	registration, err := s.Get(ctx, clusterID)
	if registrationObjectMissing(err, strings.TrimSpace(clusterID)) {
		return Registration{}, fmt.Errorf("%w: %w", ErrClusterNotRegistered, err)
	}
	return registration, err
}

// registrationObjectMissing reports a NotFound for the registration object
// itself: the API server names the object in the status details. A NotFound
// for the resource type — the registration CRD not served for a moment (an API
// server just restarted, the CRD being reinstalled) — names nothing and stays
// a plain error: Scout's access cache would otherwise retire the cluster and
// remember it as unregistered.
func registrationObjectMissing(err error, name string) bool {
	if !apierrors.IsNotFound(err) {
		return false
	}
	var apiStatus apierrors.APIStatus
	if !errors.As(err, &apiStatus) {
		return false
	}
	details := apiStatus.Status().Details
	return details != nil && details.Name == name
}

// GetAccessCredential reads one Secret and rechecks every durable trust fence.
func (s *KubernetesStore) GetAccessCredential(ctx context.Context, clusterID string) (AccessCredential, error) {
	registration, err := s.accessRegistration(ctx, clusterID)
	if err != nil {
		return AccessCredential{}, err
	}
	if registration.AccessCredentialSecretName == "" {
		return AccessCredential{}, apierrors.NewNotFound(corev1.Resource("secrets"), accessCredentialSecretPrefix+clusterID)
	}
	secret, err := s.secrets.Get(ctx, registration.AccessCredentialSecretName, metav1.GetOptions{})
	if err != nil {
		return AccessCredential{}, err
	}
	credential, err := decodeAccessCredentialSecret(secret)
	if err != nil {
		return AccessCredential{}, err
	}
	registration, err = s.accessRegistration(ctx, clusterID)
	if err != nil {
		return AccessCredential{}, err
	}
	return s.validateReadableAccessCredential(registration, secret, credential)
}

func (s *KubernetesStore) validateReadableAccessCredential(registration Registration, secret *corev1.Secret, credential AccessCredential) (AccessCredential, error) {
	if !accessCredentialOwnerMatches(secret, registration) {
		return AccessCredential{}, ErrAccessRegistrationReplaced
	}
	if credential.ClusterID != registration.ClusterID || registration.AccessCredentialSecretName != accessCredentialSecretPrefix+registration.ClusterID {
		return AccessCredential{}, ErrRegistryInvariant
	}
	credential.RouteHost = registration.RouteHost
	if credential.IdentityRevision != registration.IdentityRevision || credential.LifecycleGeneration != registration.LifecycleGeneration {
		return AccessCredential{}, ErrAccessCredentialStale
	}
	currentCA := s.currentAccessCAKeyHash()
	if credential.State == AccessCredentialStateTombstone {
		if currentCA != "" && credential.AgentCAKeyHash != currentCA {
			return AccessCredential{}, ErrAgentCAKeyChanged
		}
		return credential, nil
	}
	if !allowsAgentCredentials(registration.Phase) {
		return AccessCredential{}, ErrAccessCredentialStale
	}
	if currentCA == "" || credential.AgentCAKeyHash != currentCA {
		return AccessCredential{}, ErrAgentCAKeyChanged
	}
	if !credential.ExpiresAt.After(s.now()) {
		// Still a stale read for every check; the cause tells readers it
		// will not come back on its own (accessCredentialRegistryStatusError).
		return AccessCredential{}, fmt.Errorf("%w: %w", ErrAccessCredentialStale, ErrAccessCredentialExpired)
	}
	return credential, nil
}

func (s *KubernetesStore) SnapshotAccessCredential(ctx context.Context, clusterID string) (AccessCredentialSnapshot, error) {
	registration, err := s.accessRegistration(ctx, clusterID)
	if err != nil {
		return AccessCredentialSnapshot{}, err
	}
	list, err := s.secrets.List(ctx, metav1.ListOptions{FieldSelector: "metadata.name=" + accessCredentialSecretPrefix + clusterID, Limit: 1})
	if err != nil {
		return AccessCredentialSnapshot{}, err
	}
	snapshot := AccessCredentialSnapshot{ResourceVersion: list.ResourceVersion}
	var secret *corev1.Secret
	for i := range list.Items {
		if list.Items[i].Name != accessCredentialSecretPrefix+clusterID {
			continue
		}
		secret = &list.Items[i]
		credential, decodeErr := decodeAccessCredentialSecret(secret)
		if decodeErr != nil {
			return AccessCredentialSnapshot{}, decodeErr
		}
		snapshot.Credential = credential
		snapshot.Present = true
		break
	}
	registration, err = s.accessRegistration(ctx, clusterID)
	if err != nil {
		return AccessCredentialSnapshot{}, err
	}
	snapshot.RegistrationUID = registration.UID
	if snapshot.Present {
		snapshot.Credential, err = s.validateReadableAccessCredential(registration, secret, snapshot.Credential)
		if err != nil {
			return snapshot, err
		}
	} else {
		snapshot.Credential = AccessCredential{
			SchemaVersion: AccessCredentialSchemaVersion, ClusterID: registration.ClusterID,
			ResourceVersion: snapshot.ResourceVersion,
			State:           AccessCredentialStateTombstone, IdentityRevision: registration.IdentityRevision,
			LifecycleGeneration: registration.LifecycleGeneration, RouteHost: registration.RouteHost,
		}
	}
	return snapshot, nil
}

func (s *KubernetesStore) WatchAccessCredential(ctx context.Context, clusterID, resourceVersion string) (watch.Interface, error) {
	if _, err := s.Get(ctx, clusterID); err != nil {
		return nil, err
	}
	return s.secrets.Watch(ctx, metav1.ListOptions{
		FieldSelector:   "metadata.name=" + accessCredentialSecretPrefix + clusterID,
		ResourceVersion: resourceVersion, AllowWatchBookmarks: true,
	})
}

// WatchAccessCredentialRegistration independently observes authoritative
// registration lifetime so Secret deletion is never mistaken for membership
// deletion. Its resource version is intentionally separate from the Secret RV.
//
// The watch starts at the revision of a LIST, not of the object: an object's
// resourceVersion is the revision of its last change, and for a registration
// left unchanged longer than the API server's watch window a watch from there is
// refused at once with 410 Gone, again and again.
func (s *KubernetesStore) WatchAccessCredentialRegistration(ctx context.Context, clusterID, expectedUID string) (watch.Interface, error) {
	selector := "metadata.name=" + clusterID
	list, err := s.registrations.List(ctx, metav1.ListOptions{FieldSelector: selector})
	if err != nil {
		return nil, err
	}
	var resource *unstructured.Unstructured
	for i := range list.Items {
		if list.Items[i].GetName() == clusterID {
			resource = &list.Items[i]
			break
		}
	}
	if resource == nil || expectedUID == "" || string(resource.GetUID()) != expectedUID {
		return nil, apierrors.NewNotFound(RegistrationGVR.GroupResource(), clusterID)
	}
	return s.registrations.Watch(ctx, metav1.ListOptions{
		FieldSelector: selector, ResourceVersion: list.GetResourceVersion(), AllowWatchBookmarks: true,
	})
}

func (s *KubernetesStore) DecodeAccessCredential(ctx context.Context, object runtime.Object, _ watch.EventType, expectedRegistrationUID string) (AccessCredential, error) {
	secret, ok := object.(*corev1.Secret)
	if !ok {
		return AccessCredential{}, fmt.Errorf("%w: access watch object has type %T", ErrRegistryInvariant, object)
	}
	credential, err := decodeAccessCredentialSecret(secret)
	if err != nil {
		return AccessCredential{}, err
	}
	registration, err := s.Get(ctx, credential.ClusterID)
	if err != nil {
		return AccessCredential{}, err
	}
	if expectedRegistrationUID == "" || registration.UID != expectedRegistrationUID {
		return AccessCredential{}, ErrAccessRegistrationReplaced
	}
	return s.validateReadableAccessCredential(registration, secret, credential)
}

func accessCredentialOwnerMatches(secret *corev1.Secret, registration Registration) bool {
	if secret == nil {
		return false
	}
	owner := metav1.GetControllerOf(secret)
	return owner != nil && owner.APIVersion == APIVersion && owner.Kind == Kind && owner.Name == registration.ClusterID && string(owner.UID) == registration.UID
}
