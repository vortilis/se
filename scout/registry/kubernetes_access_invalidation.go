// kubernetes_access_invalidation.go converges rotating access Secrets to the
// durable registration and current agent-CA trust fences.
package registry

import (
	"context"
	"errors"
	"fmt"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/util/retry"
)

const maxAccessReconciliationErrorSamples = 16

type accessReconciliationErrors struct {
	total   int
	samples []error
}

func (e *accessReconciliationErrors) add(err error) {
	if err == nil {
		return
	}
	e.total++
	if len(e.samples) < maxAccessReconciliationErrorSamples {
		e.samples = append(e.samples, err)
	}
}

func (e *accessReconciliationErrors) err() error {
	if e.total == 0 {
		return nil
	}
	return fmt.Errorf("access credential reconciliation failed for %d item(s); showing %d: %w", e.total, len(e.samples), errors.Join(e.samples...))
}

// InvalidateAccessCredential publishes a durable tombstone for the supplied
// current registration. It is retry-safe and always clears the secret payload.
func (s *KubernetesStore) InvalidateAccessCredential(ctx context.Context, registration Registration, reason string) error {
	if registration.ClusterID == "" || registration.IdentityRevision == 0 || registration.LifecycleGeneration == 0 {
		return ErrRegistryInvariant
	}
	secretName := registration.AccessCredentialSecretName
	if secretName == "" {
		return nil
	}
	if secretName != accessCredentialSecretPrefix+registration.ClusterID {
		return ErrRegistryInvariant
	}
	if err := retry.RetryOnConflict(retry.DefaultBackoff, func() error {
		return s.invalidateAccessCredentialAttempt(ctx, registration, secretName, reason)
	}); err != nil {
		return err
	}
	return s.clearAccessCredentialInitialization(ctx, registration, secretName)
}

func (s *KubernetesStore) invalidateAccessCredentialAttempt(ctx context.Context, expected Registration, secretName, reason string) error {
	resource, err := s.registrations.Get(ctx, expected.ClusterID, metav1.GetOptions{})
	if err != nil {
		return err
	}
	current, err := decodeRegistration(resource)
	if err != nil {
		return err
	}
	if current.IdentityRevision != expected.IdentityRevision || current.LifecycleGeneration != expected.LifecycleGeneration || current.AccessCredentialSecretName != secretName {
		return ErrStaleAgentLifecycle
	}
	secret, err := s.secrets.Get(ctx, secretName, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		if resource.GetAnnotations()[accessInitializationAnnotation] == secretName {
			return s.createAccessCredentialTombstoneAtRevision(ctx, resource, current, secretName, reason, 2)
		}
		return nil
	}
	if err != nil {
		return err
	}
	return s.updateAccessCredentialTombstone(ctx, resource, current, secret, reason)
}

func (s *KubernetesStore) createAccessCredentialTombstoneAtRevision(ctx context.Context, resource *unstructured.Unstructured, registration Registration, secretName, reason string, revision uint64) error {
	credential := AccessCredential{
		SchemaVersion: AccessCredentialSchemaVersion, ClusterID: registration.ClusterID,
		State: AccessCredentialStateTombstone, AccessRevision: revision,
		IdentityRevision: registration.IdentityRevision, LifecycleGeneration: registration.LifecycleGeneration,
		AgentCAKeyHash: s.currentAccessCAKeyHash(),
	}
	_, err := s.secrets.Create(ctx, accessCredentialSecretWithReason(s.namespace, registrationOwnerReference(resource), credential, reason), metav1.CreateOptions{})
	if apierrors.IsAlreadyExists(err) {
		return apierrors.NewConflict(corev1.Resource("secrets"), secretName, err)
	}
	return err
}

func (s *KubernetesStore) updateAccessCredentialTombstone(ctx context.Context, resource *unstructured.Unstructured, registration Registration, secret *corev1.Secret, reason string) error {
	if !accessCredentialOwnerMatches(secret, registration) {
		return ErrAccessRegistrationReplaced
	}
	persisted, err := decodeAccessCredentialSecret(secret)
	if err != nil {
		return err
	}
	if persisted.ClusterID != registration.ClusterID || persisted.IdentityRevision > registration.IdentityRevision || persisted.LifecycleGeneration > registration.LifecycleGeneration {
		return ErrRegistryInvariant
	}
	currentCA := s.currentAccessCAKeyHash()
	if persisted.State == AccessCredentialStateTombstone && persisted.IdentityRevision == registration.IdentityRevision && persisted.LifecycleGeneration == registration.LifecycleGeneration && (currentCA == "" || persisted.AgentCAKeyHash == currentCA) {
		return nil
	}
	if persisted.AccessRevision >= maxPersistedRevision {
		return fmt.Errorf("%w: access revision is exhausted", ErrRegistryInvariant)
	}
	if currentCA == "" {
		currentCA = persisted.AgentCAKeyHash
	}
	tombstone := AccessCredential{
		SchemaVersion: AccessCredentialSchemaVersion, ClusterID: registration.ClusterID,
		State: AccessCredentialStateTombstone, AccessRevision: persisted.AccessRevision + 1,
		IdentityRevision: registration.IdentityRevision, LifecycleGeneration: registration.LifecycleGeneration,
		AgentCAKeyHash: currentCA,
	}
	updated := secret.DeepCopy()
	updated.OwnerReferences = []metav1.OwnerReference{registrationOwnerReference(resource)}
	updated.Data = encodeAccessCredentialData(tombstone, reason)
	_, err = s.secrets.Update(ctx, updated, metav1.UpdateOptions{})
	return err
}

func accessCredentialSecretWithReason(namespace string, owner metav1.OwnerReference, credential AccessCredential, reason string) *corev1.Secret {
	secret := accessCredentialSecret(namespace, owner, credential)
	secret.Data = encodeAccessCredentialData(credential, reason)
	return secret
}

// ReconcileAccessCredentials scans bounded registration pages and repairs any
// linked access Secret that crossed an identity, lifecycle, phase, or CA fence.
func (s *KubernetesStore) ReconcileAccessCredentials(ctx context.Context, pageSize int64) error {
	if pageSize <= 0 || pageSize > 1000 {
		return fmt.Errorf("access reconciliation page size must be between 1 and 1000")
	}
	var continueToken string
	var reconciliationErrors accessReconciliationErrors
	for {
		page, err := s.registrations.List(ctx, metav1.ListOptions{Limit: pageSize, Continue: continueToken})
		if err != nil {
			reconciliationErrors.add(fmt.Errorf("list remote cluster registrations: %w", err))
			return reconciliationErrors.err()
		}
		for i := range page.Items {
			registration, decodeErr := decodeRegistration(&page.Items[i])
			if decodeErr != nil {
				reconciliationErrors.add(fmt.Errorf("decode access registration %q: %w", page.Items[i].GetName(), decodeErr))
				continue
			}
			if err := s.reconcileAccessCredential(ctx, registration); err != nil {
				reconciliationErrors.add(fmt.Errorf("reconcile access credential for %s: %w", registration.ClusterID, err))
			}
		}
		if page.GetContinue() == "" {
			return reconciliationErrors.err()
		}
		continueToken = page.GetContinue()
	}
}

func (s *KubernetesStore) reconcileAccessCredential(ctx context.Context, registration Registration) error {
	var reconciled Registration
	var clearInitialization bool
	err := retry.RetryOnConflict(retry.DefaultBackoff, func() error {
		current, shouldClear, attemptErr := s.reconcileAccessCredentialAttempt(ctx, registration.ClusterID)
		if attemptErr == nil {
			reconciled = current
			clearInitialization = shouldClear
		}
		return attemptErr
	})
	if err != nil || !clearInitialization || reconciled.AccessCredentialSecretName == "" || reconciled.accessCredentialInitialization == "" {
		return err
	}
	return s.clearAccessCredentialInitialization(ctx, reconciled, reconciled.AccessCredentialSecretName)
}

func (s *KubernetesStore) reconcileAccessCredentialAttempt(ctx context.Context, clusterID string) (Registration, bool, error) {
	resource, registration, secret, credential, err := s.readAccessCredentialForReconciliation(ctx, clusterID)
	if apierrors.IsNotFound(err) {
		created, createErr := s.reconcileMissingAccessCredential(ctx, resource, registration)
		return registration, created, createErr
	}
	if err != nil || secret == nil {
		return registration, false, err
	}
	if _, invalidate := accessCredentialInvalidationReason(registration, credential, s.currentAccessCAKeyHash()); !invalidate {
		return registration, true, nil
	}
	if s.beforeAccessReconcileUpdate != nil {
		if err := s.beforeAccessReconcileUpdate(); err != nil {
			return Registration{}, false, err
		}
	}
	return s.reconcileLatestAccessCredential(ctx, clusterID)
}

func (s *KubernetesStore) reconcileLatestAccessCredential(ctx context.Context, clusterID string) (Registration, bool, error) {
	resource, registration, secret, credential, err := s.readAccessCredentialForReconciliation(ctx, clusterID)
	if apierrors.IsNotFound(err) {
		created, createErr := s.reconcileMissingAccessCredential(ctx, resource, registration)
		return registration, created, createErr
	}
	if err != nil || secret == nil {
		return registration, false, err
	}
	reason, invalidate := accessCredentialInvalidationReason(registration, credential, s.currentAccessCAKeyHash())
	if !invalidate {
		return registration, true, nil
	}
	if s.beforeAccessReconcileCAS != nil {
		if err := s.beforeAccessReconcileCAS(); err != nil {
			return Registration{}, false, err
		}
	}
	return registration, true, s.updateAccessCredentialTombstone(ctx, resource, registration, secret, reason)
}

func (s *KubernetesStore) readAccessCredentialForReconciliation(ctx context.Context, clusterID string) (*unstructured.Unstructured, Registration, *corev1.Secret, AccessCredential, error) {
	resource, err := s.registrations.Get(ctx, clusterID, metav1.GetOptions{})
	if err != nil {
		return nil, Registration{}, nil, AccessCredential{}, err
	}
	registration, err := decodeRegistration(resource)
	if err != nil || registration.AccessCredentialSecretName == "" {
		return resource, registration, nil, AccessCredential{}, err
	}
	secret, err := s.secrets.Get(ctx, registration.AccessCredentialSecretName, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return resource, registration, nil, AccessCredential{}, err
	}
	if err != nil {
		return resource, registration, nil, AccessCredential{}, err
	}
	credential, err := decodeAccessCredentialSecret(secret)
	return resource, registration, secret, credential, err
}

func (s *KubernetesStore) reconcileMissingAccessCredential(ctx context.Context, resource *unstructured.Unstructured, registration Registration) (bool, error) {
	secretName := registration.AccessCredentialSecretName
	if resource.GetAnnotations()[accessInitializationAnnotation] != secretName {
		return false, nil
	}
	reason := ""
	if registration.Phase == RegistrationPhaseRevoked {
		reason = "registration-revoked"
	} else if !allowsAgentCredentials(registration.Phase) {
		reason = "registration-not-usable"
	}
	if reason == "" {
		return false, nil
	}
	if err := s.createAccessCredentialTombstoneAtRevision(ctx, resource, registration, secretName, reason, 2); err != nil {
		return false, err
	}
	return true, nil
}

func accessCredentialInvalidationReason(registration Registration, credential AccessCredential, currentCA string) (string, bool) {
	validEpoch := credential.IdentityRevision == registration.IdentityRevision && credential.LifecycleGeneration == registration.LifecycleGeneration
	validCA := currentCA == "" || credential.AgentCAKeyHash == currentCA
	if allowsAgentCredentials(registration.Phase) && validEpoch && validCA {
		return "", false
	}
	if registration.Phase == RegistrationPhaseRevoked {
		return "registration-revoked", true
	}
	if !allowsAgentCredentials(registration.Phase) {
		return "registration-not-usable", true
	}
	if !validCA {
		return "agent-ca-key-changed", true
	}
	return "trust-epoch-changed", true
}
