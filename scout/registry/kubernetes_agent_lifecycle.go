// kubernetes_agent_lifecycle.go owns durable registration trust epochs and
// linearizable per-cluster access revocation.
package registry

import (
	"context"
	"fmt"
	"strings"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/util/retry"
)

// RevokeAgentAccess idempotently advances the registration trust epoch and
// makes all credentials from earlier lifecycle generations invalid.
func (s *KubernetesStore) RevokeAgentAccess(ctx context.Context, clusterID string) (Registration, error) {
	if clusterID == "" || clusterID != strings.TrimSpace(clusterID) {
		return Registration{}, fmt.Errorf("%w: canonical cluster_id is required", ErrInvalidRegistrationInput)
	}

	var updated *unstructured.Unstructured
	var expectedGeneration uint64
	err := retry.RetryOnConflict(retry.DefaultBackoff, func() error {
		current, getErr := s.registrations.Get(ctx, clusterID, metav1.GetOptions{})
		if getErr != nil {
			return getErr
		}
		registration, decodeErr := decodeRegistration(current)
		if decodeErr != nil {
			return decodeErr
		}
		if current.GetAnnotations()[recoverySupersededClaimKey] != "" {
			if finalizeErr := s.finalizeRecovery(ctx, current, registration.CredentialSecretName); finalizeErr != nil {
				return finalizeErr
			}
			return apierrors.NewConflict(RegistrationGVR.GroupResource(), clusterID, fmt.Errorf("in-progress recovery was finalized before revoke"))
		}
		if registration.Phase == RegistrationPhaseRevoked {
			updated = current
			expectedGeneration = registration.LifecycleGeneration
			return nil
		}
		if registration.LifecycleGeneration >= maxPersistedRevision {
			return fmt.Errorf("%w: registration lifecycle generation is exhausted", ErrRegistryInvariant)
		}
		typed, decodeErr := registrationResourceFromUnstructured(current)
		if decodeErr != nil {
			return decodeErr
		}
		expectedGeneration = registration.LifecycleGeneration + 1
		typed.Status.Phase = string(RegistrationPhaseRevoked)
		typed.Status.ObservedGeneration = typed.Generation
		typed.Status.LifecycleGeneration = int64(expectedGeneration)
		object, convertErr := runtime.DefaultUnstructuredConverter.ToUnstructured(typed)
		if convertErr != nil {
			return convertErr
		}
		updated, getErr = s.registrations.UpdateStatus(ctx, &unstructured.Unstructured{Object: object}, metav1.UpdateOptions{})
		return getErr
	})
	if err != nil {
		reconciled, reconcileErr := s.reconcileLifecycleStatus(ctx, clusterID, RegistrationPhaseRevoked, expectedGeneration)
		if reconcileErr == nil {
			if invalidateErr := s.InvalidateAccessCredential(ctx, reconciled, "registration-revoked"); invalidateErr != nil {
				return Registration{}, fmt.Errorf("invalidate reconciled revoked access credential: %w", invalidateErr)
			}
			return reconciled, nil
		}
		return Registration{}, fmt.Errorf("revoke agent access for %s: update failed (%v), reconciliation failed: %w", clusterID, err, reconcileErr)
	}
	registration, err := decodeRegistration(updated)
	if err != nil {
		return Registration{}, err
	}
	if err := s.InvalidateAccessCredential(ctx, registration, "registration-revoked"); err != nil {
		return Registration{}, fmt.Errorf("invalidate revoked access credential: %w", err)
	}
	return registration, nil
}

func (s *KubernetesStore) reconcileLifecycleStatus(ctx context.Context, clusterID string, phase RegistrationPhase, generation uint64) (Registration, error) {
	if generation == 0 {
		return Registration{}, ErrStaleAgentLifecycle
	}
	reconcileCtx, cancel, err := s.newRecoveryReconcileContext(ctx)
	if err != nil {
		return Registration{}, err
	}
	defer cancel()
	current, err := s.registrations.Get(reconcileCtx, clusterID, metav1.GetOptions{})
	if err != nil {
		return Registration{}, err
	}
	registration, err := decodeRegistration(current)
	if err != nil {
		return Registration{}, err
	}
	if registration.Phase != phase || registration.LifecycleGeneration != generation {
		return Registration{}, ErrStaleAgentLifecycle
	}
	return registration, nil
}
