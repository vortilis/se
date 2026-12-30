// kubernetes_installation_tombstones.go keeps a removed agent installation
// from ever enrolling again: the mark is permanent. Remove turns the registration's installation claim
// `rci-<hash>` into a tombstone: no ownerReference (so garbage collection
// keeps it) and the installation-removed label. Bootstrap refuses a
// tombstoned hash before a token slot is spent, whatever token it presents;
// the only way back is a reinstall, which has a new installation ID. One
// small Secret per removal is the whole cost.
//
// A mark only counts while its registration is gone, so a mark that lands on
// a live claim (a removal interrupted after marking, or one that lost to a
// recovery) never blocks that registration and needs no undoing. Nothing
// ever removes a mark or gives a marked claim an owner again: any path that
// did so would let a removed installation come back.
package registry

import (
	"context"
	"fmt"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/util/retry"
	"k8s.io/utils/ptr"
)

const (
	installationRemovedLabel        = "agents.vortilis.com/installation-removed"
	installationRemovedAtAnnotation = "agents.vortilis.com/removed-at"
	// tombstoneReassertTimeout bounds re-marking after a delete; it runs
	// detached from the caller, whose RPC may already be cancelled.
	tombstoneReassertTimeout = 10 * time.Second
)

func claimMarkedRemoved(claim *corev1.Secret) bool {
	return claim != nil && claim.Labels[installationRemovedLabel] == "true"
}

// markInstallationRemoved detaches the registration's claim from garbage
// collection and marks it removed. Claim data is immutable, its metadata is
// not. A claim that is already gone is recreated as a bare tombstone, so the
// installation is blocked either way. Idempotent.
func (s *KubernetesStore) markInstallationRemoved(ctx context.Context, registration Registration) error {
	retriable := func(err error) bool { return apierrors.IsConflict(err) || apierrors.IsAlreadyExists(err) }
	return retry.OnError(retry.DefaultBackoff, retriable, func() error {
		claim, err := s.secrets.Get(ctx, registration.CredentialSecretName, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			if err := s.claimStillMeant(ctx, registration); err != nil {
				return err
			}
			_, err = s.secrets.Create(ctx, s.removedClaim(registration), metav1.CreateOptions{})
			return err
		}
		if err != nil {
			return err
		}
		if err := verifyClaimOfRegistration(claim, registration); err != nil {
			return err
		}
		if claimMarkedRemoved(claim) && len(claim.OwnerReferences) == 0 {
			return nil
		}
		updated := claim.DeepCopy()
		updated.OwnerReferences = nil
		if updated.Labels == nil {
			updated.Labels = make(map[string]string, 1)
		}
		updated.Labels[installationRemovedLabel] = "true"
		if updated.Annotations == nil {
			updated.Annotations = make(map[string]string, 1)
		}
		if updated.Annotations[installationRemovedAtAnnotation] == "" {
			updated.Annotations[installationRemovedAtAnnotation] = s.now().UTC().Format(time.RFC3339)
		}
		_, err = s.secrets.Update(ctx, updated, metav1.UpdateOptions{})
		return err
	})
}

// reassertInstallationRemoved re-marks after the delete went through. Nothing
// should have given the marked claim an owner meanwhile; if something did, the
// deleted registration's garbage collection would take the tombstone with it.
func (s *KubernetesStore) reassertInstallationRemoved(ctx context.Context, registration Registration) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), tombstoneReassertTimeout)
	defer cancel()
	return s.markInstallationRemoved(ctx, registration)
}

// claimStillMeant guards the bare tombstone for a missing claim: a recovery
// that finished between Remove's read and its mark has deleted the
// superseded claim and moved the registration to another one. Marking the
// superseded installation then would block it for ever although nothing was
// removed; the caller gets ErrRegistrationChanged instead.
// A registration that is gone (a concurrent Remove, or the re-assert after
// our own delete) or still the same and still pointing here is marked.
func (s *KubernetesStore) claimStillMeant(ctx context.Context, registration Registration) error {
	current, err := s.registrations.Get(ctx, registration.ClusterID, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	live, err := decodeRegistration(current)
	if err != nil {
		return err
	}
	if live.UID != registration.UID || live.CredentialSecretName != registration.CredentialSecretName {
		return fmt.Errorf("%w: %s moved to another installation claim", ErrRegistrationChanged, registration.ClusterID)
	}
	return nil
}

func (s *KubernetesStore) removedClaim(registration Registration) *corev1.Secret {
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      registration.CredentialSecretName,
			Namespace: s.namespace,
			Labels: map[string]string{
				installationHashLabel:    registration.Identity.InstallationIDHash,
				managedByLabel:           managedByValue,
				installationRemovedLabel: "true",
			},
			Annotations: map[string]string{installationRemovedAtAnnotation: s.now().UTC().Format(time.RFC3339)},
		},
		Immutable: ptr.To(true),
		Type:      corev1.SecretTypeOpaque,
		Data: map[string][]byte{
			secretSchemaVersionKey:    []byte("1"),
			secretClusterIDKey:        []byte(registration.ClusterID),
			secretRouteHostKey:        []byte(registration.RouteHost),
			secretInstallationHashKey: []byte(registration.Identity.InstallationIDHash),
			secretFingerprintKey:      []byte(registration.Identity.ClusterFingerprint),
		},
	}
}

// verifyClaimOfRegistration refuses to tombstone a claim that is not the
// registration's own: different identity, or owned by another object.
func verifyClaimOfRegistration(claim *corev1.Secret, registration Registration) error {
	clusterID, _, hash, fingerprint, err := claimIdentity(claim)
	if err != nil {
		return err
	}
	if clusterID != registration.ClusterID || hash != registration.Identity.InstallationIDHash || fingerprint != registration.Identity.ClusterFingerprint {
		return fmt.Errorf("%w: installation claim does not match registration %s", ErrRegistryInvariant, registration.ClusterID)
	}
	owners := claim.OwnerReferences
	if len(owners) > 1 || (len(owners) == 1 && string(owners[0].UID) != registration.UID) {
		return fmt.Errorf("%w: installation claim of %s has a foreign owner", ErrRegistryInvariant, registration.ClusterID)
	}
	return nil
}

// checkInstallationNotRemoved fails closed with ErrInstallationRemoved for an
// installation whose registration was removed. Bootstrap calls it after the
// token is verified, so only a token holder learns the answer.
func (s *KubernetesStore) checkInstallationNotRemoved(ctx context.Context, hash string) error {
	claim, err := s.secrets.Get(ctx, claimSecretPrefix+hash, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("get installation claim: %w", err)
	}
	return s.claimNotRemoved(ctx, claim)
}

func (s *KubernetesStore) claimNotRemoved(ctx context.Context, claim *corev1.Secret) error {
	holds, err := s.tombstoneHolds(ctx, claim)
	if err != nil {
		return err
	}
	if holds {
		return ErrInstallationRemoved
	}
	return nil
}

// tombstoneHolds reports whether a marked claim guards a deleted
// registration. A registration that still references the claim makes the
// mark inert (the removal did not happen); a read error fails closed.
func (s *KubernetesStore) tombstoneHolds(ctx context.Context, claim *corev1.Secret) (bool, error) {
	if !claimMarkedRemoved(claim) {
		return false, nil
	}
	clusterID := string(claim.Data[secretClusterIDKey])
	if clusterID == "" {
		return true, nil
	}
	resource, err := s.registrations.Get(ctx, clusterID, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return true, nil
	}
	if err != nil {
		return false, fmt.Errorf("check removed installation %s: %w", claim.Name, err)
	}
	registration, err := decodeRegistration(resource)
	if err != nil {
		return false, err
	}
	return registration.CredentialSecretName != claim.Name, nil
}
