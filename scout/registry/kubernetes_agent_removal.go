// kubernetes_agent_removal.go removes a revoked agent registration for good
// (the admin "Remove" action). Only a REVOKED registration can go,
// and removal is final for that installation: before the registration is
// deleted its installation claim is detached from garbage collection and
// marked removed for ever (kubernetes_installation_tombstones.go), so the
// still-running agent cannot enroll again with any token — a standard token
// that already lists it would otherwise mint a fresh registration. A
// reinstall gets a new installation ID and is unaffected. The access and
// agent-credential Secrets carry ownerReferences to the registration and are
// garbage-collected; recovery tokens bound to the cluster are deleted here,
// best effort, because nothing could use them any more.
package registry

import (
	"context"
	"errors"
	"fmt"
	"strings"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

var (
	// ErrRegistrationNotRevoked means removal was asked for a registration
	// that still has (or may regain) access; revoke it first.
	ErrRegistrationNotRevoked = errors.New("agent registration is not revoked")
	// ErrRegistrationChanged means the registration changed between the phase
	// check and the delete (a recovery started); nothing was removed.
	ErrRegistrationChanged = errors.New("agent registration changed during removal")
	// ErrInstallationRemoved means the installation belonged to a removed
	// registration; only a reinstall (a new installation ID) may enroll.
	ErrInstallationRemoved = errors.New("this agent installation was removed; reinstall the agent")
	// ErrRemovalCleanupIncomplete means the registration is gone but some
	// recovery tokens bound to it are still stored; the periodic token cleanup
	// deletes them (they cannot authorize anything meanwhile).
	ErrRemovalCleanupIncomplete = errors.New("agent registration removed; recovery token cleanup is incomplete")
	// ErrRemovalMarkUnconfirmed means the registration is gone but the
	// removed-installation mark could not be asserted once more after the
	// delete. The mark set before the delete normally still holds; the gateway
	// logs this at error level with the claim name so an operator can check it.
	ErrRemovalMarkUnconfirmed = errors.New("agent registration removed; the removed-installation mark was not re-confirmed")
)

// RegistrationRemover is the removal seam; separate so existing
// AgentLifecycleStore fakes stay unchanged.
type RegistrationRemover interface {
	RemoveRevokedRegistration(context.Context, string) error
}

// RemoveRevokedRegistration deletes a REVOKED registration with UID and
// resourceVersion preconditions, so a concurrent recovery (which returns it
// to PENDING) wins instead of being deleted underneath. The installation is
// marked removed first and the mark is never undone. A returned
// ErrRemovalCleanupIncomplete or ErrRemovalMarkUnconfirmed still means the
// registration is gone.
func (s *KubernetesStore) RemoveRevokedRegistration(ctx context.Context, clusterID string) error {
	if clusterID == "" || clusterID != strings.TrimSpace(clusterID) {
		return fmt.Errorf("%w: canonical cluster_id is required", ErrInvalidRegistrationInput)
	}
	current, err := s.registrations.Get(ctx, clusterID, metav1.GetOptions{})
	if err != nil {
		return err
	}
	registration, err := decodeRegistration(current)
	if err != nil {
		return err
	}
	// A recovery that replaced the claim but never finalized (its agent went
	// away): the old claim would go with the registration unmarked. Finish it
	// the way RevokeAgentAccess does; the registration is then PENDING, and
	// the phase check below says "revoke first" — revoke, then remove.
	if current.GetAnnotations()[recoverySupersededClaimKey] != "" {
		if err := s.finalizeRecovery(ctx, current, registration.CredentialSecretName); err != nil {
			return fmt.Errorf("finish the interrupted recovery of %s: %w", clusterID, err)
		}
		if current, err = s.registrations.Get(ctx, clusterID, metav1.GetOptions{}); err != nil {
			return err
		}
		if registration, err = decodeRegistration(current); err != nil {
			return err
		}
	}
	if registration.Phase != RegistrationPhaseRevoked {
		return fmt.Errorf("%w: phase is %s; revoke agent access first", ErrRegistrationNotRevoked, registration.Phase)
	}
	if err := s.markInstallationRemoved(ctx, registration); err != nil {
		return fmt.Errorf("mark installation of %s removed: %w", clusterID, err)
	}
	// From here the mark stays whatever happens: if the delete does not go
	// through, the registration is alive and the mark is inert; if it did go
	// through but the answer was lost (or a concurrent Remove won), undoing
	// the mark is exactly how a removed installation would come back.
	uid, resourceVersion := current.GetUID(), current.GetResourceVersion()
	err = s.registrations.Delete(ctx, clusterID, metav1.DeleteOptions{
		Preconditions: &metav1.Preconditions{UID: &uid, ResourceVersion: &resourceVersion},
	})
	if apierrors.IsConflict(err) {
		return fmt.Errorf("%w: %v", ErrRegistrationChanged, err)
	}
	if err != nil {
		return err
	}
	if err := s.reassertInstallationRemoved(ctx, registration); err != nil {
		return fmt.Errorf("%w (claim %s): %v", ErrRemovalMarkUnconfirmed, registration.CredentialSecretName, err)
	}
	if err := s.deleteRecoveryTokensFor(ctx, clusterID); err != nil {
		return fmt.Errorf("%w: %v", ErrRemovalCleanupIncomplete, err)
	}
	return nil
}

// deleteRecoveryTokensFor walks the token Secrets in bounded pages and drops
// the recovery tokens bound to clusterID. Undecodable entries are left to the
// periodic cleanup, which already handles them.
func (s *KubernetesStore) deleteRecoveryTokensFor(ctx context.Context, clusterID string) error {
	continueToken := ""
	for {
		list, err := s.secrets.List(ctx, metav1.ListOptions{
			LabelSelector: enrollmentTokenLabel + "=true", Limit: 100, Continue: continueToken,
		})
		if err != nil {
			return fmt.Errorf("list recovery tokens of removed registration: %w", err)
		}
		for index := range list.Items {
			secret := &list.Items[index]
			if string(secret.Data[tokenRecoveryClusterIDKey]) != clusterID {
				continue
			}
			err := s.secrets.Delete(ctx, secret.Name, metav1.DeleteOptions{
				Preconditions: &metav1.Preconditions{UID: &secret.UID},
			})
			if err != nil && !apierrors.IsNotFound(err) {
				return fmt.Errorf("delete recovery token of removed registration: %w", err)
			}
		}
		if list.Continue == "" {
			return nil
		}
		continueToken = list.Continue
	}
}

var _ RegistrationRemover = (*KubernetesStore)(nil)
