// kubernetes_agent_tunnel.go commits Pending to Active only after an exact
// current-epoch agent certificate bound to the route host has been admitted on
// the agent tunnel (package agenttunnel).
package registry

import (
	"context"
	"fmt"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/util/retry"
)

// ActivateAgentTunnel records the durable phase proof for one exact
// registration incarnation and trust epoch. Active is idempotent; every other
// phase or identity mismatch fails closed.
func (s *KubernetesStore) ActivateAgentTunnel(ctx context.Context, principal AgentPrincipal, registrationUID, routeHost string) (Registration, error) {
	if principal.ClusterID == "" || principal.IdentityRevision == 0 || principal.LifecycleGeneration == 0 || registrationUID == "" || routeHost == "" {
		return Registration{}, ErrInvalidAgentCertificate
	}
	var updated *unstructured.Unstructured
	err := retry.RetryOnConflict(retry.DefaultBackoff, func() error {
		current, getErr := s.registrations.Get(ctx, principal.ClusterID, metav1.GetOptions{})
		if getErr != nil {
			return getErr
		}
		registration, decodeErr := decodeRegistration(current)
		if decodeErr != nil {
			return decodeErr
		}
		if !agentTunnelProofMatches(registration, principal, registrationUID, routeHost) {
			return ErrInvalidAgentCertificate
		}
		if registration.Phase == RegistrationPhaseActive {
			updated = current
			return nil
		}
		if registration.Phase != RegistrationPhasePending {
			return ErrAgentSessionLifecycle
		}
		typed, decodeErr := registrationResourceFromUnstructured(current)
		if decodeErr != nil {
			return decodeErr
		}
		typed.Status.Phase = string(RegistrationPhaseActive)
		typed.Status.ObservedGeneration = typed.Generation
		object, convertErr := runtime.DefaultUnstructuredConverter.ToUnstructured(typed)
		if convertErr != nil {
			return convertErr
		}
		updated, getErr = s.registrations.UpdateStatus(ctx, &unstructured.Unstructured{Object: object}, metav1.UpdateOptions{})
		return getErr
	})
	if err != nil {
		return Registration{}, fmt.Errorf("activate agent tunnel for %s: %w", principal.ClusterID, err)
	}
	registration, err := decodeRegistration(updated)
	if err != nil {
		return Registration{}, err
	}
	if registration.Phase != RegistrationPhaseActive || !agentTunnelProofMatches(registration, principal, registrationUID, routeHost) {
		return Registration{}, ErrAgentSessionLifecycle
	}
	return registration, nil
}

func agentTunnelProofMatches(registration Registration, principal AgentPrincipal, registrationUID, routeHost string) bool {
	return registration.ClusterID == principal.ClusterID && registration.UID == registrationUID &&
		registration.RouteHost == routeHost && registration.IdentityRevision == principal.IdentityRevision &&
		registration.LifecycleGeneration == principal.LifecycleGeneration && allowsAgentCredentials(registration.Phase)
}
