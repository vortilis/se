// kubernetes_agent_tunnel_test.go verifies exact-incarnation and epoch-bound
// Pending-to-Active transition after the agent's tunnel was admitted.
package registry

import (
	"context"
	"errors"
	"testing"
)

func TestKubernetesStore_ActivateAgentTunnelIsExactAndIdempotent(t *testing.T) {
	store, _, _ := newFakeKubernetesStore(t)
	registration, _, err := store.Resolve(context.Background(), ResolveRequest{
		InstallationID: "installation-tunnel-0001", ClusterFingerprint: "fingerprint-tunnel", DisplayName: "cluster-tunnel",
	})
	if err != nil {
		t.Fatal(err)
	}
	principal := testAgentPrincipal(registration.ClusterID, registration.IdentityRevision, registration.LifecycleGeneration)
	activated, err := store.ActivateAgentTunnel(context.Background(), principal, registration.UID, registration.RouteHost)
	if err != nil {
		t.Fatal(err)
	}
	if activated.Phase != RegistrationPhaseActive || activated.LifecycleGeneration != registration.LifecycleGeneration {
		t.Fatalf("activated registration = %#v", activated)
	}
	repeated, err := store.ActivateAgentTunnel(context.Background(), principal, registration.UID, registration.RouteHost)
	if err != nil || repeated.Phase != RegistrationPhaseActive {
		t.Fatalf("idempotent activation = %#v, %v", repeated, err)
	}

	for name, testCase := range map[string]struct {
		uid       string
		route     string
		identity  uint64
		lifecycle uint64
	}{
		"registration replacement": {uid: "replacement", route: registration.RouteHost, identity: principal.IdentityRevision, lifecycle: principal.LifecycleGeneration},
		"route mismatch":           {uid: registration.UID, route: "other.tunnel.invalid", identity: principal.IdentityRevision, lifecycle: principal.LifecycleGeneration},
		"identity mismatch":        {uid: registration.UID, route: registration.RouteHost, identity: principal.IdentityRevision + 1, lifecycle: principal.LifecycleGeneration},
		"lifecycle mismatch":       {uid: registration.UID, route: registration.RouteHost, identity: principal.IdentityRevision, lifecycle: principal.LifecycleGeneration + 1},
	} {
		t.Run(name, func(t *testing.T) {
			candidate := principal
			candidate.IdentityRevision = testCase.identity
			candidate.LifecycleGeneration = testCase.lifecycle
			if _, err := store.ActivateAgentTunnel(context.Background(), candidate, testCase.uid, testCase.route); !errors.Is(err, ErrInvalidAgentCertificate) {
				t.Fatalf("ActivateAgentTunnel error = %v", err)
			}
		})
	}
}

func TestKubernetesStore_ActivateAgentTunnelRejectsRevokedRegistration(t *testing.T) {
	store, _, _ := newFakeKubernetesStore(t)
	registration := resolveLifecycleTestRegistration(t, store)
	if _, err := store.RevokeAgentAccess(context.Background(), registration.ClusterID); err != nil {
		t.Fatal(err)
	}
	principal := testAgentPrincipal(registration.ClusterID, registration.IdentityRevision, registration.LifecycleGeneration)
	if _, err := store.ActivateAgentTunnel(context.Background(), principal, registration.UID, registration.RouteHost); !errors.Is(err, ErrInvalidAgentCertificate) {
		t.Fatalf("ActivateAgentTunnel revoked error = %v", err)
	}
}
