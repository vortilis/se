// kubernetes_agent_upgrade_test.go pins the durable "agent upgrade required"
// mark: it is decoded onto the registration and projected on
// the wire, written only when it changes, and cleared again.
package registry

import (
	"context"
	"testing"
)

func TestKubernetesStore_AgentUpgradeMark(t *testing.T) {
	store, dynamicClient, _ := newFakeKubernetesStore(t)
	registration, _, err := store.Resolve(context.Background(), ResolveRequest{
		InstallationID: "installation-identity-0001", ClusterFingerprint: "fingerprint-a", DisplayName: "spoke",
	})
	if err != nil {
		t.Fatal(err)
	}
	updates := func() int {
		count := 0
		for _, action := range dynamicClient.Actions() {
			if action.GetVerb() == "update" {
				count++
			}
		}
		return count
	}
	before := updates()
	if changed, err := store.SetAgentUpgradeRequired(context.Background(), registration.ClusterID, true); err != nil || !changed {
		t.Fatalf("set = %v, %v", changed, err)
	}
	marked, err := store.Get(context.Background(), registration.ClusterID)
	if err != nil || !marked.AgentUpgradeRequired {
		t.Fatalf("registration after the mark = %+v, %v", marked, err)
	}
	if !registrationToProto(marked).GetAgentUpgradeRequired() {
		t.Fatal("the mark is not projected on the wire")
	}
	if changed, err := store.SetAgentUpgradeRequired(context.Background(), registration.ClusterID, true); err != nil || changed {
		t.Fatalf("setting it again = %v, %v; want no change", changed, err)
	}
	if got := updates() - before; got != 1 {
		t.Fatalf("%d writes for one change, want 1", got)
	}
	if changed, err := store.SetAgentUpgradeRequired(context.Background(), registration.ClusterID, false); err != nil || !changed {
		t.Fatalf("clear = %v, %v", changed, err)
	}
	if cleared, _ := store.Get(context.Background(), registration.ClusterID); cleared.AgentUpgradeRequired {
		t.Fatal("the mark survived its clear")
	}
	if _, err := store.SetAgentUpgradeRequired(context.Background(), "rc-missing", true); err == nil {
		t.Fatal("a missing registration was marked")
	}
}
