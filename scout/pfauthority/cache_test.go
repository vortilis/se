// cache_test.go covers snapshot barriers, gaps, explicit deny, and grace.
package pfauthority

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
	"vortilis.com/vorpilot/internal/enterprise/remotepf"
)

func policySnapshot(epoch string, sequence uint64, allowed bool) *controlv1.WatchPortForwardPolicyResponse {
	return &controlv1.WatchPortForwardPolicyResponse{AuthorityEpoch: epoch, Sequence: sequence, EventType: &controlv1.WatchPortForwardPolicyResponse_Snapshot{Snapshot: &controlv1.PortForwardPolicySnapshot{DeploymentAllowed: allowed}}}
}

func TestCache_AdmittedValidationDoesNotBlockSecurityPolicyAndRejectsStalePublication(t *testing.T) {
	for _, test := range []struct {
		name   string
		update *controlv1.PortForwardPolicyUpdate
	}{
		{
			name: "deployment deny",
			update: &controlv1.PortForwardPolicyUpdate{
				Type: controlv1.PortForwardPolicyUpdateType_PORT_FORWARD_POLICY_UPDATE_TYPE_DEPLOYMENT_DENY,
			},
		},
		{
			name: "generation revoke",
			update: &controlv1.PortForwardPolicyUpdate{
				Type:            controlv1.PortForwardPolicyUpdateType_PORT_FORWARD_POLICY_UPDATE_TYPE_OWNER_REVOKE,
				NormalizedOwner: "alice@example.com",
				OwnerGeneration: 1,
				Reason:          controlv1.PortForwardPolicyReason_PORT_FORWARD_POLICY_REASON_OWNER_GENERATION,
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			now := time.Unix(5000, 0)
			cache := NewCache(time.Minute, time.Minute)
			cache.now = func() time.Time { return now }
			_, _, _ = cache.Observe(policySnapshot("epoch", 1, true), now)
			_ = cache.CompleteReconcile(&controlv1.ReconcilePortForwardsResponse{AuthorityEpoch: "epoch", SnapshotSequence: 1, DeploymentAllowed: true}, now)

			validationStarted := make(chan struct{})
			release := make(chan struct{})
			validationDone := make(chan error, 1)
			published := false
			go func() {
				validationDone <- cache.ValidateAndPublish(context.Background(), remotepf.NewOperationCheck{
					Operation: remotepf.NewOperationAdmittedCreate, NormalizedOwner: "alice@example.com",
					OwnerGeneration: 2, AuthorityEpoch: "epoch",
				}, func() error {
					close(validationStarted)
					<-release
					return nil
				}, func() error { published = true; return nil })
			}()
			<-validationStarted
			observeDone := make(chan error, 1)
			go func() {
				_, _, err := cache.Observe(&controlv1.WatchPortForwardPolicyResponse{
					AuthorityEpoch: "epoch", Sequence: 2,
					EventType: &controlv1.WatchPortForwardPolicyResponse_Update{Update: test.update},
				}, now)
				observeDone <- err
			}()
			select {
			case err := <-observeDone:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(time.Second):
				t.Fatal("security policy was blocked by admitted validation")
			}
			close(release)
			if err := <-validationDone; !errors.Is(err, remotepf.ErrPolicyDenied) || published {
				t.Fatalf("stale publication err=%v published=%v", err, published)
			}
		})
	}
}

func TestCache_OwnerStateBoundedByLiveOwners(t *testing.T) {
	now := time.Unix(6000, 0)
	cache := NewCache(time.Minute, time.Minute)
	_, _, _ = cache.Observe(policySnapshot("epoch", 1, true), now)
	for i := 0; i < 1000; i++ {
		owner := fmt.Sprintf("owner-%d@example.com", i)
		_, _, err := cache.Observe(&controlv1.WatchPortForwardPolicyResponse{
			AuthorityEpoch: "epoch", Sequence: uint64(i + 2),
			EventType: &controlv1.WatchPortForwardPolicyResponse_Update{Update: &controlv1.PortForwardPolicyUpdate{
				Type: controlv1.PortForwardPolicyUpdateType_PORT_FORWARD_POLICY_UPDATE_TYPE_OWNER_REVOKE, NormalizedOwner: owner, OwnerGeneration: uint64(i + 1),
			}}}, now)
		if err != nil {
			t.Fatal(err)
		}
		cache.RetainOwners([]controlv1.ActivePortForward{{SessionId: "live", NormalizedOwner: "owner-0@example.com", OwnerGeneration: 2000}})
	}
	cache.mu.RLock()
	defer cache.mu.RUnlock()
	if len(cache.owners) > 1 {
		t.Fatalf("owner cache retained %d entries for one live owner", len(cache.owners))
	}
}

func TestCache_FreshOnlyAfterSnapshotAndReconcile(t *testing.T) {
	now := time.Unix(1000, 0)
	cache := NewCache(10*time.Second, 30*time.Second)
	cache.now = func() time.Time { return now }
	snapshot, _, err := cache.Observe(policySnapshot("epoch", 4, true), now)
	if err != nil || !snapshot || cache.Fresh(now) {
		t.Fatalf("snapshot=%v fresh=%v err=%v", snapshot, cache.Fresh(now), err)
	}
	if err := cache.CompleteReconcile(&controlv1.ReconcilePortForwardsResponse{AuthorityEpoch: "epoch", SnapshotSequence: 5, DeploymentAllowed: true}, now); err != nil {
		t.Fatal(err)
	}
	if cache.Fresh(now) {
		t.Fatal("cache became fresh before replaying events through reconcile sequence")
	}
	catchup := &controlv1.WatchPortForwardPolicyResponse{AuthorityEpoch: "epoch", Sequence: 5, EventType: &controlv1.WatchPortForwardPolicyResponse_Heartbeat{Heartbeat: &controlv1.PortForwardPolicyHeartbeat{}}}
	if _, _, err := cache.Observe(catchup, now); err != nil {
		t.Fatal(err)
	}
	if err := cache.CheckNew(context.Background(), remotepf.NewOperationCheck{NormalizedOwner: "alice@example.com"}); err != nil {
		t.Fatalf("fresh CheckNew: %v", err)
	}

	duplicate := catchup
	if _, _, err := cache.Observe(duplicate, now.Add(time.Second)); err != nil {
		t.Fatalf("duplicate: %v", err)
	}
	gap := &controlv1.WatchPortForwardPolicyResponse{AuthorityEpoch: "epoch", Sequence: 7, EventType: &controlv1.WatchPortForwardPolicyResponse_Heartbeat{Heartbeat: &controlv1.PortForwardPolicyHeartbeat{}}}
	if _, _, err := cache.Observe(gap, now.Add(2*time.Second)); err != ErrPolicyGap {
		t.Fatalf("gap err = %v", err)
	}
	if err := cache.CheckNew(context.Background(), remotepf.NewOperationCheck{}); err != remotepf.ErrAuthorityStale {
		t.Fatalf("stale CheckNew = %v", err)
	}
	if !cache.ExistingAllowed(now.Add(20*time.Second), "alice@example.com", 0) {
		t.Fatal("existing connection should retain transient grace")
	}
	if cache.ExistingAllowed(now.Add(40*time.Second), "alice@example.com", 0) {
		t.Fatal("existing connection must close after grace")
	}
}

func TestCache_ExplicitOwnerAndDeploymentDenyBypassGrace(t *testing.T) {
	now := time.Now()
	cache := NewCache(time.Minute, time.Minute)
	_, _, _ = cache.Observe(policySnapshot("epoch", 1, true), now)
	_ = cache.CompleteReconcile(&controlv1.ReconcilePortForwardsResponse{AuthorityEpoch: "epoch", SnapshotSequence: 1, DeploymentAllowed: true}, now)
	revoke := &controlv1.WatchPortForwardPolicyResponse{AuthorityEpoch: "epoch", Sequence: 2, EventType: &controlv1.WatchPortForwardPolicyResponse_Update{Update: &controlv1.PortForwardPolicyUpdate{Type: controlv1.PortForwardPolicyUpdateType_PORT_FORWARD_POLICY_UPDATE_TYPE_OWNER_REVOKE, NormalizedOwner: "alice@example.com", OwnerGeneration: 2}}}
	_, _, _ = cache.Observe(revoke, now)
	if cache.ExistingAllowed(now, "alice@example.com", 1) {
		t.Fatal("explicit owner revoke must be immediate")
	}
	deny := &controlv1.WatchPortForwardPolicyResponse{AuthorityEpoch: "epoch", Sequence: 3, EventType: &controlv1.WatchPortForwardPolicyResponse_Update{Update: &controlv1.PortForwardPolicyUpdate{Type: controlv1.PortForwardPolicyUpdateType_PORT_FORWARD_POLICY_UPDATE_TYPE_DEPLOYMENT_DENY}}}
	_, _, _ = cache.Observe(deny, now)
	if cache.ExistingAllowed(now, "bob@example.com", 0) {
		t.Fatal("deployment deny must be immediate")
	}
}

func TestCache_ReconcileCatchupDoesNotMissRevoke(t *testing.T) {
	now := time.Now()
	cache := NewCache(time.Minute, time.Minute)
	cache.now = func() time.Time { return now }
	_, _, _ = cache.Observe(policySnapshot("epoch", 1, true), now)
	if err := cache.CompleteReconcile(&controlv1.ReconcilePortForwardsResponse{AuthorityEpoch: "epoch", SnapshotSequence: 3, DeploymentAllowed: true}, now); err != nil {
		t.Fatal(err)
	}
	heartbeat := &controlv1.WatchPortForwardPolicyResponse{AuthorityEpoch: "epoch", Sequence: 2, EventType: &controlv1.WatchPortForwardPolicyResponse_Heartbeat{Heartbeat: &controlv1.PortForwardPolicyHeartbeat{}}}
	_, _, _ = cache.Observe(heartbeat, now)
	if cache.Fresh(now) {
		t.Fatal("cache became fresh before reaching reconcile sequence")
	}
	revoke := &controlv1.WatchPortForwardPolicyResponse{AuthorityEpoch: "epoch", Sequence: 3, EventType: &controlv1.WatchPortForwardPolicyResponse_Update{Update: &controlv1.PortForwardPolicyUpdate{Type: controlv1.PortForwardPolicyUpdateType_PORT_FORWARD_POLICY_UPDATE_TYPE_OWNER_REVOKE, NormalizedOwner: "alice@example.com", OwnerGeneration: 1}}}
	_, _, _ = cache.Observe(revoke, now)
	if !cache.Fresh(now) {
		t.Fatal("cache did not become fresh after ordered catchup")
	}
	if err := cache.CheckNew(context.Background(), remotepf.NewOperationCheck{NormalizedOwner: "alice@example.com", OwnerGeneration: 0}); err != remotepf.ErrPolicyDenied {
		t.Fatalf("missed revoke CheckNew = %v", err)
	}
}

func TestCache_CreateAfterAllowIgnoresHistoricalGeneration(t *testing.T) {
	now := time.Unix(2000, 0)
	cache := NewCache(time.Minute, time.Minute)
	cache.now = func() time.Time { return now }
	_, _, _ = cache.Observe(policySnapshot("epoch", 1, true), now)
	_ = cache.CompleteReconcile(&controlv1.ReconcilePortForwardsResponse{AuthorityEpoch: "epoch", SnapshotSequence: 1, DeploymentAllowed: true}, now)
	revoke := &controlv1.WatchPortForwardPolicyResponse{AuthorityEpoch: "epoch", Sequence: 2, EventType: &controlv1.WatchPortForwardPolicyResponse_Update{Update: &controlv1.PortForwardPolicyUpdate{Type: controlv1.PortForwardPolicyUpdateType_PORT_FORWARD_POLICY_UPDATE_TYPE_OWNER_REVOKE, NormalizedOwner: "alice@example.com", OwnerGeneration: 3, Reason: controlv1.PortForwardPolicyReason_PORT_FORWARD_POLICY_REASON_USER_BLOCKED}}}
	allow := &controlv1.WatchPortForwardPolicyResponse{AuthorityEpoch: "epoch", Sequence: 3, EventType: &controlv1.WatchPortForwardPolicyResponse_Update{Update: &controlv1.PortForwardPolicyUpdate{Type: controlv1.PortForwardPolicyUpdateType_PORT_FORWARD_POLICY_UPDATE_TYPE_OWNER_ALLOW, NormalizedOwner: "alice@example.com", OwnerGeneration: 3}}}
	_, _, _ = cache.Observe(revoke, now)
	_, _, _ = cache.Observe(allow, now)
	if err := cache.CheckNew(context.Background(), remotepf.NewOperationCheck{Operation: remotepf.NewOperationCreate, NormalizedOwner: "alice@example.com"}); err != nil {
		t.Fatalf("new Create after allow = %v", err)
	}
	for _, operation := range []remotepf.NewOperation{remotepf.NewOperationAttach, remotepf.NewOperationOpen} {
		if err := cache.CheckNew(context.Background(), remotepf.NewOperationCheck{Operation: operation, NormalizedOwner: "alice@example.com", OwnerGeneration: 2}); err != remotepf.ErrPolicyDenied {
			t.Fatalf("old generation operation %v = %v", operation, err)
		}
	}
}

func TestCache_FailedSnapshotsDoNotRestartDisconnectGrace(t *testing.T) {
	start := time.Unix(3000, 0)
	cache := NewCache(time.Minute, 10*time.Second)
	cache.now = func() time.Time { return start }
	_, _, _ = cache.Observe(policySnapshot("epoch-1", 1, true), start)
	_ = cache.CompleteReconcile(&controlv1.ReconcilePortForwardsResponse{AuthorityEpoch: "epoch-1", SnapshotSequence: 1, DeploymentAllowed: true}, start)
	cache.MarkDisconnected(start.Add(time.Second))
	for i := 0; i < 3; i++ {
		at := start.Add(time.Duration(5+i*5) * time.Second)
		_, _, _ = cache.Observe(policySnapshot("epoch-2", uint64(i+1), true), at)
	}
	if cache.ExistingAllowed(start.Add(12*time.Second), "alice@example.com", 0) {
		t.Fatal("failed reconnect snapshots restarted disconnect grace")
	}
}

func TestCache_EpochMigrationOriginSurvivesFailedReconcileSnapshots(t *testing.T) {
	now := time.Unix(9000, 0)
	cache := NewCache(time.Minute, time.Minute)
	_, _, _ = cache.Observe(policySnapshot("old-epoch", 1, true), now)
	_ = cache.CompleteReconcile(&controlv1.ReconcilePortForwardsResponse{AuthorityEpoch: "old-epoch", SnapshotSequence: 1, DeploymentAllowed: true}, now)
	_, _, _ = cache.Observe(policySnapshot("new-epoch", 1, true), now)
	if got := cache.ReconcileObservedEpoch(); got != "old-epoch" {
		t.Fatalf("migration origin = %q, want old-epoch", got)
	}
	_, _, _ = cache.Observe(policySnapshot("new-epoch", 2, true), now.Add(time.Second))
	if got := cache.ReconcileObservedEpoch(); got != "old-epoch" {
		t.Fatalf("failed retry changed migration origin to %q", got)
	}
	if err := cache.CompleteReconcile(&controlv1.ReconcilePortForwardsResponse{AuthorityEpoch: "new-epoch", SnapshotSequence: 2, DeploymentAllowed: true}, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if got := cache.ReconcileObservedEpoch(); got != "" {
		t.Fatalf("successful reconcile retained migration origin %q", got)
	}
	_, _, _ = cache.Observe(policySnapshot("new-epoch", 3, true), now.Add(2*time.Second))
	if got := cache.ReconcileObservedEpoch(); got != "new-epoch" {
		t.Fatalf("same-epoch snapshot provenance = %q, want new-epoch", got)
	}
}

func TestCache_InitialSnapshotUsesCurrentEpochProvenance(t *testing.T) {
	now := time.Unix(9100, 0)
	cache := NewCache(time.Minute, time.Minute)
	_, _, _ = cache.Observe(policySnapshot("initial-epoch", 1, true), now)
	if got := cache.ReconcileObservedEpoch(); got != "initial-epoch" {
		t.Fatalf("initial snapshot provenance = %q, want initial-epoch", got)
	}
}
