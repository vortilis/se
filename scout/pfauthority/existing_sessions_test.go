// existing_sessions_test.go verifies what the policy does to port forwards that
// are already open, and with which reason: a blocked hub closes them all, a
// lost authority closes them once the grace is over and does not call it a
// revocation, a silent feed admits nothing new.
package pfauthority

import (
	"context"
	"maps"
	"testing"
	"time"

	"vortilis.com/vorpilot/internal/core/session"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
	"vortilis.com/vorpilot/internal/enterprise/remotepf"
)

// openSessions is a consumer over two open port forwards; closed is what it
// ended and why.
type openSessions struct {
	now      time.Time
	cache    *Cache
	consumer *Consumer
	closed   map[string]session.FinalizeReason
}

func newOpenSessions(t *testing.T, freshness, grace time.Duration) *openSessions {
	t.Helper()
	o := &openSessions{now: time.Unix(20000, 0), cache: NewCache(freshness, grace), closed: map[string]session.FinalizeReason{}}
	o.cache.now = func() time.Time { return o.now }
	open := map[string]string{"alices": "alice@example.com", "bobs": "bob@example.com"}
	var err error
	o.consumer, err = NewConsumer("pf", &FakeAuthorityClient{}, o.cache,
		&FakeActiveSessionSnapshot{SnapshotFunc: func() []controlv1.ActivePortForward {
			var active []controlv1.ActivePortForward
			for id, owner := range open {
				if _, ended := o.closed[id]; !ended {
					active = append(active, controlv1.ActivePortForward{SessionId: id, NormalizedOwner: owner, OwnerGeneration: 5})
				}
			}
			return active
		}},
		&FakeSessionFinalizer{FinalizeFunc: func(id string, reason session.FinalizeReason) session.FinalizeResult {
			if _, ended := o.closed[id]; !ended {
				o.closed[id] = reason
			}
			return session.FinalizeResult{}
		}, ShutdownFunc: func(context.Context) error { return nil }}, testReconcileObserver{}, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := o.cache.Observe(policySnapshot("epoch", 1, true), o.now); err != nil {
		t.Fatal(err)
	}
	if err := o.cache.CompleteReconcile(&controlv1.ReconcilePortForwardsResponse{AuthorityEpoch: "epoch", SnapshotSequence: 1, DeploymentAllowed: true}, o.now); err != nil {
		t.Fatal(err)
	}
	return o
}

func (o *openSessions) update(t *testing.T, sequence uint64, update *controlv1.PortForwardPolicyUpdate) {
	t.Helper()
	if err := o.consumer.consumeEvent(context.Background(), &controlv1.WatchPortForwardPolicyResponse{
		AuthorityEpoch: "epoch", Sequence: sequence, EventType: &controlv1.WatchPortForwardPolicyResponse_Update{Update: update},
	}); err != nil {
		t.Fatal(err)
	}
}

func (o *openSessions) want(t *testing.T, want map[string]session.FinalizeReason) {
	t.Helper()
	if !maps.Equal(o.closed, want) {
		t.Fatalf("closed = %v, want %v", o.closed, want)
	}
}

func TestConsumer_ABlockedHubClosesEveryPortForward(t *testing.T) {
	o := newOpenSessions(t, time.Minute, time.Minute)
	o.update(t, 2, &controlv1.PortForwardPolicyUpdate{Type: controlv1.PortForwardPolicyUpdateType_PORT_FORWARD_POLICY_UPDATE_TYPE_DEPLOYMENT_DENY})
	o.want(t, map[string]session.FinalizeReason{"alices": remotepf.FinalizeReasonAuthorityDeny, "bobs": remotepf.FinalizeReasonAuthorityDeny})
}

func TestConsumer_ALostAuthorityIsNotARevocation(t *testing.T) {
	o := newOpenSessions(t, time.Minute, 30*time.Second)
	o.update(t, 2, &controlv1.PortForwardPolicyUpdate{
		Type:            controlv1.PortForwardPolicyUpdateType_PORT_FORWARD_POLICY_UPDATE_TYPE_OWNER_REVOKE,
		NormalizedOwner: "bob@example.com", OwnerGeneration: 5,
		Reason: controlv1.PortForwardPolicyReason_PORT_FORWARD_POLICY_REASON_USER_BLOCKED,
	})
	revoked := map[string]session.FinalizeReason{"bobs": remotepf.FinalizeReasonAuthorityDeny}
	o.want(t, revoked)

	o.cache.MarkDisconnected(o.now)
	o.now = o.now.Add(29 * time.Second)
	o.consumer.enforceExistingPolicy(o.now)
	o.want(t, revoked) // within the grace

	o.now = o.now.Add(2 * time.Second)
	o.consumer.enforceExistingPolicy(o.now)
	revoked["alices"] = remotepf.FinalizeReasonAuthorityLost
	o.want(t, revoked)
}

// The feed sends heartbeats: one that stays silent for the freshness timeout
// may have missed a revocation, connected or not.
func TestCache_ASilentFeedAdmitsNothingNew(t *testing.T) {
	o := newOpenSessions(t, 10*time.Second, time.Minute)
	check := func() error {
		return o.cache.CheckNew(context.Background(), remotepf.NewOperationCheck{Operation: remotepf.NewOperationCreate, NormalizedOwner: "alice@example.com"})
	}
	o.now = o.now.Add(10 * time.Second)
	if err := check(); err != nil {
		t.Fatalf("within the freshness timeout: %v", err)
	}
	o.now = o.now.Add(time.Second)
	if err := check(); err != remotepf.ErrAuthorityStale {
		t.Fatalf("after it: %v, want ErrAuthorityStale", err)
	}
}
