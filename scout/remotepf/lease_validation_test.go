// lease_validation_test.go verifies the last look before a port forward is
// published: the lease admitted a moment ago is asked about once more, and one
// revoked meanwhile, or of another leader, publishes nothing. And that a port
// forward no helper came for gives its place back.
package remotepf

import (
	"context"
	"errors"
	"testing"
	"time"

	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
)

func TestManager_ALeaseLostMeanwhilePublishesNothing(t *testing.T) {
	allowed := func(sessionID string) *controlv1.TouchPortForwardsResponse {
		return &controlv1.TouchPortForwardsResponse{AuthorityEpoch: "epoch", Leases: []*controlv1.PortForwardLeaseStatus{{
			SessionId: sessionID, LeaseId: "lease", OwnerGeneration: 4,
			Decision: controlv1.PortForwardPolicyDecision_PORT_FORWARD_POLICY_DECISION_ALLOW,
		}}}
	}
	for name, tc := range map[string]struct {
		change func(*controlv1.TouchPortForwardsResponse)
		want   error // nil: published
	}{
		"still allowed": {func(*controlv1.TouchPortForwardsResponse) {}, nil},
		"revoked": {func(r *controlv1.TouchPortForwardsResponse) {
			r.Leases[0].Decision = controlv1.PortForwardPolicyDecision_PORT_FORWARD_POLICY_DECISION_DENY
		}, ErrPolicyDenied},
		"a newer generation of the owner": {func(r *controlv1.TouchPortForwardsResponse) { r.Leases[0].OwnerGeneration = 5 }, ErrPolicyDenied},
		"another leader":                  {func(r *controlv1.TouchPortForwardsResponse) { r.AuthorityEpoch = "next" }, ErrAuthorityStale},
		"an unknown lease":                {func(r *controlv1.TouchPortForwardsResponse) { r.Leases[0].LeaseId = "other" }, ErrAuthorityStale},
		"no answer about it":              {func(r *controlv1.TouchPortForwardsResponse) { r.Leases = nil }, ErrAuthorityStale},
	} {
		t.Run(name, func(t *testing.T) {
			authority := &FakeAuthorityClient{TouchFunc: func(_ context.Context, request *controlv1.TouchPortForwardsRequest) (*controlv1.TouchPortForwardsResponse, error) {
				response := allowed(request.GetLeases()[0].GetSessionId())
				tc.change(response)
				return response, nil
			}}
			sessions, manager := newTestManager(t, authorityRuntime(), &FakePolicyCache{}, authority)
			pfs := newRemoteSession(t, "c")
			err := manager.RegisterAdmitted(context.Background(), pfs, Registration{
				NormalizedOwner: "alice@example.test", LeaseID: "lease", AuthorityEpoch: "epoch", OwnerGeneration: 4,
			})
			if !errors.Is(err, tc.want) || (tc.want == nil && err != nil) {
				t.Fatalf("RegisterAdmitted = %v, want %v", err, tc.want)
			}
			if published := manager.IsRemote(pfs.ID()) || sessions.IsExternal(pfs.ID()); published != (tc.want == nil) {
				t.Fatalf("published = %v", published)
			}
		})
	}
}

func TestManager_APortForwardWithoutAHelperEnds(t *testing.T) {
	runtime := authorityRuntime()
	runtime.DataPlane.PendingAttachTimeout = 50 * time.Millisecond
	_, manager := newTestManager(t, runtime, nil, nil)
	pfs := registerRemote(t, manager, "c", "alice@example.test")
	if !manager.IsRemote(pfs.ID()) {
		t.Fatal("not registered")
	}
	waitPFCondition(t, func() bool { return !manager.IsRemote(pfs.ID()) })
}
