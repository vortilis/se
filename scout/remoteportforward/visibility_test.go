// visibility_test.go covers the visibility closure for remote
// CreatePortForward through the core service:
//   - the creator's identity (user and groups, from which the dispatcher
//     decides admin) is recorded for the closure;
//   - a policy change between the entry check and the registration is caught
//     by the post-registration re-check: the session is finalized and the RPC
//     answers exactly what the entry check answers a hidden cluster;
//   - a policy not loaded yet is Unavailable, a hidden cluster keeps the
//     answer of an absent one;
//   - the owner's user name is recorded as given, and an owner who lost a
//     group while creating is refused, the session taken back.
package remoteportforward

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"k8s.io/client-go/rest"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/clusteraccess"
	"vortilis.com/vorpilot/internal/core/session"
	"vortilis.com/vorpilot/internal/identity"
	"vortilis.com/vorpilot/internal/kubernetes"
)

const visTestAdminGroup = "scout-admins"

// visGateStub follows the production AccessGate contract: no OIDC identity →
// visible, admin group → visible, otherwise the outcome per cluster ID
// (missing = invisible).
type visGateStub struct {
	mu       sync.Mutex
	outcomes map[string]clusteraccess.Outcome
}

func (g *visGateStub) Check(ctx context.Context, key clusteraccess.Key) clusteraccess.Outcome {
	if identity.UserFromContext(ctx) == "" || isVisTestAdmin(ctx) {
		return clusteraccess.OutcomeVisible
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.outcomes[key.ID]
}

// flipOnRegistrationGate answers from the old policy (visible) until a session
// is registered, then from the new one (hidden from every non-admin).
type flipOnRegistrationGate struct {
	registered func() bool
}

func (g flipOnRegistrationGate) Check(ctx context.Context, _ clusteraccess.Key) clusteraccess.Outcome {
	if identity.UserFromContext(ctx) == "" || isVisTestAdmin(ctx) || !g.registered() {
		return clusteraccess.OutcomeVisible
	}
	return clusteraccess.OutcomeInvisible
}

func isVisTestAdmin(ctx context.Context) bool {
	for _, group := range identity.GroupsFromContext(ctx) {
		if group == visTestAdminGroup {
			return true
		}
	}
	return false
}

func visUserCtx() context.Context {
	return identity.ContextWithIdentity(context.Background(), "alice@example.com", []string{"dev"})
}

func visAdminCtx() context.Context {
	return identity.ContextWithIdentity(context.Background(), "root@example.com", []string{visTestAdminGroup})
}

// newVisCM is an embedded-style ClusterManager whose only context is
// contextName; the host is unroutable, so nothing here reaches a cluster.
func newVisCM(t *testing.T, contextName string) *kubernetes.ClusterManager {
	t.Helper()
	cm, err := kubernetes.NewClusterManagerWithConfig(&rest.Config{Host: "https://127.0.0.1:1"}, contextName)
	require.NoError(t, err)
	t.Cleanup(func() { _ = cm.Stop() })
	return cm
}

// newHiddenCM has context "prod" marked UNHEALTHY and a gate with the given
// outcome for it.
func newHiddenCM(t *testing.T, outcome clusteraccess.Outcome) *kubernetes.ClusterManager {
	t.Helper()
	cm := newVisCM(t, "prod")
	cm.RecordProbeResult("prod", errors.New("down"))
	cm.SetAccessGate(&visGateStub{outcomes: map[string]clusteraccess.Outcome{"prod": outcome}})
	return cm
}

func newVisDeps(t *testing.T, cm *kubernetes.ClusterManager) *testDeps {
	t.Helper()
	return newTestDeps(t, testOptions{cm: cm, tokens: &fakeTokens{}})
}

func createProdPortForward(deps *testDeps, ctx context.Context) (*pbv1.PortForwardResponse, error) {
	return deps.core.CreatePortForward(ctx, &pbv1.PortForwardRequest{
		ClusterName: "prod", Namespace: "default", Port: 80,
		Target: &pbv1.PortForwardRequest_PodName{PodName: "x"}, ForceMode: pbv1.PortForwardMode_REMOTE,
	})
}

func TestCreatePortForward_PolicyChangeBeforeRegistrationFinalizes(t *testing.T) {
	_, want := createProdPortForward(newVisDeps(t, newHiddenCM(t, clusteraccess.OutcomeInvisible)), visUserCtx()) // refused at entry
	require.Error(t, want)

	cm := newVisCM(t, "prod")
	deps := newVisDeps(t, cm)
	cm.SetAccessGate(flipOnRegistrationGate{registered: func() bool { return len(deps.manager.SnapshotActivePortForwards()) > 0 }})

	resp, got := createProdPortForward(deps, visUserCtx())
	assert.Nil(t, resp)
	assert.Equal(t, status.Code(want), status.Code(got))
	assert.Equal(t, status.Convert(want).Message(), status.Convert(got).Message())
	assert.Empty(t, deps.manager.SnapshotActivePortForwards(), "the port-forward refused after registration is finalized")
	assert.Empty(t, deps.manager.ListForOwner("alice@example.com"))
}

func TestCreatePortForward_RecordsTheOwnerGroups(t *testing.T) {
	deps := newVisDeps(t, newVisCM(t, "prod"))

	_, err := createProdPortForward(deps, visUserCtx())
	require.NoError(t, err)
	_, err = createProdPortForward(deps, visAdminCtx())
	require.NoError(t, err)

	seen := map[string]session.Owner{}
	closed := deps.manager.CloseRemotePortForwardsWhere(func(scope session.SessionScope) bool {
		seen[scope.Owner.User] = scope.Owner
		return scope.ClusterID == "prod" && !slices.Contains(scope.Owner.Groups, visTestAdminGroup)
	})
	assert.Equal(t, 1, closed)
	assert.Equal(t, session.Owner{User: "alice@example.com", Groups: []string{"dev"}}, seen["alice@example.com"])
	assert.Equal(t, session.Owner{User: "root@example.com", Groups: []string{visTestAdminGroup}}, seen["root@example.com"])
	assert.Empty(t, deps.manager.ListForOwner("alice@example.com"))
	assert.Len(t, deps.manager.ListForOwner("root@example.com"), 1)
}

// The owner's user name is recorded as the guard gave it, capitals included
// (the owner's UserGroups object is asked by it); listing and closing by owner
// stay case-insensitive.
func TestCreatePortForward_RecordsTheOwnersUserNameAsGiven(t *testing.T) {
	deps := newVisDeps(t, newVisCM(t, "prod"))
	_, err := createProdPortForward(deps, identity.ContextWithIdentity(context.Background(), "Alice@Example.com", []string{"dev"}))
	require.NoError(t, err)
	var owners []string
	deps.manager.CloseRemotePortForwardsWhere(func(scope session.SessionScope) bool {
		owners = append(owners, scope.Owner.User)
		return false
	})
	assert.Equal(t, []string{"Alice@Example.com"}, owners)
	assert.Len(t, deps.manager.ListForOwner("alice@example.com"), 1)
}

// An owner who lost a group while the session was being created is refused
// with the check's status, the session taken back.
func TestCreatePortForward_AnOwnerWhoLostAGroupMeanwhileIsRefused(t *testing.T) {
	changed := status.Error(codes.Aborted, "your groups changed; try again")
	var asked string
	deps := newTestDeps(t, testOptions{cm: newVisCM(t, "prod"), tokens: &fakeTokens{}, ownerCheck: func(ctx context.Context) error {
		asked = identity.UserFromContext(ctx)
		return changed
	}})
	resp, err := createProdPortForward(deps, visUserCtx())
	assert.Nil(t, resp)
	assert.Equal(t, codes.Aborted, status.Code(err))
	assert.Equal(t, "alice@example.com", asked)
	assert.Empty(t, deps.manager.SnapshotActivePortForwards(), "the refused port-forward is finalized")
	assert.Empty(t, deps.manager.ListForOwner("alice@example.com"))
}

func TestCreatePortForward_NotLoadedIsUnavailable(t *testing.T) {
	resp, err := createProdPortForward(newVisDeps(t, newHiddenCM(t, clusteraccess.OutcomeNotLoaded)), visUserCtx())
	assert.Equal(t, codes.Unavailable, status.Code(err), "response %v", resp)
}

func TestCreatePortForward_HiddenKeepsTheAbsentAnswer(t *testing.T) {
	wantResp, want := createProdPortForward(newVisDeps(t, newVisCM(t, "other")), visUserCtx())
	gotResp, got := createProdPortForward(newVisDeps(t, newHiddenCM(t, clusteraccess.OutcomeInvisible)), visUserCtx())
	// Equal answers prove nothing if both stopped before the cluster.
	assert.NotContains(t, status.Convert(got).Message(), "not available in this edition")
	assert.Equal(t, status.Code(want), status.Code(got))
	assert.Equal(t, status.Convert(want).Message(), status.Convert(got).Message())
	assert.True(t, proto.Equal(wantResp, gotResp), "%v vs %v", wantResp, gotResp)
}
