// clusters_source_test.go covers clusterHooks as the core's ClusterSource:
// per-viewer ListClusters / GetCluster / WatchClusters over a real catalog
// driven by in-memory sources, the preserved list-level fields, the admin
// readiness wait, Unavailable outside an epoch, and the stream endings
// (overflow → ResourceExhausted, epoch end → Unavailable); plus the
// policy viewer: per-identity lists / streams, personal ADDED / REMOVED
// on a policy change, "policy not loaded" → Unavailable.
package hub

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/identity"
)

func catalogListIDs(t *testing.T, list *pbv1.ListClustersResponse) []string {
	t.Helper()
	ids := make([]string, 0, len(list.GetClusters()))
	for _, info := range list.GetClusters() {
		ids = append(ids, info.GetId())
	}
	return ids
}

func TestClusterSource_ListProjectsPerViewer(t *testing.T) {
	h := newCatalogHarness(t, catalogHarnessOptions{})

	admin, err := h.svc.ListClusters(adminContext(context.Background()), &pbv1.ListClustersRequest{})
	require.NoError(t, err)
	require.Len(t, admin.GetClusters(), 3)
	byKey := map[string]*pbv1.ClusterInfo{}
	for _, info := range admin.GetClusters() {
		byKey[info.GetContext()] = info
	}
	agent := byKey[catalogTestAgentKey]
	require.NotNil(t, agent, "admin sees the agent record")
	assert.Equal(t, catalogTestAgentKey, agent.GetId())
	assert.Equal(t, "homelab", agent.GetName())
	assert.Equal(t, pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE, agent.GetProvider())
	assert.Equal(t, pbv1.ClusterPhase_CLUSTER_PHASE_ACTIVE, agent.GetPhase())
	assert.Equal(t, pbv1.ClusterStatus_CLUSTER_STATUS_UNKNOWN, agent.GetStatus())
	assert.False(t, agent.GetIsActive())
	assert.True(t, byKey["ctx-b"].GetIsActive(), "is_active follows the kubeconfig current context")
	assert.False(t, byKey["ctx-a"].GetIsActive())
	assert.Equal(t, pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT, byKey["ctx-a"].GetProvider())
	assert.True(t, admin.GetValidationInProgress(), "validation_in_progress is preserved")
	require.NotNil(t, admin.GetLastValidation(), "last_validation is preserved")
	assert.True(t, admin.GetLastValidation().AsTime().Equal(h.direct.lastValidation))

	viewer, err := h.svc.ListClusters(context.Background(), &pbv1.ListClustersRequest{})
	require.NoError(t, err)
	require.Len(t, viewer.GetClusters(), 2, "a non-admin gets no agent records")
	for _, info := range viewer.GetClusters() {
		assert.Equal(t, pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT, info.GetProvider())
	}
	assert.True(t, viewer.GetValidationInProgress())
	assert.NotNil(t, viewer.GetLastValidation())
}

func TestClusterSource_GetClusterPerViewer(t *testing.T) {
	h := newCatalogHarness(t, catalogHarnessOptions{})

	resp, err := h.svc.GetCluster(adminContext(context.Background()), &pbv1.GetClusterRequest{Name: catalogTestAgentKey})
	require.NoError(t, err, "GetCluster(rc-*) works for an admin")
	assert.Equal(t, pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE, resp.GetCluster().GetProvider())
	assert.Equal(t, "homelab", resp.GetCluster().GetName())

	_, err = h.svc.GetCluster(context.Background(), &pbv1.GetClusterRequest{Name: catalogTestAgentKey})
	assert.Equal(t, codes.NotFound, status.Code(err), "a non-admin gets NotFound for an agent key")
	assert.Equal(t, `cluster "`+catalogTestAgentKey+`" not found`, status.Convert(err).Message(), "the core's own NotFound text")

	resp, err = h.svc.GetCluster(context.Background(), &pbv1.GetClusterRequest{Name: "ctx-b"})
	require.NoError(t, err)
	assert.True(t, resp.GetCluster().GetIsActive())

	_, err = h.svc.GetCluster(adminContext(context.Background()), &pbv1.GetClusterRequest{Name: "missing"})
	assert.Equal(t, codes.NotFound, status.Code(err))
	_, err = h.svc.GetCluster(adminContext(context.Background()), &pbv1.GetClusterRequest{})
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
}

// TestClusterSource_AdminGetWaitsForReadinessThenAnswersFromView: the registry
// never delivers; an admin GetCluster(rc-*) waits for the rest of the epoch
// deadline, then answers from the actual (direct-only) view. A non-admin never
// waits for the registry.
func TestClusterSource_AdminGetWaitsForReadinessThenAnswersFromView(t *testing.T) {
	const readyTimeout = time.Second
	h := newCatalogHarness(t, catalogHarnessOptions{agentHoldReady: true, readyTimeout: readyTimeout})

	started := time.Now()
	_, err := h.svc.GetCluster(context.Background(), &pbv1.GetClusterRequest{Name: "ctx-a"})
	require.NoError(t, err)
	assert.Less(t, time.Since(started), readyTimeout/2, "a non-admin must not wait for the registry")

	started = time.Now()
	_, err = h.svc.GetCluster(adminContext(context.Background()), &pbv1.GetClusterRequest{Name: catalogTestAgentKey})
	elapsed := time.Since(started)
	assert.Equal(t, codes.NotFound, status.Code(err), "after the deadline the actual view answers")
	assert.GreaterOrEqual(t, elapsed, readyTimeout/2, "an admin read waits for readiness")
	assert.Less(t, elapsed, catalogTestWait, "the wait is bounded by the epoch deadline")

	list, err := h.svc.ListClusters(adminContext(context.Background()), &pbv1.ListClustersRequest{})
	require.NoError(t, err)
	assert.Len(t, list.GetClusters(), 2, "after the deadline the admin list is the direct part")
}

func TestClusterSource_NotRunningIsUnavailable(t *testing.T) {
	h := newCatalogHarness(t, catalogHarnessOptions{skipRun: true})
	ctx := adminContext(context.Background())

	_, err := h.svc.ListClusters(ctx, &pbv1.ListClustersRequest{})
	assert.Equal(t, codes.Unavailable, status.Code(err), "ListClusters")
	_, err = h.svc.GetCluster(ctx, &pbv1.GetClusterRequest{Name: "ctx-a"})
	assert.Equal(t, codes.Unavailable, status.Code(err), "GetCluster")
	err = h.svc.WatchClusters(&emptypb.Empty{}, newCatalogWatchStream(ctx, 1))
	assert.Equal(t, codes.Unavailable, status.Code(err), "WatchClusters")
}

func TestClusterSource_WatchSnapshotDeltasAndHeartbeatPerViewer(t *testing.T) {
	h := newCatalogHarness(t, catalogHarnessOptions{heartbeatInterval: 50 * time.Millisecond})
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	adminStream := newCatalogWatchStream(adminContext(ctx), 16)
	adminDone := startCatalogWatch(h.svc, adminStream)
	userStream := newCatalogWatchStream(ctx, 16)
	userDone := startCatalogWatch(h.svc, userStream)

	assert.Equal(t, []string{"ctx-a", "ctx-b", catalogTestAgentKey}, snapshotKeys(t, adminStream, 3))
	assert.Equal(t, []string{"ctx-a", "ctx-b"}, snapshotKeys(t, userStream, 2))

	require.NoError(t, h.agentSink.Upsert(
		agentTestEntry(t, catalogTestAgentKey2, "edge", pbv1.ClusterPhase_CLUSTER_PHASE_PENDING),
		pbv1.ClusterUpdate_CHANGE_TYPE_UNSPECIFIED))

	added := nextUpdate(t, adminStream)
	for added.GetAction() == pbv1.ClusterUpdate_HEARTBEAT { // one may have been due first
		added = nextUpdate(t, adminStream)
	}
	assert.Equal(t, pbv1.ClusterUpdate_ADDED, added.GetAction())
	assert.Equal(t, catalogTestAgentKey2, added.GetCluster().GetId())
	assert.Equal(t, pbv1.ClusterPhase_CLUSTER_PHASE_PENDING, added.GetCluster().GetPhase())

	// The non-admin stream receives no agent event: the next message is a heartbeat.
	assert.Equal(t, pbv1.ClusterUpdate_HEARTBEAT, nextUpdate(t, userStream).GetAction())
	assert.Equal(t, pbv1.ClusterUpdate_HEARTBEAT, nextUpdate(t, adminStream).GetAction())

	cancel()
	assert.ErrorIs(t, drainUntilDone(t, adminStream, adminDone), context.Canceled)
	assert.ErrorIs(t, drainUntilDone(t, userStream, userDone), context.Canceled)
}

func TestClusterSource_WatchOverflowIsResourceExhausted(t *testing.T) {
	h := newCatalogHarness(t, catalogHarnessOptions{deltaBufferSize: 1})
	ctx, cancel := context.WithCancel(adminContext(context.Background()))
	t.Cleanup(cancel)
	stream := newCatalogWatchStream(ctx, 0) // unbuffered: the reader controls the pace
	done := startCatalogWatch(h.svc, stream)
	snapshotKeys(t, stream, 3)

	// Nobody reads now: the service blocks in Send and the 1-slot buffer fills.
	for i := 0; i < 4; i++ {
		entry := agentTestEntry(t, catalogTestAgentKey2, "edge", []pbv1.ClusterPhase{
			pbv1.ClusterPhase_CLUSTER_PHASE_PENDING, pbv1.ClusterPhase_CLUSTER_PHASE_ACTIVE,
		}[i%2])
		require.NoError(t, h.agentSink.Upsert(entry, pbv1.ClusterUpdate_CHANGE_TYPE_UNSPECIFIED))
	}
	err := drainUntilDone(t, stream, done)
	assert.Equal(t, codes.ResourceExhausted, status.Code(err), "overflow must end the stream, not drop silently: %v", err)
}

func TestClusterSource_WatchEpochEndIsUnavailable(t *testing.T) {
	h := newCatalogHarness(t, catalogHarnessOptions{})
	stream := newCatalogWatchStream(adminContext(context.Background()), 16)
	done := startCatalogWatch(h.svc, stream)
	snapshotKeys(t, stream, 3)

	h.stop() // the leadership epoch ends
	err := drainUntilDone(t, stream, done)
	assert.Equal(t, codes.Unavailable, status.Code(err), "epoch end: %v", err)
}

// TestClusterSource_PolicyProjectionPerIdentity: two non-admin identities with
// different groups get different lists, snapshots and events; an admin gets
// everything; a policy change gives each open stream its own ADDED / REMOVED
// and nothing to the unaffected.
func TestClusterSource_PolicyProjectionPerIdentity(t *testing.T) {
	h := newCatalogHarness(t, catalogHarnessOptions{})
	h.usePolicy(catalogPolicySnapshot(t, catalogGroupsEntry("ctx-a", "direct", "dev"), catalogGroupsEntry(catalogTestAgentKey, "agent", "dev")))
	dev, ops, adminCtx := catalogIdentityContext("dev"), catalogIdentityContext("ops"), catalogIdentityContext("scout-admins")

	for _, tc := range []struct {
		ctx  context.Context
		want []string
	}{
		{dev, []string{"ctx-a", "ctx-b", catalogTestAgentKey}},
		{ops, []string{"ctx-b"}},
		{adminCtx, []string{"ctx-a", "ctx-b", catalogTestAgentKey}},
	} {
		list, err := h.svc.ListClusters(tc.ctx, &pbv1.ListClustersRequest{})
		require.NoError(t, err)
		assert.Equal(t, tc.want, catalogListIDs(t, list))
	}
	_, err := h.svc.GetCluster(ops, &pbv1.GetClusterRequest{Name: "ctx-a"})
	assert.Equal(t, codes.NotFound, status.Code(err), "an invisible context answers like an absent one")
	_, err = h.svc.GetCluster(ops, &pbv1.GetClusterRequest{Name: catalogTestAgentKey})
	assert.Equal(t, codes.NotFound, status.Code(err))

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	devStream := newCatalogWatchStream(identity.ContextWithIdentity(ctx, "dev", []string{"dev"}), 16)
	devDone := startCatalogWatch(h.svc, devStream)
	opsStream := newCatalogWatchStream(identity.ContextWithIdentity(ctx, "ops", []string{"ops"}), 16)
	opsDone := startCatalogWatch(h.svc, opsStream)
	assert.Equal(t, []string{"ctx-a", "ctx-b", catalogTestAgentKey}, snapshotKeys(t, devStream, 3))
	assert.Equal(t, []string{"ctx-b"}, snapshotKeys(t, opsStream, 1))

	h.catalog.SetPolicy(catalogPolicySnapshot(t, catalogGroupsEntry("ctx-a", "direct", "ops"), catalogGroupsEntry(catalogTestAgentKey, "agent", "dev")))
	removed := nextUpdate(t, devStream)
	assert.Equal(t, pbv1.ClusterUpdate_REMOVED, removed.GetAction())
	assert.Equal(t, "ctx-a", removed.GetCluster().GetId())
	added := nextUpdate(t, opsStream)
	assert.Equal(t, pbv1.ClusterUpdate_ADDED, added.GetAction())
	assert.Equal(t, "ctx-a", added.GetCluster().GetId())

	// The agent's own change reaches only the identity shown it.
	require.NoError(t, h.agentSink.Upsert(agentTestEntry(t, catalogTestAgentKey, "homelab", pbv1.ClusterPhase_CLUSTER_PHASE_ERROR),
		pbv1.ClusterUpdate_CHANGE_TYPE_UNSPECIFIED))
	assert.Equal(t, pbv1.ClusterUpdate_MODIFIED, nextUpdate(t, devStream).GetAction())
	select {
	case update := <-opsStream.updates:
		t.Fatalf("ops got %v", update)
	case <-time.After(50 * time.Millisecond):
	}

	cancel()
	assert.ErrorIs(t, drainUntilDone(t, devStream, devDone), context.Canceled)
	assert.ErrorIs(t, drainUntilDone(t, opsStream, opsDone), context.Canceled)
}

// TestClusterSource_NilVisibilityHidesAgents: hooks with a catalog but no
// visibility fail closed — nobody is an admin.
func TestClusterSource_NilVisibilityHidesAgents(t *testing.T) {
	h := newCatalogHarness(t, catalogHarnessOptions{})
	h.hooks.visibility = nil
	resp, err := h.svc.ListClusters(adminContext(context.Background()), &pbv1.ListClustersRequest{})
	require.NoError(t, err)
	assert.Len(t, resp.GetClusters(), 2)
}

// TestClusterSource_PolicyNotLoadedIsUnavailable: until the policy loads, a
// non-admin's catalog reads fail with Unavailable at the readiness deadline;
// an admin is served.
func TestClusterSource_PolicyNotLoadedIsUnavailable(t *testing.T) {
	h := newCatalogHarness(t, catalogHarnessOptions{readyTimeout: 100 * time.Millisecond})
	h.usePolicy(nil)
	user := catalogIdentityContext("dev")

	_, err := h.svc.ListClusters(user, &pbv1.ListClustersRequest{})
	assert.Equal(t, codes.Unavailable, status.Code(err), "ListClusters")
	_, err = h.svc.GetCluster(user, &pbv1.GetClusterRequest{Name: "ctx-a"})
	assert.Equal(t, codes.Unavailable, status.Code(err), "GetCluster")
	err = h.svc.WatchClusters(&emptypb.Empty{}, newCatalogWatchStream(user, 1))
	assert.Equal(t, codes.Unavailable, status.Code(err), "WatchClusters")

	list, err := h.svc.ListClusters(catalogIdentityContext("scout-admins"), &pbv1.ListClustersRequest{})
	require.NoError(t, err)
	assert.Len(t, list.GetClusters(), 3)
}
