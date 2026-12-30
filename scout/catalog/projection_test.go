// projection_test.go pins field parity of a direct member across every
// catalog output — List, Get, the Watch snapshot and a Watch event — all built
// from the single kubernetes.DirectClusterProto projection with provider=DIRECT.
package catalog

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/kubernetes"
)

func TestDirectProjection_ParityAcrossListGetWatch(t *testing.T) {
	cluster := directCluster("ctx-a")
	cluster.Version = "v1.33.0"
	cluster.LastCheck = time.Unix(1_700_000_000, 7)
	cluster.ErrorMessage = "boom"
	cluster.Reason = pbv1.ClusterStatusReason_CLUSTER_STATUS_REASON_NEEDS_AUTH
	manager := newFakeManager(cluster)
	manager.current = "ctx-a"
	c := startKubeconfigCatalog(t, manager, 8)

	list, err := c.List(context.Background(), nonAdmin)
	require.NoError(t, err)
	require.Len(t, list.GetClusters(), 1)
	fromList := list.GetClusters()[0]
	fromGet, err := c.Get(context.Background(), nonAdmin, "ctx-a")
	require.NoError(t, err)
	sub, snapshot := subscribe(t, c.Catalog, nonAdmin)
	require.Len(t, snapshot, 1)
	manager.set(cluster, pbv1.ClusterUpdate_MODIFIED, pbv1.ClusterUpdate_CHANGE_TYPE_STATUS_ONLY)
	event := next(t, sub).GetCluster()

	want := kubernetes.DirectClusterInfo(cluster, true)
	assert.Equal(t, pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT, want.GetProvider())
	for name, got := range map[string]*pbv1.ClusterInfo{
		"list":     fromList,
		"get":      fromGet,
		"snapshot": kubernetes.ClusterInfoFromProto(snapshot[0], true),
		"event":    kubernetes.ClusterInfoFromProto(event, true),
	} {
		assert.True(t, proto.Equal(want, got), "%s differs:\nwant %v\ngot  %v", name, want, got)
	}
}
