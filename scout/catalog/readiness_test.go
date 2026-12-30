// readiness_test.go covers the per-epoch readiness deadline: admin reads wait
// for the registry source at most until the deadline, non-admin reads never
// wait for it, a late registry snapshot arrives as ADDED, and a catalog not
// running in the current epoch reports "not ready" (→ Unavailable).
package catalog

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
)

const readyTimeout = 300 * time.Millisecond

// startWithSilentRegistry starts a catalog whose registry source has not yet
// delivered its snapshot; the returned sink lets the test deliver it.
func startWithSilentRegistry(t *testing.T) (*runningCatalog, Sink) {
	t.Helper()
	opts := testOptions(t)
	opts.ReadyTimeout = readyTimeout
	directs := newFakeSource(pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT, false, []Entry{direct(t, "homelab")})
	registry := newFakeSource(pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE, true, nil) // no initial Replace
	c := startCatalog(t, opts, directs, registry)
	directs.sink(t)
	return c, registry.sink(t)
}

func TestReadiness_NonAdminNeverWaitsForRegistry(t *testing.T) {
	c, _ := startWithSilentRegistry(t)

	start := time.Now()
	list, err := c.List(context.Background(), nonAdmin)
	require.NoError(t, err)
	_, snapshot, err := c.Subscribe(context.Background(), nonAdmin)
	require.NoError(t, err)
	_, err = c.Get(context.Background(), nonAdmin, "homelab")
	require.NoError(t, err)
	elapsed := time.Since(start)

	assert.Less(t, elapsed, readyTimeout/2, "non-admin reads do not depend on the registry source")
	assert.Len(t, list.GetClusters(), 1)
	assert.Len(t, snapshot, 1)
}

func TestReadiness_AdminWaitsAtMostUntilTheEpochDeadline(t *testing.T) {
	c, registrySink := startWithSilentRegistry(t)

	start := time.Now()
	list, err := c.List(context.Background(), admin)
	elapsed := time.Since(start)
	require.NoError(t, err, "deadline expiry is not an error: the direct part is served")
	assert.GreaterOrEqual(t, elapsed, readyTimeout*8/10)
	assert.Less(t, elapsed, readyTimeout*3)
	assert.Equal(t, []string{"homelab"}, infoKeys(list))

	// The deadline is per epoch, not per call: the next read does not wait again.
	start = time.Now()
	sub, snapshot, err := c.Subscribe(context.Background(), admin)
	require.NoError(t, err)
	defer sub.Close()
	assert.Less(t, time.Since(start), readyTimeout/2)
	assert.Equal(t, []string{"homelab"}, keysOf(snapshot))

	// The late registry snapshot arrives as ADDED.
	require.NoError(t, registrySink.Replace([]Entry{agent(t, uuidA, "homelab", pbv1.ClusterPhase_CLUSTER_PHASE_ACTIVE)}))
	added := next(t, sub)
	assert.Equal(t, pbv1.ClusterUpdate_ADDED, added.GetAction())
	assert.Equal(t, "homelab-agent", added.GetCluster().GetName())
}

func TestReadiness_AdminServedAsSoonAsRegistryIsReady(t *testing.T) {
	c, registrySink := startWithSilentRegistry(t)

	pending := agent(t, uuidA, "edge", pbv1.ClusterPhase_CLUSTER_PHASE_PENDING)
	go func() {
		time.Sleep(readyTimeout / 6)
		_ = registrySink.Replace([]Entry{pending})
	}()
	start := time.Now()
	got, err := c.Get(context.Background(), admin, uuidA)
	require.NoError(t, err)
	assert.Less(t, time.Since(start), readyTimeout*8/10, "no wait past readiness")
	assert.Equal(t, pbv1.ClusterPhase_CLUSTER_PHASE_PENDING, got.GetPhase())
}

func TestReadiness_WaitBoundedByCallerContext(t *testing.T) {
	c, _ := startWithSilentRegistry(t)
	ctx, cancel := context.WithTimeout(context.Background(), readyTimeout/10)
	defer cancel()
	_, err := c.List(ctx, admin)
	assert.ErrorIs(t, err, context.DeadlineExceeded)
}

func TestReadiness_EpochEndWhileWaiting(t *testing.T) {
	c, _ := startWithSilentRegistry(t)
	go func() {
		time.Sleep(readyTimeout / 6)
		c.cancel()
	}()
	err := c.WaitReady(context.Background(), admin)
	assert.ErrorIs(t, err, ErrNotRunning)
}

func TestReadiness_NotRunningIsUnavailable(t *testing.T) {
	c, err := New(testOptions(t), newFakeSource(pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT, false, []Entry{}))
	require.NoError(t, err)
	assert.False(t, c.Running())
	for _, viewer := range []Viewer{admin, nonAdmin} {
		err = c.WaitReady(context.Background(), viewer)
		assert.ErrorIs(t, err, ErrNotRunning)
		assert.Equal(t, codes.Unavailable, status.Code(ToStatus(err)))
	}
}

func TestGet_NotFoundForInvisibleOrUnknown(t *testing.T) {
	c, registrySink := startWithSilentRegistry(t)
	require.NoError(t, registrySink.Replace([]Entry{agent(t, uuidA, "edge", pbv1.ClusterPhase_CLUSTER_PHASE_ACTIVE)}))

	_, err := c.Get(context.Background(), nonAdmin, uuidA)
	assert.ErrorIs(t, err, ErrNotFound, "agent members are invisible to non-admins")
	assert.Equal(t, codes.NotFound, status.Code(ToStatus(err)))
	_, err = c.Get(context.Background(), admin, "rc-unknown")
	assert.ErrorIs(t, err, ErrNotFound)
	got, err := c.Get(context.Background(), admin, uuidA)
	require.NoError(t, err)
	assert.Equal(t, "edge", got.GetName())
}

func infoKeys(list *pbv1.ListClustersResponse) []string {
	keys := make([]string, 0, len(list.GetClusters()))
	for _, info := range list.GetClusters() {
		keys = append(keys, info.GetId())
	}
	return keys
}
