// kubeconfig_source_test.go covers the ClusterManager adapter: event
// pass-through without semantic change, list-level fields, the lossless
// overflow path (resync from ListClusters) and a smoke run against a real
// ClusterManager.
package catalog

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/rest"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/kubernetes"
)

// fakeManager mimics the ClusterManager surface the adapter uses, including
// NotifyWatchers' non-blocking send and overflow signal.
type fakeManager struct {
	mu         sync.Mutex
	clusters   map[string]*kubernetes.Cluster
	current    string
	inProgress bool
	last       time.Time
	watchers   []fakeWatcher
}

type fakeWatcher struct {
	ch       chan<- *pbv1.ClusterUpdate
	overflow chan<- struct{}
}

func newFakeManager(clusters ...*kubernetes.Cluster) *fakeManager {
	f := &fakeManager{clusters: map[string]*kubernetes.Cluster{}}
	for _, c := range clusters {
		f.clusters[c.Context] = c
	}
	return f
}

func (f *fakeManager) ListClusters() []*kubernetes.Cluster {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]*kubernetes.Cluster, 0, len(f.clusters))
	for _, c := range f.clusters {
		out = append(out, c.Clone())
	}
	return out
}

func (f *fakeManager) GetCurrentCluster() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.current
}

func (f *fakeManager) GetValidationState() (bool, time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.inProgress, f.last
}

func (f *fakeManager) RegisterOverflowWatcher(ch chan<- *pbv1.ClusterUpdate, overflow chan<- struct{}) func() {
	f.mu.Lock()
	f.watchers = append(f.watchers, fakeWatcher{ch: ch, overflow: overflow})
	f.mu.Unlock()
	return func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.watchers = nil
	}
}

// set mutates state and notifies, like processValidationResult / the watcher.
func (f *fakeManager) set(cluster *kubernetes.Cluster, action pbv1.ClusterUpdate_Action, changeType pbv1.ClusterUpdate_ChangeType) {
	f.mu.Lock()
	f.clusters[cluster.Context] = cluster
	f.mu.Unlock()
	f.notify(&pbv1.ClusterUpdate{Action: action, ChangeType: changeType, Cluster: kubernetes.DirectClusterProto(cluster)})
}

func (f *fakeManager) remove(key string) {
	f.mu.Lock()
	old := f.clusters[key]
	delete(f.clusters, key)
	f.mu.Unlock()
	f.notify(&pbv1.ClusterUpdate{Action: pbv1.ClusterUpdate_REMOVED, Cluster: kubernetes.DirectClusterProto(old)})
}

func (f *fakeManager) notify(update *pbv1.ClusterUpdate) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, w := range f.watchers {
		select {
		case w.ch <- update:
		default:
			select {
			case w.overflow <- struct{}{}:
			default:
			}
		}
	}
}

func (f *fakeManager) buffered() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.watchers) == 0 {
		return -1
	}
	return len(f.watchers[0].ch)
}

func startKubeconfigCatalog(t *testing.T, manager ClusterManagerSource, bufferSize int) *runningCatalog {
	t.Helper()
	source, err := NewKubeconfigSource(manager, bufferSize, testLogger(t))
	require.NoError(t, err)
	return startCatalog(t, testOptions(t), source)
}

func TestKubeconfigSource_PassThrough(t *testing.T) {
	manager := newFakeManager(directCluster("a"), directCluster("b"))
	manager.current = "b"
	manager.inProgress = true
	manager.last = time.Unix(1_700_000_000, 0)
	c := startKubeconfigCatalog(t, manager, 16)

	list, err := c.List(context.Background(), nonAdmin)
	require.NoError(t, err)
	assert.Equal(t, []string{"a", "b"}, infoKeys(list))
	assert.True(t, list.GetValidationInProgress())
	assert.Equal(t, int64(1_700_000_000), list.GetLastValidation().GetSeconds())
	assert.False(t, list.GetClusters()[0].GetIsActive())
	assert.True(t, list.GetClusters()[1].GetIsActive(), "is_active follows the current context")
	for _, info := range list.GetClusters() {
		assert.Equal(t, pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT, info.GetProvider())
	}

	sub, _ := subscribe(t, c.Catalog, nonAdmin)

	manager.set(directCluster("c"), pbv1.ClusterUpdate_ADDED, pbv1.ClusterUpdate_CHANGE_TYPE_UNSPECIFIED)
	added := next(t, sub)
	assert.Equal(t, pbv1.ClusterUpdate_ADDED, added.GetAction())
	assert.Equal(t, "c", added.GetCluster().GetId())

	unhealthy := directCluster("a")
	unhealthy.Status = pbv1.ClusterStatus_CLUSTER_STATUS_UNHEALTHY
	unhealthy.ErrorMessage = "connection refused"
	for i := 0; i < 2; i++ { // ClusterManager re-notifies a still-UNHEALTHY cluster
		manager.set(unhealthy, pbv1.ClusterUpdate_MODIFIED, pbv1.ClusterUpdate_CHANGE_TYPE_STATUS_ONLY)
		modified := next(t, sub)
		assert.Equal(t, pbv1.ClusterUpdate_MODIFIED, modified.GetAction())
		assert.Equal(t, pbv1.ClusterUpdate_CHANGE_TYPE_STATUS_ONLY, modified.GetChangeType())
		assert.Equal(t, pbv1.ClusterStatus_CLUSTER_STATUS_UNHEALTHY, modified.GetCluster().GetStatus())
		assert.Equal(t, "connection refused", modified.GetCluster().GetErrorMessage())
	}

	manager.remove("b")
	removed := next(t, sub)
	assert.Equal(t, pbv1.ClusterUpdate_REMOVED, removed.GetAction())
	assert.Equal(t, "b", removed.GetCluster().GetId())

	manager.notify(&pbv1.ClusterUpdate{Action: pbv1.ClusterUpdate_HEARTBEAT})
	manager.notify(&pbv1.ClusterUpdate{
		Action:   pbv1.ClusterUpdate_VALIDATION_PROGRESS,
		Progress: &pbv1.ValidationProgress{Done: 3, Total: 4, Kind: pbv1.ValidationPassKind_VALIDATION_PASS_KIND_PERIODIC},
	})
	progress := next(t, sub)
	assert.Equal(t, pbv1.ClusterUpdate_VALIDATION_PROGRESS, progress.GetAction())
	assert.Equal(t, int32(3), progress.GetProgress().GetDone())
	assert.Equal(t, pbv1.ValidationPassKind_VALIDATION_PASS_KIND_PERIODIC, progress.GetProgress().GetKind())
	expectQuiet(t, sub)
}

// TestKubeconfigSource_OverflowResyncIsLossless blocks the adapter inside the
// catalog (the test holds the catalog lock), overflows its one-slot buffer so
// ClusterManager drops updates, and requires the subscriber to converge on
// ClusterManager's real state anyway: the drop is recovered by the resync.
func TestKubeconfigSource_OverflowResyncIsLossless(t *testing.T) {
	manager := newFakeManager(directCluster("a"), directCluster("b"))
	c := startKubeconfigCatalog(t, manager, 1)
	sub, snapshot := subscribe(t, c.Catalog, nonAdmin)
	state := map[string]*pbv1.Cluster{}
	for _, record := range snapshot {
		state[record.GetId()] = record
	}

	c.mu.Lock() // the adapter will block in its next Sink call
	v1 := directCluster("a")
	v1.Version = "v1"
	manager.set(v1, pbv1.ClusterUpdate_MODIFIED, pbv1.ClusterUpdate_CHANGE_TYPE_STATUS_ONLY)
	require.Eventually(t, func() bool { return manager.buffered() == 0 }, testWait, time.Millisecond,
		"the adapter took v1 and is now blocked on the catalog lock")
	v2 := directCluster("a")
	v2.Version = "v2"
	// v2 fills the one-slot buffer; the next two are dropped and signaled.
	manager.set(v2, pbv1.ClusterUpdate_MODIFIED, pbv1.ClusterUpdate_CHANGE_TYPE_STATUS_ONLY)
	manager.remove("b")
	manager.set(directCluster("c"), pbv1.ClusterUpdate_ADDED, pbv1.ClusterUpdate_CHANGE_TYPE_UNSPECIFIED)
	c.mu.Unlock()

	require.Eventually(t, func() bool {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		defer cancel()
		for {
			update, err := sub.Next(ctx, nil)
			if err != nil {
				break
			}
			switch update.GetAction() {
			case pbv1.ClusterUpdate_ADDED, pbv1.ClusterUpdate_MODIFIED:
				state[update.GetCluster().GetId()] = update.GetCluster()
			case pbv1.ClusterUpdate_REMOVED:
				delete(state, update.GetCluster().GetId())
			}
		}
		_, hasB := state["b"]
		_, hasC := state["c"]
		return !hasB && hasC && state["a"].GetVersion() == "v2"
	}, testWait, 10*time.Millisecond, "subscriber converges on ClusterManager's state after the overflow")
	assert.NoError(t, sub.Err(), "an internal overflow never terminates subscribers")

	list, err := c.List(context.Background(), nonAdmin)
	require.NoError(t, err)
	assert.Equal(t, []string{"a", "c"}, infoKeys(list))
}

// TestKubeconfigSource_RealClusterManager runs the adapter against a real
// (embedded-config) ClusterManager: snapshot, the single direct projection and
// NotifyWatchers pass-through through RegisterOverflowWatcher.
func TestKubeconfigSource_RealClusterManager(t *testing.T) {
	manager, err := kubernetes.NewClusterManagerWithConfig(&rest.Config{Host: "https://127.0.0.1:1"}, "embedded")
	require.NoError(t, err)
	t.Cleanup(func() { _ = manager.Stop() })
	c := startKubeconfigCatalog(t, manager, 8)

	list, err := c.List(context.Background(), nonAdmin)
	require.NoError(t, err)
	require.Len(t, list.GetClusters(), 1)
	info := list.GetClusters()[0]
	assert.Equal(t, "embedded", info.GetId())
	assert.Equal(t, pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT, info.GetProvider())
	assert.True(t, info.GetIsActive())

	sub, _ := subscribe(t, c.Catalog, nonAdmin)
	record := &pbv1.Cluster{Id: "embedded", Context: "embedded", Name: "embedded",
		Status: pbv1.ClusterStatus_CLUSTER_STATUS_UNHEALTHY, Provider: pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT}
	manager.NotifyWatchers(&pbv1.ClusterUpdate{Action: pbv1.ClusterUpdate_MODIFIED, ChangeType: pbv1.ClusterUpdate_CHANGE_TYPE_STATUS_ONLY, Cluster: record})
	update := next(t, sub)
	assert.Equal(t, pbv1.ClusterUpdate_MODIFIED, update.GetAction())
	assert.Equal(t, pbv1.ClusterStatus_CLUSTER_STATUS_UNHEALTHY, update.GetCluster().GetStatus())
}

func TestNewKubeconfigSource_Validates(t *testing.T) {
	logger := testLogger(t)
	_, err := NewKubeconfigSource(nil, 1, logger)
	assert.Error(t, err)
	_, err = NewKubeconfigSource(newFakeManager(), 0, logger)
	assert.Error(t, err)
	_, err = NewKubeconfigSource(newFakeManager(), 1, nil)
	assert.Error(t, err)
}
