// clusters_harness_test.go holds the harness of the clusterHooks tests:
// a real catalog.Catalog over
// in-memory sources, the core's ClusterService / DiscoveryService with the
// hooks attached, a viewer chosen through the request context, visibility policy
// snapshots, a fake agent discovery-cache backend over real
// kubernetes.DiscoveryCache objects (production notifier behavior), and
// channel-backed stream doubles.
package hub

import (
	"context"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/emptypb"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8sfake "k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/catalog"
	"vortilis.com/vorpilot/internal/enterprise/oidcconfig"
	"vortilis.com/vorpilot/internal/enterprise/visibility"
	"vortilis.com/vorpilot/internal/identity"
	"vortilis.com/vorpilot/internal/kubernetes"
	"vortilis.com/vorpilot/internal/service"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

const (
	catalogTestAgentKey  = "rc-3f2b9c1e-0000-4000-8000-000000000001"
	catalogTestAgentKey2 = "rc-3f2b9c1e-0000-4000-8000-000000000002"
	catalogTestWait      = 3 * time.Second
	catalogTestNoWait    = time.Hour // heartbeat interval that never fires

	discoveryTestHeartbeat = 5 * time.Millisecond
)

// --- in-memory catalog sources ---

// catalogTestSource publishes its initial entries (unless holdReady) and
// hands its Sink to the test for later changes.
type catalogTestSource struct {
	descriptor catalog.SourceDescriptor
	initial    []catalog.Entry
	holdReady  bool
	sinks      chan catalog.Sink
}

func (s *catalogTestSource) Descriptor() catalog.SourceDescriptor { return s.descriptor }

func (s *catalogTestSource) Run(ctx context.Context, sink catalog.Sink) error {
	if !s.holdReady {
		if err := sink.Replace(s.initial); err != nil {
			return err
		}
	}
	s.sinks <- sink
	<-ctx.Done()
	return ctx.Err()
}

// catalogTestDirectSource also owns the list-level fields (ListMetadata).
type catalogTestDirectSource struct {
	catalogTestSource
	activeKey      string
	validating     bool
	lastValidation time.Time
}

func (s *catalogTestDirectSource) ValidationState() (bool, time.Time) {
	return s.validating, s.lastValidation
}

func (s *catalogTestDirectSource) ActiveKey() string { return s.activeKey }

func directTestEntry(t *testing.T, contextName, name string) catalog.Entry {
	t.Helper()
	entry, err := catalog.DirectEntry(kubernetes.DirectClusterProto(&kubernetes.Cluster{
		Name: name, Context: contextName, Server: "https://" + name + ".example:6443",
		Status: pbv1.ClusterStatus_CLUSTER_STATUS_HEALTHY,
	}))
	require.NoError(t, err)
	return entry
}

func agentTestEntry(t *testing.T, key, displayName string, phase pbv1.ClusterPhase) catalog.Entry {
	t.Helper()
	entry, err := catalog.AgentEntry(catalog.AgentRecord{ClusterID: key, DisplayName: displayName, Phase: phase})
	require.NoError(t, err)
	return entry
}

func receiveSink(t *testing.T, sinks <-chan catalog.Sink) catalog.Sink {
	t.Helper()
	select {
	case sink := <-sinks:
		return sink
	case <-time.After(catalogTestWait):
		t.Fatal("catalog source did not start")
		return nil
	}
}

// --- viewer selection through the request context ---

type catalogTestAdminKey struct{}

func adminContext(ctx context.Context) context.Context {
	return context.WithValue(ctx, catalogTestAdminKey{}, true)
}

func catalogTestVisibility(ctx context.Context) catalog.Viewer {
	admin, _ := ctx.Value(catalogTestAdminKey{}).(bool)
	return catalog.AdminOnlyAgents(admin)
}

// --- visibility policy ---

var catalogPolicyOIDC = oidcconfig.ForAdminGroups("scout-admins")

// catalogPolicyRevision makes every fixture snapshot a distinct revision.
var catalogPolicyRevision atomic.Uint64

// catalogIdentityContext is a request context carrying a verified OIDC identity.
func catalogIdentityContext(groups ...string) context.Context {
	return identity.ContextWithIdentity(context.Background(), "user", groups)
}

// catalogPolicySnapshot returns the loaded snapshot of a document whose
// clusters object holds entries (raw JSON members, e.g. `"ctx-a":{...}`), read
// by a visibility.Store from a fake clientset — the only way the leaf package
// publishes one.
func catalogPolicySnapshot(t *testing.T, entries ...string) *visibility.Snapshot {
	t.Helper()
	document := `{"schemaVersion":1,"clusters":{` + strings.Join(entries, ",") + `}}`
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name: visibility.SecretName, Namespace: "scout-system",
			ResourceVersion: strconv.FormatUint(catalogPolicyRevision.Add(1), 10),
		},
		Data: map[string][]byte{visibility.DataKey: []byte(document)},
	}
	store, err := visibility.NewStore(k8sfake.NewClientset(secret), "scout-system", visibility.Options{
		WatchRetryMin: time.Millisecond, WatchRetryMax: 10 * time.Millisecond, WriteTimeout: time.Second,
	})
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		store.Run(ctx)
	}()
	require.Eventually(t, func() bool { return store.Snapshot().Loaded() }, catalogTestWait, time.Millisecond)
	snapshot := store.Snapshot()
	cancel()
	<-done
	return snapshot
}

// catalogGroupsEntry is one document entry `"id":{"provider":…,"mode":"groups",…}`.
func catalogGroupsEntry(id, provider string, groups ...string) string {
	return `"` + id + `":{"provider":"` + provider + `","mode":"groups","groups":["` + strings.Join(groups, `","`) + `"]}`
}

// --- the cluster harness ---

type catalogHarnessOptions struct {
	agentHoldReady    bool
	readyTimeout      time.Duration
	deltaBufferSize   int
	heartbeatInterval time.Duration
	skipRun           bool
	// health enables the catalog's agent health monitor with short
	// timers; nil leaves agent members UNKNOWN.
	health catalog.HealthClients
	// clusters is what DirectCount reads (nil: the kubeconfig source's two).
	clusters kubeconfigClusters
}

// catalogHarness is a ClusterService served by clusterHooks over a catalog of
// two kubeconfig contexts (ctx-a, ctx-b; ctx-b current) and one ACTIVE agent.
type catalogHarness struct {
	svc       *service.ClusterService
	hooks     *clusterHooks
	catalog   *catalog.Catalog
	direct    *catalogTestDirectSource
	agent     *catalogTestSource
	agentSink catalog.Sink
	stop      func()
}

func newCatalogHarness(t *testing.T, opts catalogHarnessOptions) *catalogHarness {
	t.Helper()
	if opts.readyTimeout == 0 {
		opts.readyTimeout = catalogTestWait
	}
	if opts.deltaBufferSize == 0 {
		opts.deltaBufferSize = 64
	}
	if opts.heartbeatInterval == 0 {
		opts.heartbeatInterval = catalogTestNoWait
	}
	if opts.clusters == nil {
		opts.clusters = harnessKubeconfig{"ctx-a", "ctx-b"}
	}
	log := quietLogger(t)

	h := &catalogHarness{
		direct: &catalogTestDirectSource{
			catalogTestSource: catalogTestSource{
				descriptor: catalog.SourceDescriptor{Name: "kubeconfig", Provider: pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT},
				initial:    []catalog.Entry{directTestEntry(t, "ctx-a", "a"), directTestEntry(t, "ctx-b", "b")},
				sinks:      make(chan catalog.Sink, 1),
			},
			activeKey: "ctx-b", validating: true, lastValidation: time.Unix(1700000000, 0).UTC(),
		},
		agent: &catalogTestSource{
			descriptor: catalog.SourceDescriptor{Name: "registry", Provider: pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE, SuppressUnchangedModified: true},
			initial:    []catalog.Entry{agentTestEntry(t, catalogTestAgentKey, "homelab", pbv1.ClusterPhase_CLUSTER_PHASE_ACTIVE)},
			holdReady:  opts.agentHoldReady,
			sinks:      make(chan catalog.Sink, 1),
		},
	}
	catalogOptions := catalog.Options{ReadyTimeout: opts.readyTimeout, DeltaBufferSize: opts.deltaBufferSize, Logger: log}
	if opts.health != nil {
		catalogOptions.Health = catalog.HealthOptions{
			Clients: opts.health, Interval: time.Hour, RetryInterval: time.Hour, DegradedAfter: 1,
			UnhealthyAfter: time.Hour, Freshness: time.Hour, ProbeTimeout: catalogTestWait, Parallelism: 2,
			ManualMinInterval: time.Millisecond,
		}
	}
	var err error
	h.catalog, err = catalog.New(catalogOptions, h.direct, h.agent)
	require.NoError(t, err)
	h.svc = service.NewClusterService(nil, nil, opts.heartbeatInterval, nil, log)
	h.hooks = &clusterHooks{
		catalog: h.catalog, visibility: catalogTestVisibility, agentKeys: true, clusters: opts.clusters, log: log,
	}
	h.hooks.attach(h.svc)
	h.stop = func() {}
	if opts.skipRun {
		return h
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = h.catalog.Run(ctx)
	}()
	var once sync.Once
	h.stop = func() { once.Do(func() { cancel(); <-done }) }
	t.Cleanup(h.stop)
	receiveSink(t, h.direct.sinks)
	h.agentSink = receiveSink(t, h.agent.sinks)
	return h
}

// usePolicy switches the hooks to the policy viewer, as production does with a
// visibility Store, and installs policy (nil: none — the policy stays "not
// loaded").
func (h *catalogHarness) usePolicy(policy *visibility.Snapshot) catalog.Visibility {
	h.hooks.visibility = catalogVisibility(h.catalog, catalogPolicyOIDC, true)
	if policy != nil {
		h.catalog.SetPolicy(policy)
	}
	return h.hooks.visibility
}

// harnessKubeconfig is a kubeconfig of the given contexts, for DirectCount.
type harnessKubeconfig []string

func (k harnessKubeconfig) ListClusters() []*kubernetes.Cluster {
	clusters := make([]*kubernetes.Cluster, 0, len(k))
	for _, name := range k {
		clusters = append(clusters, &kubernetes.Cluster{Name: name, Context: name})
	}
	return clusters
}

// --- WatchClusters stream double ---

type catalogWatchStream struct {
	grpc.ServerStream
	ctx     context.Context
	updates chan *pbv1.ClusterUpdate
}

func newCatalogWatchStream(ctx context.Context, buffer int) *catalogWatchStream {
	return &catalogWatchStream{ctx: ctx, updates: make(chan *pbv1.ClusterUpdate, buffer)}
}

func (s *catalogWatchStream) Context() context.Context { return s.ctx }

func (s *catalogWatchStream) Send(update *pbv1.ClusterUpdate) error {
	select {
	case s.updates <- update:
		return nil
	case <-s.ctx.Done():
		return s.ctx.Err()
	}
}

func startCatalogWatch(svc *service.ClusterService, stream *catalogWatchStream) <-chan error {
	result := make(chan error, 1)
	go func() { result <- svc.WatchClusters(&emptypb.Empty{}, stream) }()
	return result
}

func nextUpdate(t *testing.T, stream *catalogWatchStream) *pbv1.ClusterUpdate {
	t.Helper()
	select {
	case update := <-stream.updates:
		return update
	case <-time.After(catalogTestWait):
		t.Fatal("no WatchClusters update")
		return nil
	}
}

func snapshotKeys(t *testing.T, stream *catalogWatchStream, count int) []string {
	t.Helper()
	keys := make([]string, 0, count)
	for i := 0; i < count; i++ {
		update := nextUpdate(t, stream)
		require.Equal(t, pbv1.ClusterUpdate_ADDED, update.GetAction())
		keys = append(keys, update.GetCluster().GetId())
	}
	return keys
}

// drainUntilDone reads updates until the watch returns and yields its error.
func drainUntilDone(t *testing.T, stream *catalogWatchStream, result <-chan error) error {
	t.Helper()
	deadline := time.After(catalogTestWait)
	for {
		select {
		case err := <-result:
			return err
		case <-stream.updates:
		case <-deadline:
			t.Fatal("WatchClusters did not end")
			return nil
		}
	}
}

// --- the discovery harness ---

type fixedDiscovery []*metav1.APIResourceList

func (f fixedDiscovery) ServerPreferredResources() ([]*metav1.APIResourceList, error) { return f, nil }

var agentDiscoveryResources = fixedDiscovery{{
	GroupVersion: "v1",
	APIResources: []metav1.APIResource{
		{Name: "pods", Kind: "Pod", Namespaced: true, Verbs: []string{"get", "list", "watch"}},
		{Name: "namespaces", Kind: "Namespace", Verbs: []string{"get", "list"}},
	},
}}

// discoveryTestCaches implements catalog.DiscoveryCaches. Fills go through
// NewDiscoveryClient — the populator's only fetch path in production.
type discoveryTestCaches struct {
	logger *logpkg.Logger

	mu      sync.Mutex
	caches  map[string]*kubernetes.DiscoveryCache
	fetches map[string]int
}

func (f *discoveryTestCaches) NewDiscoveryClient(_ context.Context, key string) (kubernetes.DiscoveryClient, error) {
	return &discoveryTestClient{caches: f, key: key}, nil
}

// discoveryTestClient answers every Fetch with agentDiscoveryResources and
// counts it on its discoveryTestCaches. It holds no transport.
type discoveryTestClient struct {
	caches *discoveryTestCaches
	key    string
}

func (c *discoveryTestClient) Fetch(ctx context.Context) (*kubernetes.DiscoverySnapshot, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c.caches.mu.Lock()
	c.caches.fetches[c.key]++
	c.caches.mu.Unlock()
	return kubernetes.FetchDiscoverySnapshot(c.key, agentDiscoveryResources, c.caches.logger)
}

func (*discoveryTestClient) Close() {}

func (f *discoveryTestCaches) InstallRemoteDiscovery(key string, snapshot *kubernetes.DiscoverySnapshot) *kubernetes.DiscoveryCache {
	f.mu.Lock()
	defer f.mu.Unlock()
	cache := f.caches[key]
	if cache == nil {
		cache = kubernetes.NewDiscoveryCache(key, f.logger)
		cache.SetNotifier(kubernetes.NewDiscoveryNotifier(key, time.Millisecond, f.logger))
		f.caches[key] = cache
	}
	cache.ApplySnapshot(snapshot)
	return cache
}

func (f *discoveryTestCaches) LookupRemoteDiscoveryCache(key string) (*kubernetes.DiscoveryCache, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	cache, ok := f.caches[key]
	return cache, ok
}

func (f *discoveryTestCaches) RemoveRemoteDiscoveryCache(key string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if cache, ok := f.caches[key]; ok {
		cache.GetNotifier().Stop()
	}
	delete(f.caches, key)
}

func (f *discoveryTestCaches) has(key string) bool {
	_, ok := f.LookupRemoteDiscoveryCache(key)
	return ok
}

func (f *discoveryTestCaches) fetchCount(key string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.fetches[key]
}

// directDiscoveryCache is the core's cache path for kubeconfig contexts: one
// cache for every key; no REST config is ever needed by these tests.
type directDiscoveryCache struct{ cache *kubernetes.DiscoveryCache }

func (d directDiscoveryCache) GetOrCreateDiscoveryCache(string) *kubernetes.DiscoveryCache {
	return d.cache
}

func (directDiscoveryCache) GetRestConfigForContext(string) (*rest.Config, error) { return nil, nil }

func (directDiscoveryCache) GetCallerRestConfig(context.Context, string) (*rest.Config, error) {
	return nil, nil
}

func (directDiscoveryCache) GetExecRestConfig(context.Context, string, kubernetes.ExecIntent) (*rest.Config, error) {
	return nil, nil
}

// discoveryHarness is a DiscoveryService served by clusterHooks over a running
// catalog of one kubeconfig context (ctx-a) and one agent.
type discoveryHarness struct {
	svc       *service.DiscoveryService
	hooks     *clusterHooks
	caches    *discoveryTestCaches
	catalog   *catalog.Catalog
	agentSink catalog.Sink
	stop      func()
}

type discoveryHarnessOptions struct {
	agentPhase     pbv1.ClusterPhase
	agentHoldReady bool
	readyTimeout   time.Duration
	skipRun        bool
}

func newDiscoveryHarness(t *testing.T, opts discoveryHarnessOptions) *discoveryHarness {
	t.Helper()
	if opts.readyTimeout == 0 {
		opts.readyTimeout = catalogTestWait
	}
	log := quietLogger(t)

	direct := &catalogTestSource{
		descriptor: catalog.SourceDescriptor{Name: "kubeconfig", Provider: pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT},
		initial:    []catalog.Entry{directTestEntry(t, "ctx-a", "a")},
		sinks:      make(chan catalog.Sink, 1),
	}
	agent := &catalogTestSource{
		descriptor: catalog.SourceDescriptor{Name: "registry", Provider: pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE, SuppressUnchangedModified: true},
		initial:    []catalog.Entry{agentTestEntry(t, catalogTestAgentKey, "homelab", opts.agentPhase)},
		holdReady:  opts.agentHoldReady,
		sinks:      make(chan catalog.Sink, 1),
	}
	h := &discoveryHarness{
		caches: &discoveryTestCaches{logger: log, caches: map[string]*kubernetes.DiscoveryCache{}, fetches: map[string]int{}},
		stop:   func() {},
	}
	directCache := kubernetes.NewDiscoveryCache("ctx-a", log)
	directCache.SetNotifier(kubernetes.NewDiscoveryNotifier("ctx-a", time.Millisecond, log))
	var err error
	h.catalog, err = catalog.New(catalog.Options{
		ReadyTimeout: opts.readyTimeout, DeltaBufferSize: 64, Logger: log,
		Discovery: catalog.DiscoveryOptions{Caches: h.caches, Parallelism: 2, RetryMin: time.Millisecond, RetryMax: 5 * time.Millisecond},
	}, direct, agent)
	require.NoError(t, err)
	h.svc = service.NewDiscoveryService(directDiscoveryCache{cache: directCache}, nil, discoveryTestHeartbeat, log)
	h.hooks = &clusterHooks{
		catalog: h.catalog, visibility: catalogTestVisibility, agentKeys: true, clusters: harnessKubeconfig{"ctx-a"},
		discovery: h.svc, log: log,
	}
	h.hooks.attach(service.NewClusterService(nil, nil, catalogTestNoWait, nil, log))
	if opts.skipRun {
		return h
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = h.catalog.Run(ctx)
	}()
	var once sync.Once
	h.stop = func() { once.Do(func() { cancel(); <-done }) }
	t.Cleanup(h.stop)
	receiveSink(t, direct.sinks)
	h.agentSink = receiveSink(t, agent.sinks)
	return h
}

// usePolicy switches the hooks to the policy viewer (see catalogHarness).
func (h *discoveryHarness) usePolicy(policy *visibility.Snapshot) catalog.Visibility {
	h.hooks.visibility = catalogVisibility(h.catalog, catalogPolicyOIDC, true)
	if policy != nil {
		h.catalog.SetPolicy(policy)
	}
	return h.hooks.visibility
}

func (h *discoveryHarness) setAgentPhase(t *testing.T, phase pbv1.ClusterPhase) {
	t.Helper()
	require.NoError(t, h.agentSink.Upsert(agentTestEntry(t, catalogTestAgentKey, "homelab", phase), pbv1.ClusterUpdate_CHANGE_TYPE_UNSPECIFIED))
}

// discoveryStream is a WatchKubernetesApiDiscovery stream double.
type discoveryStream struct {
	grpc.ServerStream
	ctx       context.Context
	snapshots chan *pbv1.ApiDiscoverySnapshot
}

func (s *discoveryStream) Context() context.Context { return s.ctx }

func (s *discoveryStream) Send(snapshot *pbv1.ApiDiscoverySnapshot) error {
	select {
	case s.snapshots <- snapshot:
		return nil
	case <-s.ctx.Done():
		return s.ctx.Err()
	}
}

// runningDiscovery is one open WatchKubernetesApiDiscovery call.
type runningDiscovery struct {
	stream *discoveryStream
	result chan error
	cancel context.CancelFunc
}

func startDiscoveryWatch(t *testing.T, svc *service.DiscoveryService, ctx context.Context, clusterID string) *runningDiscovery {
	t.Helper()
	ctx, cancel := context.WithCancel(ctx)
	run := &runningDiscovery{
		stream: &discoveryStream{ctx: ctx, snapshots: make(chan *pbv1.ApiDiscoverySnapshot, 1024)},
		result: make(chan error, 1),
		cancel: cancel,
	}
	go func() {
		run.result <- svc.WatchKubernetesApiDiscovery(&pbv1.WatchApiDiscoveryRequest{ClusterId: clusterID}, run.stream)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-run.result:
		case <-time.After(catalogTestWait):
			t.Error("WatchKubernetesApiDiscovery did not return after cancel")
		}
	})
	return run
}

// nextData skips heartbeats and returns the next data snapshot.
func (r *runningDiscovery) nextData(t *testing.T) *pbv1.ApiDiscoverySnapshot {
	t.Helper()
	deadline := time.After(catalogTestWait)
	for {
		select {
		case snapshot := <-r.stream.snapshots:
			if !snapshot.GetIsHeartbeat() {
				return snapshot
			}
		case err := <-r.result:
			t.Fatalf("stream ended (%v) while waiting for a snapshot", err)
			return nil
		case <-deadline:
			t.Fatal("no discovery snapshot")
			return nil
		}
	}
}

// nextWithResources skips heartbeats and snapshots whose emptiness differs
// from want (e.g. a debounced duplicate of the previous state).
func (r *runningDiscovery) nextWithResources(t *testing.T, nonEmpty bool) *pbv1.ApiDiscoverySnapshot {
	t.Helper()
	for {
		snapshot := r.nextData(t)
		if (len(snapshot.GetResources()) > 0) == nonEmpty {
			return snapshot
		}
	}
}

// expectHeartbeats asserts the stream stays open and keeps sending heartbeats
// (and no data snapshot) for a few intervals.
func (r *runningDiscovery) expectHeartbeats(t *testing.T, count int) {
	t.Helper()
	deadline := time.After(catalogTestWait)
	for seen := 0; seen < count; {
		select {
		case snapshot := <-r.stream.snapshots:
			require.True(t, snapshot.GetIsHeartbeat(), "unexpected data snapshot %v", snapshot)
			seen++
		case err := <-r.result:
			t.Fatalf("stream ended (%v), want it alive", err)
		case <-deadline:
			t.Fatal("no heartbeat")
		}
	}
}

// awaitEnd drains the stream until the call returns and yields its error.
func (r *runningDiscovery) awaitEnd(t *testing.T) error {
	t.Helper()
	deadline := time.After(catalogTestWait)
	for {
		select {
		case err := <-r.result:
			r.result <- err // keep it for the cleanup
			return err
		case <-r.stream.snapshots:
		case <-deadline:
			t.Fatal("WatchKubernetesApiDiscovery did not end")
			return nil
		}
	}
}
