// discovery_helpers_test.go holds the fixtures of the discovery seam tests: a
// fake DiscoveryCaches over real kubernetes.DiscoveryCache objects (so the
// notifier behavior is the production one) with controllable fetches and a
// counting discovery-client builder, and a catalog started with a direct and
// an agent fake source.
package catalog

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/kubernetes"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

var errTunnelDown = errors.New("tunnel down")

// staticDiscovery answers ServerPreferredResources with a fixed list.
type staticDiscovery []*metav1.APIResourceList

func (s staticDiscovery) ServerPreferredResources() ([]*metav1.APIResourceList, error) {
	return s, nil
}

var twoResources = staticDiscovery{{
	GroupVersion: "v1",
	APIResources: []metav1.APIResource{
		{Name: "pods", Kind: "Pod", Namespaced: true, Verbs: []string{"get", "list"}},
		{Name: "nodes", Kind: "Node", Verbs: []string{"get", "list"}},
	},
}}

// fakeCaches implements DiscoveryCaches; NewDiscoveryClient is the counting
// constructor seam of the reusable clients. fetchHook, when set, decides every
// fetch (it may block on ctx); otherwise fetches succeed with twoResources.
type fakeCaches struct {
	t      *testing.T
	logger *logpkg.Logger

	mu          sync.Mutex
	caches      map[string]*kubernetes.DiscoveryCache
	fetchHook   func(ctx context.Context, key string) error
	fetches     map[string]int
	inFlight    int
	maxInFlight int
	installs    map[string]int
	removals    map[string]int
	builds      map[string]int // NewDiscoveryClient calls
	closes      map[string]int // first Close of a built client
}

func newFakeCaches(t *testing.T) *fakeCaches {
	return &fakeCaches{
		t: t, logger: testLogger(t),
		caches: map[string]*kubernetes.DiscoveryCache{}, fetches: map[string]int{},
		installs: map[string]int{}, removals: map[string]int{},
		builds: map[string]int{}, closes: map[string]int{},
	}
}

func (f *fakeCaches) setFetchHook(hook func(ctx context.Context, key string) error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fetchHook = hook
}

// NewDiscoveryClient is the constructor seam: every call is one transport the
// production builder would create.
func (f *fakeCaches) NewDiscoveryClient(_ context.Context, key string) (kubernetes.DiscoveryClient, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.builds[key]++
	return &fakeDiscoveryClient{caches: f, key: key}, nil
}

// liveClients is the number of built clients of key not closed yet.
func (f *fakeCaches) liveClients(key string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.builds[key] - f.closes[key]
}

// fakeDiscoveryClient fails the test when used after Close.
type fakeDiscoveryClient struct {
	caches *fakeCaches
	key    string
	closed bool // guarded by caches.mu
}

func (c *fakeDiscoveryClient) Fetch(ctx context.Context) (*kubernetes.DiscoverySnapshot, error) {
	c.caches.mu.Lock()
	closed := c.closed
	c.caches.mu.Unlock()
	if closed {
		c.caches.t.Errorf("discovery client of %s used after Close", c.key)
	}
	return c.caches.fetch(ctx, c.key)
}

func (c *fakeDiscoveryClient) Close() {
	c.caches.mu.Lock()
	defer c.caches.mu.Unlock()
	if !c.closed {
		c.closed = true
		c.caches.closes[c.key]++
	}
}

// fetch is the body of every fakeDiscoveryClient.Fetch: it counts fetches and
// their concurrency across all clients of the fake.
func (f *fakeCaches) fetch(ctx context.Context, key string) (*kubernetes.DiscoverySnapshot, error) {
	f.mu.Lock()
	f.fetches[key]++
	f.inFlight++
	if f.inFlight > f.maxInFlight {
		f.maxInFlight = f.inFlight
	}
	hook := f.fetchHook
	f.mu.Unlock()
	defer func() {
		f.mu.Lock()
		f.inFlight--
		f.mu.Unlock()
	}()
	if hook != nil {
		if err := hook(ctx, key); err != nil {
			return nil, err
		}
	}
	return kubernetes.FetchDiscoverySnapshot(key, twoResources, f.logger)
}

func (f *fakeCaches) InstallRemoteDiscovery(key string, snapshot *kubernetes.DiscoverySnapshot) *kubernetes.DiscoveryCache {
	f.mu.Lock()
	defer f.mu.Unlock()
	cache := f.caches[key]
	if cache == nil {
		cache = kubernetes.NewDiscoveryCache(key, f.logger)
		cache.SetNotifier(kubernetes.NewDiscoveryNotifier(key, time.Millisecond, f.logger))
		f.caches[key] = cache
	}
	f.installs[key]++
	cache.ApplySnapshot(snapshot)
	return cache
}

func (f *fakeCaches) LookupRemoteDiscoveryCache(key string) (*kubernetes.DiscoveryCache, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	cache, ok := f.caches[key]
	return cache, ok
}

func (f *fakeCaches) RemoveRemoteDiscoveryCache(key string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if cache, ok := f.caches[key]; ok {
		cache.GetNotifier().Stop()
	}
	delete(f.caches, key)
	f.removals[key]++
}

func (f *fakeCaches) has(key string) bool {
	_, ok := f.LookupRemoteDiscoveryCache(key)
	return ok
}

func (f *fakeCaches) count(counter map[string]int, key string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return counter[key]
}

func (f *fakeCaches) fetchCount(key string) int { return f.count(f.fetches, key) }

func (f *fakeCaches) peakInFlight() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.maxInFlight
}

// discoveryCatalog is a running catalog with a direct and an agent source and
// a fake cache backend.
type discoveryCatalog struct {
	*runningCatalog
	caches *fakeCaches
	agents Sink
}

func discoveryOptions(t *testing.T, caches DiscoveryCaches, parallelism int) Options {
	opts := testOptions(t)
	opts.Discovery = DiscoveryOptions{
		Caches: caches, Parallelism: parallelism, RetryMin: time.Millisecond, RetryMax: 5 * time.Millisecond,
	}
	return opts
}

func startDiscoveryCatalog(t *testing.T, opts Options, agents ...Entry) *discoveryCatalog {
	t.Helper()
	caches, _ := opts.Discovery.Caches.(*fakeCaches)
	directSource := newFakeSource(pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT, false, []Entry{direct(t, "prod")})
	agentSource := newFakeSource(pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE, true, append([]Entry{}, agents...))
	rc := startCatalog(t, opts, directSource, agentSource)
	directSource.sink(t)
	return &discoveryCatalog{runningCatalog: rc, caches: caches, agents: agentSource.sink(t)}
}

func (d *discoveryCatalog) setPhase(t *testing.T, id string, phase pbv1.ClusterPhase) {
	t.Helper()
	require.NoError(t, d.agents.Upsert(agent(t, id, "name-"+id, phase), pbv1.ClusterUpdate_CHANGE_TYPE_UNSPECIFIED))
}

func (d *discoveryCatalog) open(t *testing.T, viewer Viewer, key string) *DiscoveryWatch {
	t.Helper()
	watch, err := d.OpenDiscovery(context.Background(), viewer, key)
	require.NoError(t, err)
	require.NotNil(t, watch, "%s must resolve to an agent member", key)
	t.Cleanup(watch.Close)
	return watch
}

// attachWithin polls Attach (waiting on Changed in between) until the watch
// reaches want or testWait passes.
func attachWithin(t *testing.T, watch *DiscoveryWatch, want DiscoveryState) DiscoveryAttachment {
	t.Helper()
	deadline := time.After(testWait)
	for {
		attachment := watch.Attach()
		if attachment.State == want {
			return attachment
		}
		if attachment.Changed == nil {
			t.Fatalf("watch reached terminal state %d, want %d", attachment.State, want)
		}
		select {
		case <-attachment.Changed:
		case <-deadline:
			t.Fatalf("watch stayed in state %d, want %d", attachment.State, want)
		}
	}
}

// requireClosed drains ch (a pending debounced notification may precede the
// close) and fails unless it is closed within testWait.
func requireClosed(t *testing.T, ch <-chan struct{}, msg string) {
	t.Helper()
	deadline := time.After(testWait)
	for {
		select {
		case _, ok := <-ch:
			if !ok {
				return
			}
		case <-deadline:
			t.Fatal(msg)
		}
	}
}

const (
	active  = pbv1.ClusterPhase_CLUSTER_PHASE_ACTIVE
	pending = pbv1.ClusterPhase_CLUSTER_PHASE_PENDING
	revoked = pbv1.ClusterPhase_CLUSTER_PHASE_REVOKED
)
