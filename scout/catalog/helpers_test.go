// helpers_test.go holds shared fixtures for the catalog tests: a controllable
// fake source, catalog start/stop with Run-exit tracking, entry builders and
// bounded update collection.
package catalog

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/kubernetes"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// testWait bounds every blocking wait in the tests.
const testWait = 5 * time.Second

var (
	admin    = AdminOnlyAgents(true)
	nonAdmin = AdminOnlyAgents(false)
)

func testLogger(t *testing.T) *logpkg.Logger {
	t.Helper()
	logger, err := logpkg.New(logpkg.DefaultConfig())
	require.NoError(t, err)
	return logger
}

func testOptions(t *testing.T) Options {
	return Options{ReadyTimeout: testWait, DeltaBufferSize: 64, Logger: testLogger(t)}
}

// fakeSource hands its per-epoch Sink to the test and blocks until the epoch
// ends. initial, when non-nil, is Replace()d at the start of every epoch.
type fakeSource struct {
	descriptor SourceDescriptor
	initial    []Entry
	sinks      chan Sink // one per epoch
	runs       sync.WaitGroup
	stopEarly  error // when set, Run returns it right after the initial Replace
}

func newFakeSource(provider pbv1.ClusterProvider, suppress bool, initial []Entry) *fakeSource {
	return &fakeSource{
		descriptor: SourceDescriptor{Name: "fake-" + provider.String(), Provider: provider, SuppressUnchangedModified: suppress},
		initial:    initial,
		sinks:      make(chan Sink, 8),
	}
}

func (f *fakeSource) Descriptor() SourceDescriptor { return f.descriptor }

func (f *fakeSource) Run(ctx context.Context, sink Sink) error {
	f.runs.Add(1)
	defer f.runs.Done()
	if f.initial != nil {
		if err := sink.Replace(f.initial); err != nil {
			return err
		}
	}
	f.sinks <- sink
	if f.stopEarly != nil {
		return f.stopEarly
	}
	<-ctx.Done()
	return ctx.Err()
}

func (f *fakeSource) sink(t *testing.T) Sink {
	t.Helper()
	select {
	case s := <-f.sinks:
		return s
	case <-time.After(testWait):
		t.Fatal("source was not started")
		return nil
	}
}

// runningCatalog is a catalog inside one Run epoch.
type runningCatalog struct {
	*Catalog
	cancel context.CancelFunc
	done   chan error
}

func startCatalog(t *testing.T, opts Options, sources ...Source) *runningCatalog {
	t.Helper()
	c, err := New(opts, sources...)
	require.NoError(t, err)
	return startEpoch(t, c)
}

func startEpoch(t *testing.T, c *Catalog) *runningCatalog {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	rc := &runningCatalog{Catalog: c, cancel: cancel, done: make(chan error, 1)}
	go func() { rc.done <- c.Run(ctx) }()
	require.Eventually(t, c.Running, testWait, time.Millisecond)
	t.Cleanup(func() { rc.stop(t) })
	return rc
}

// stop cancels the epoch and waits for Run to return. Idempotent.
func (rc *runningCatalog) stop(t *testing.T) {
	t.Helper()
	rc.cancel()
	select {
	case err, ok := <-rc.done:
		if ok {
			require.NoError(t, err)
			close(rc.done)
		}
	case <-time.After(testWait):
		t.Fatal("Run did not return after cancel")
	}
}

func directCluster(key string) *kubernetes.Cluster {
	return &kubernetes.Cluster{
		ID: key, Name: "name-" + key, Context: key, Server: "https://" + key,
		Username: "user", Namespace: "default", Status: pbv1.ClusterStatus_CLUSTER_STATUS_HEALTHY,
	}
}

func directEntry(t *testing.T, cluster *kubernetes.Cluster) Entry {
	t.Helper()
	entry, err := DirectEntry(kubernetes.DirectClusterProto(cluster))
	require.NoError(t, err)
	return entry
}

func direct(t *testing.T, key string) Entry { return directEntry(t, directCluster(key)) }

func agent(t *testing.T, id, name string, phase pbv1.ClusterPhase) Entry {
	t.Helper()
	entry, err := AgentEntry(AgentRecord{ClusterID: id, DisplayName: name, Phase: phase})
	require.NoError(t, err)
	return entry
}

// next reads one update or fails.
func next(t *testing.T, s *Subscription) *pbv1.ClusterUpdate {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), testWait)
	defer cancel()
	update, err := s.Next(ctx, nil)
	require.NoError(t, err)
	return update
}

// expectQuiet asserts nothing arrives within a short window.
func expectQuiet(t *testing.T, s *Subscription) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	update, err := s.Next(ctx, nil)
	require.ErrorIs(t, err, context.DeadlineExceeded, "unexpected update %v", update)
}

func subscribe(t *testing.T, c *Catalog, viewer Viewer) (*Subscription, []*pbv1.Cluster) {
	t.Helper()
	// Background on purpose: the subscription is bound to this ctx for its
	// whole life; t.Cleanup closes it.
	s, snapshot, err := c.Subscribe(context.Background(), viewer)
	require.NoError(t, err)
	t.Cleanup(s.Close)
	return s, snapshot
}

func keysOf(records []*pbv1.Cluster) []string {
	keys := make([]string, 0, len(records))
	for _, r := range records {
		keys = append(keys, r.GetId())
	}
	return keys
}

func namesByKey(records []*pbv1.Cluster) map[string]string {
	names := map[string]string{}
	for _, r := range records {
		names[r.GetId()] = r.GetName()
	}
	return names
}
