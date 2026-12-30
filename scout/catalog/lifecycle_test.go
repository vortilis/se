// lifecycle_test.go covers the epoch lifecycle: start from an empty view,
// stop on ctx cancellation (goroutines gone, subscribers terminated), restart
// without leftovers of the previous tenure, and the contract violations
// (second Run, a source that stops on its own).
package catalog

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
)

func TestLifecycle_StopEndsEverythingAndRestartIsClean(t *testing.T) {
	baseline := goleak.IgnoreCurrent()

	// Epoch-scoped data: what the source reports differs per epoch.
	directs := newFakeSource(pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT, false, []Entry{direct(t, "old")})
	agents := newFakeSource(pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE, true, []Entry{agent(t, uuidA, "a", pbv1.ClusterPhase_CLUSTER_PHASE_ACTIVE)})
	c, err := New(testOptions(t), directs, agents)
	require.NoError(t, err)

	first := startEpoch(t, c)
	directSink := directs.sink(t)
	agents.sink(t)
	sub, snapshot := subscribe(t, c, admin)
	require.Equal(t, []string{"old", uuidA}, keysOf(snapshot))
	require.NoError(t, directSink.Upsert(direct(t, "extra"), pbv1.ClusterUpdate_CHANGE_TYPE_UNSPECIFIED))

	first.stop(t)
	assert.False(t, c.Running())
	_, err = sub.Next(context.Background(), nil)
	assert.ErrorIs(t, err, ErrEpochEnded, "subscribers are ended with the epoch")
	assert.Equal(t, codes.Unavailable, status.Code(ToStatus(err)))
	_, err = c.List(context.Background(), admin)
	assert.ErrorIs(t, err, ErrNotRunning)
	_, err = c.Get(context.Background(), admin, "old")
	assert.ErrorIs(t, err, ErrNotRunning)
	_, _, err = c.Subscribe(context.Background(), admin)
	assert.ErrorIs(t, err, ErrNotRunning)
	assert.Equal(t, codes.Unavailable, status.Code(ToStatus(err)))
	// A late write through the previous epoch's sink changes nothing.
	require.NoError(t, directSink.Upsert(direct(t, "late"), pbv1.ClusterUpdate_CHANGE_TYPE_UNSPECIFIED))
	directs.runs.Wait()
	agents.runs.Wait()
	goleak.VerifyNone(t, baseline)

	// Second tenure: the source now reports only "new"; nothing of "old",
	// "extra" or "late" survives.
	directs.initial = []Entry{direct(t, "new")}
	agents.initial = []Entry{}
	second := startEpoch(t, c)
	directs.sink(t)
	agents.sink(t)
	_, snapshot = subscribe(t, c, admin)
	assert.Equal(t, []string{"new"}, keysOf(snapshot))
	list, err := c.List(context.Background(), admin)
	require.NoError(t, err)
	require.Len(t, list.GetClusters(), 1)
	assert.Equal(t, "new", list.GetClusters()[0].GetId())
	second.stop(t)
	goleak.VerifyNone(t, baseline)
}

// TestLifecycle_StartsFromEmptyView: before a source delivers anything in the
// new epoch, the view is empty (no carry-over); a read waits for the source
// at most until the epoch deadline and then serves that empty view.
func TestLifecycle_StartsFromEmptyView(t *testing.T) {
	opts := testOptions(t)
	opts.ReadyTimeout = 50 * time.Millisecond
	gate := &gatedSource{descriptor: SourceDescriptor{Name: "gated", Provider: pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT}, release: make(chan struct{})}
	c := startCatalog(t, opts, gate)

	list, err := c.List(context.Background(), nonAdmin)
	require.NoError(t, err)
	assert.Empty(t, list.GetClusters())
	close(gate.release)
}

// gatedSource does nothing until release is closed, then idles.
type gatedSource struct {
	descriptor SourceDescriptor
	release    chan struct{}
}

func (g *gatedSource) Descriptor() SourceDescriptor { return g.descriptor }

func (g *gatedSource) Run(ctx context.Context, _ Sink) error {
	select {
	case <-g.release:
	case <-ctx.Done():
	}
	<-ctx.Done()
	return nil
}

func TestLifecycle_SecondRunRejected(t *testing.T) {
	c := startCatalog(t, testOptions(t), newFakeSource(pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT, false, []Entry{}))
	assert.ErrorIs(t, c.Run(context.Background()), ErrAlreadyRunning)
	assert.True(t, c.Running(), "the live epoch is untouched")
}

// TestLifecycle_SourceStoppingEndsTheEpoch: a source returning while the
// epoch is live is a contract violation; it ends the epoch loudly instead of
// leaving a silently frozen view.
func TestLifecycle_SourceStoppingEndsTheEpoch(t *testing.T) {
	baseline := goleak.IgnoreCurrent()
	broken := newFakeSource(pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE, true, []Entry{})
	broken.stopEarly = errors.New("stream gave up")
	healthy := newFakeSource(pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT, false, []Entry{})
	c, err := New(testOptions(t), healthy, broken)
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- c.Run(ctx) }()
	select {
	case err = <-done:
		require.Error(t, err)
		assert.Contains(t, err.Error(), "stream gave up")
	case <-time.After(testWait):
		t.Fatal("epoch did not end after a source stopped")
	}
	assert.False(t, c.Running())
	goleak.VerifyNone(t, baseline)
}
