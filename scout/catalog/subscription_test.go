// subscription_test.go covers the fan-out contract: overflow of cluster
// deltas terminates the subscription (no silent loss), progress and heartbeat
// are lossy and never terminate it, snapshot + registration is atomic against
// concurrent deltas (race test), and Close/ctx end the subscription.
package catalog

import (
	"context"
	"fmt"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/kubernetes"
)

func TestSubscription_DeltaOverflowTerminates(t *testing.T) {
	opts := testOptions(t)
	opts.DeltaBufferSize = 2
	directs := newFakeSource(pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT, false, []Entry{})
	c := startCatalog(t, opts, directs)
	sink := directs.sink(t)
	slow, _ := subscribe(t, c.Catalog, nonAdmin)
	fast, _ := subscribe(t, c.Catalog, nonAdmin)

	for i := 0; i < 3; i++ { // third delta does not fit the slow buffer
		require.NoError(t, sink.Upsert(direct(t, fmt.Sprintf("c%d", i)), pbv1.ClusterUpdate_CHANGE_TYPE_UNSPECIFIED))
		assert.Equal(t, pbv1.ClusterUpdate_ADDED, next(t, fast).GetAction(), "a keeping-up subscriber is unaffected")
	}

	ctx, cancel := context.WithTimeout(context.Background(), testWait)
	defer cancel()
	_, err := slow.Next(ctx, nil)
	require.ErrorIs(t, err, ErrSubscriberOverflow, "termination wins over the still-buffered deltas")
	assert.Equal(t, codes.ResourceExhausted, status.Code(ToStatus(err)))
	assert.ErrorIs(t, slow.Err(), ErrSubscriberOverflow)

	// Further changes never reach the terminated subscriber and do not panic.
	require.NoError(t, sink.Upsert(direct(t, "c9"), pbv1.ClusterUpdate_CHANGE_TYPE_UNSPECIFIED))
	assert.Equal(t, "c9", next(t, fast).GetCluster().GetId())
}

// TestSubscription_ProgressIsLossyLastWins: a flood of progress into a
// subscriber that does not read neither terminates it nor queues; the reader
// then sees only the latest value.
func TestSubscription_ProgressIsLossyLastWins(t *testing.T) {
	opts := testOptions(t)
	opts.DeltaBufferSize = 1
	directs := newFakeSource(pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT, false, []Entry{})
	c := startCatalog(t, opts, directs)
	sink := directs.sink(t)
	sub, _ := subscribe(t, c.Catalog, nonAdmin)

	for i := 1; i <= 100; i++ {
		sink.Progress(&pbv1.ValidationProgress{Done: int32(i), Total: 100})
	}
	assert.NoError(t, sub.Err(), "progress never terminates")
	update := next(t, sub)
	assert.Equal(t, pbv1.ClusterUpdate_VALIDATION_PROGRESS, update.GetAction())
	assert.Equal(t, int32(100), update.GetProgress().GetDone(), "last wins")
	expectQuiet(t, sub)
}

func TestSubscription_HeartbeatAndPriority(t *testing.T) {
	directs := newFakeSource(pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT, false, []Entry{})
	c := startCatalog(t, testOptions(t), directs)
	sink := directs.sink(t)
	sub, _ := subscribe(t, c.Catalog, nonAdmin)

	sink.Progress(&pbv1.ValidationProgress{Done: 1, Total: 2})
	require.NoError(t, sink.Upsert(direct(t, "a"), pbv1.ClusterUpdate_CHANGE_TYPE_UNSPECIFIED))
	assert.Equal(t, pbv1.ClusterUpdate_ADDED, next(t, sub).GetAction(), "deltas first")
	assert.Equal(t, pbv1.ClusterUpdate_VALIDATION_PROGRESS, next(t, sub).GetAction())

	tick := make(chan time.Time, 1)
	tick <- time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), testWait)
	defer cancel()
	update, err := sub.Next(ctx, tick)
	require.NoError(t, err)
	assert.Equal(t, pbv1.ClusterUpdate_HEARTBEAT, update.GetAction())
}

func TestSubscription_CloseAndContext(t *testing.T) {
	directs := newFakeSource(pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT, false, []Entry{})
	c := startCatalog(t, testOptions(t), directs)
	directs.sink(t)

	sub, _ := subscribe(t, c.Catalog, nonAdmin)
	sub.Close()
	sub.Close() // idempotent
	_, err := sub.Next(context.Background(), nil)
	assert.ErrorIs(t, err, ErrSubscriptionClosed)

	ctx, cancel := context.WithCancel(context.Background())
	bound, _, err := c.Subscribe(ctx, nonAdmin)
	require.NoError(t, err)
	cancel()
	select {
	case <-bound.Done():
	case <-time.After(testWait):
		t.Fatal("subscription outlived its ctx")
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	assert.Empty(t, c.state.subscriptions, "closed subscriptions are unregistered")
}

// TestSubscription_AtomicSnapshotRace subscribes repeatedly while a producer
// keeps changing every member (version v0, v1, … per key). Each subscriber
// rebuilds state from its snapshot plus its deltas and requires every delta
// to be exactly the next version of its key: a gap (lost delta) or an overlap
// (a delta already contained in the snapshot) fails, and at the end every
// rebuilt state equals the final view. Run with -race.
func TestSubscription_AtomicSnapshotRace(t *testing.T) {
	const keys, rounds, subscribers = 5, 200, 20
	opts := testOptions(t)
	opts.DeltaBufferSize = keys * rounds * 2 // never overflows: this test is about atomicity
	directs := newFakeSource(pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT, false, []Entry{})
	c := startCatalog(t, opts, directs)
	sink := directs.sink(t)

	version := func(key string, round int) Entry { // no require: runs off the test goroutine
		cluster := directCluster(key)
		cluster.Version = strconv.Itoa(round)
		entry, _ := DirectEntry(kubernetes.DirectClusterProto(cluster))
		return entry
	}

	var producers sync.WaitGroup
	producers.Add(2)
	go func() {
		defer producers.Done()
		for round := 0; round < rounds; round++ {
			for k := 0; k < keys; k++ {
				_ = sink.Upsert(version(fmt.Sprintf("k%d", k), round), pbv1.ClusterUpdate_CHANGE_TYPE_STATUS_ONLY)
			}
		}
	}()
	go func() { // lossy traffic interleaved with the deltas
		defer producers.Done()
		for i := 0; i < rounds; i++ {
			sink.Progress(&pbv1.ValidationProgress{Done: int32(i)})
		}
	}()

	type rebuilt struct {
		sub   *Subscription
		state map[string]int
	}
	results := make(chan rebuilt, subscribers)
	var consumers sync.WaitGroup
	for i := 0; i < subscribers; i++ {
		consumers.Add(1)
		go func() {
			defer consumers.Done()
			sub, snapshot, err := c.Subscribe(context.Background(), nonAdmin)
			if err != nil {
				t.Error(err)
				return
			}
			state := map[string]int{}
			for _, record := range snapshot {
				state[record.GetId()] = versionOf(t, record)
			}
			results <- rebuilt{sub: sub, state: state}
		}()
	}
	consumers.Wait()
	producers.Wait()
	close(results)

	final, err := c.List(context.Background(), nonAdmin)
	require.NoError(t, err)
	want := map[string]int{}
	for _, info := range final.GetClusters() {
		v, err := strconv.Atoi(info.GetVersion())
		require.NoError(t, err)
		want[info.GetId()] = v
	}
	require.Len(t, want, keys)

	for r := range results {
		drainSequential(t, r.sub, r.state)
		assert.Equal(t, want, r.state)
		assert.NoError(t, r.sub.Err())
		r.sub.Close()
	}
}

func versionOf(t *testing.T, record *pbv1.Cluster) int {
	v, err := strconv.Atoi(record.GetVersion())
	if err != nil {
		t.Errorf("bad version %q", record.GetVersion())
	}
	return v
}

// drainSequential applies every buffered delta, requiring each to be the
// next version of its key (ADDED = first version of an absent key).
func drainSequential(t *testing.T, sub *Subscription, state map[string]int) {
	t.Helper()
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		update, err := sub.Next(ctx, nil)
		cancel()
		if err != nil {
			require.ErrorIs(t, err, context.DeadlineExceeded)
			return
		}
		key := update.GetCluster().GetId()
		switch update.GetAction() {
		case pbv1.ClusterUpdate_ADDED:
			_, present := state[key]
			require.False(t, present, "ADDED for %s already in the snapshot (overlap)", key)
			require.Equal(t, 0, versionOf(t, update.GetCluster()), "first version of %s", key)
			state[key] = 0
		case pbv1.ClusterUpdate_MODIFIED:
			previous, present := state[key]
			require.True(t, present, "MODIFIED for unknown %s (gap)", key)
			require.Equal(t, previous+1, versionOf(t, update.GetCluster()), "%s: gap or overlap", key)
			state[key] = previous + 1
		case pbv1.ClusterUpdate_VALIDATION_PROGRESS:
		default:
			t.Fatalf("unexpected action %s", update.GetAction())
		}
	}
}
