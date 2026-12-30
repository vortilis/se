// registry_source_test.go drives the registry source against a scripted fake
// registry and a recording Sink: chunked snapshots published only on
// complete, protocol violations → abandoned stream and reopen from the empty
// cursor, every full snapshot → Replace, the change mapping and provider
// filter, reconnect backoff (ceiling, reset after a snapshot, no hot loop) and
// a clean return on ctx cancellation.
package catalog

import (
	"context"
	"io"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
)

func TestRegistrySource_Descriptor(t *testing.T) {
	src, _ := newTestRegistrySource(t, newFakeRegistry(), registryOptions(t))
	assert.Equal(t, SourceDescriptor{
		Name: "registry", Provider: pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE, SuppressUnchangedModified: true,
	}, src.Descriptor())
}

// Chunks are collected and published as ONE Replace on complete=true.
func TestRegistrySource_ChunkedSnapshotPublishedOnComplete(t *testing.T) {
	reg := newFakeRegistry()
	src, _ := newTestRegistrySource(t, reg, registryOptions(t))
	sink := newRecordingSink()
	runSource(t, src, sink)

	stream := reg.stream(t)
	stream.send(t,
		chunk("7", 0, false, false, registration(uuidA, "a", regActive)),
		chunk("7", 1, false, false, registration(uuidB, "b", regPending)),
	)
	sink.expectNone(t)
	stream.send(t, chunk("7", 2, true, false, registration(uuidC, "c", regRevoked)))
	call := sink.next(t)
	assert.Equal(t, "replace", call.op)
	assert.Equal(t, []string{uuidA, uuidB, uuidC}, call.keys)
	sink.expectNone(t)
}

// A protocol violation abandons the stream (its ctx is cancelled),
// publishes nothing partial and reopens from the empty cursor after a backoff.
func TestRegistrySource_ProtocolViolationReopens(t *testing.T) {
	partial := chunk("7", 0, false, false, registration(uuidA, "a", regActive))
	complete := snapshot("7", false, registration(uuidA, "a", regActive))
	cases := []struct {
		name      string
		chain     []*controlv1.WatchRegistrationsResponse
		published bool // the chain publishes a snapshot before violating
	}{
		{"chunk gap", []*controlv1.WatchRegistrationsResponse{partial, chunk("7", 2, true, false)}, false},
		{"first chunk not zero", []*controlv1.WatchRegistrationsResponse{chunk("7", 1, true, false)}, false},
		{"mixed resource version", []*controlv1.WatchRegistrationsResponse{partial, chunk("8", 1, true, false)}, false},
		{"change inside snapshot", []*controlv1.WatchRegistrationsResponse{
			partial, changeMsg("8", changeAdded, registration(uuidB, "b", regActive)),
		}, false},
		{"change before snapshot", []*controlv1.WatchRegistrationsResponse{
			changeMsg("8", changeAdded, registration(uuidB, "b", regActive)),
		}, false},
		{"empty message", []*controlv1.WatchRegistrationsResponse{{ResourceVersion: "7"}}, false},
		{"unknown change type", []*controlv1.WatchRegistrationsResponse{
			complete, changeMsg("8", controlv1.RegistrationChangeType(42), registration(uuidB, "b", regActive)),
		}, true},
		{"unspecified change type", []*controlv1.WatchRegistrationsResponse{
			complete, changeMsg("8", controlv1.RegistrationChangeType_REGISTRATION_CHANGE_TYPE_UNSPECIFIED, registration(uuidB, "b", regActive)),
		}, true},
		{"change without cluster id", []*controlv1.WatchRegistrationsResponse{
			complete, changeMsg("8", changeDeleted, registration("", "b", regActive)),
		}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reg := newFakeRegistry()
			src, delays := newTestRegistrySource(t, reg, registryOptions(t))
			sink := newRecordingSink()
			runSource(t, src, sink)

			first := reg.stream(t)
			first.send(t, tc.chain...)
			if tc.published {
				assert.Equal(t, "replace", sink.next(t).op)
			}
			first.requireAbandoned(t)
			assert.Equal(t, 100*time.Millisecond, delays.next(t), "a violation backs off like a transport error")

			second := reg.stream(t)
			sink.expectNone(t) // nothing partial, nothing from the violating message
			second.send(t, snapshot("9", false, registration(uuidC, "c", regActive)))
			call := sink.next(t)
			assert.Equal(t, "replace", call.op)
			assert.Equal(t, []string{uuidC}, call.keys)
		})
	}
}

// Every complete snapshot is a Replace — the in-stream resync=true one
// and the resync=false one of a reopened stream alike.
func TestRegistrySource_EveryFullSnapshotReplaces(t *testing.T) {
	reg := newFakeRegistry()
	src, delays := newTestRegistrySource(t, reg, registryOptions(t))
	sink := newRecordingSink()
	runSource(t, src, sink)

	stream := reg.stream(t)
	stream.send(t, snapshot("1", false, registration(uuidA, "a", regActive), registration(uuidB, "b", regActive)))
	assert.Equal(t, []string{uuidA, uuidB}, sink.next(t).keys)

	stream.send(t, snapshot("5", true, registration(uuidA, "a", regActive)))
	call := sink.next(t)
	assert.Equal(t, "replace", call.op, "resync=true replaces")
	assert.Equal(t, []string{uuidA}, call.keys)

	stream.fail(t, status.Error(codes.Unavailable, "gateway restarting"))
	delays.next(t)
	reopened := reg.stream(t)
	reopened.send(t, snapshot("9", false, registration(uuidC, "c", regActive)))
	call = sink.next(t)
	assert.Equal(t, "replace", call.op, "the reopened stream's resync=false snapshot replaces")
	assert.Equal(t, []string{uuidC}, call.keys)
}

// At the sink: the change mapping and the provider=AGENT filter, in
// snapshots and in changes.
func TestRegistrySource_ChangesAndProviderFilter(t *testing.T) {
	reg := newFakeRegistry()
	src, _ := newTestRegistrySource(t, reg, registryOptions(t))
	sink := newRecordingSink()
	runSource(t, src, sink)

	direct := controlv1.RemoteClusterProvider_REMOTE_CLUSTER_PROVIDER_DIRECT
	unspecified := controlv1.RemoteClusterProvider_REMOTE_CLUSTER_PROVIDER_UNSPECIFIED
	stream := reg.stream(t)
	stream.send(t, snapshot("1", false,
		registration(uuidA, "a", regActive),
		withProvider(registration(uuidB, "b", regActive), direct),
		withProvider(registration(uuidC, "c", regActive), unspecified),
		registration("not-rc", "bad id", regActive), // invalid agent id: skipped, not fatal
		registration(uuidA, "a-last", regPending),   // repeated key: the last occurrence wins
	))
	call := sink.next(t)
	require.Equal(t, "replace", call.op)
	require.Equal(t, []string{uuidA}, call.keys, "only valid provider=AGENT registrations enter the catalog")
	assert.Equal(t, AgentRecord{ClusterID: uuidA, DisplayName: "a-last", Phase: pbv1.ClusterPhase_CLUSTER_PHASE_PENDING}, call.entries[0].agent)

	stream.send(t, changeMsg("2", changeAdded, registration(uuidB, "b", regPending)))
	call = sink.next(t)
	assert.Equal(t, "upsert", call.op)
	assert.Equal(t, pbv1.ClusterPhase_CLUSTER_PHASE_PENDING, call.entries[0].agent.Phase)

	stream.send(t, changeMsg("3", changeModified, registration(uuidB, "b", regRevoked)))
	call = sink.next(t)
	assert.Equal(t, "upsert", call.op, "revoke is an upsert, never a removal")
	assert.Equal(t, pbv1.ClusterPhase_CLUSTER_PHASE_REVOKED, call.entries[0].agent.Phase)

	stream.send(t, changeMsg("4", changeDeleted, registration(uuidB, "b", regRevoked)))
	assert.Equal(t, sinkCall{op: "remove", keys: []string{uuidB}}, sink.next(t))

	// A registration that is (or became) non-AGENT is removed — a no-op in the
	// core when it never was a member — and never upserted.
	stream.send(t, changeMsg("5", changeModified, withProvider(registration(uuidA, "a", regActive), direct)))
	assert.Equal(t, sinkCall{op: "remove", keys: []string{uuidA}}, sink.next(t))
	stream.send(t, changeMsg("6", changeAdded, withProvider(registration(uuidC, "c", regActive), unspecified)))
	assert.Equal(t, sinkCall{op: "remove", keys: []string{uuidC}}, sink.next(t))

	// An invalid agent registration in a change is skipped; the stream lives on.
	stream.send(t, changeMsg("7", changeAdded, registration("not-rc", "x", regActive)))
	sink.expectNone(t)
	stream.send(t, changeMsg("8", changeAdded, registration(uuidC, "c", regActive)))
	assert.Equal(t, "upsert", sink.next(t).op)
	assert.Equal(t, 1, reg.openCount(), "no reconnect was needed")
}

// Every stream end reopens with a doubling, capped backoff; a published
// snapshot resets it; failures never Replace (the last view stays).
func TestRegistrySource_ReconnectBackoff(t *testing.T) {
	reg := newFakeRegistry()
	unavailable := status.Error(codes.Unavailable, "no gateway")
	reg.openErrs = []error{unavailable, unavailable, unavailable, unavailable, unavailable}
	src, delays := newTestRegistrySource(t, reg, registryOptions(t)) // min 100ms, max 800ms
	sink := newRecordingSink()
	runSource(t, src, sink)

	ms := time.Millisecond
	for _, want := range []time.Duration{100 * ms, 200 * ms, 400 * ms, 800 * ms, 800 * ms} {
		assert.Equal(t, want, delays.next(t), "open failures back off up to the ceiling")
	}
	// A stream that fails before any snapshot keeps growing (at the ceiling).
	reg.stream(t).fail(t, status.Error(codes.Internal, "expired continue"))
	assert.Equal(t, 800*ms, delays.next(t))

	stream := reg.stream(t)
	stream.send(t, snapshot("1", false, registration(uuidA, "a", regActive)))
	assert.Equal(t, "replace", sink.next(t).op)
	stream.fail(t, status.Error(codes.DataLoss, "corrupt registration"))
	assert.Equal(t, 100*ms, delays.next(t), "a published snapshot resets the backoff")

	for i, err := range []error{
		status.Error(codes.ResourceExhausted, "message limit"),
		io.EOF, // a clean close of the stream by the gateway
		status.Error(codes.PermissionDenied, "misconfigured"),
	} {
		reg.stream(t).fail(t, err)
		assert.Equal(t, (100*ms)<<(i+1), delays.next(t), "reopen after %v", err)
	}
	sink.expectNone(t) // no Replace (least of all an empty one) while failing
}

// With the real timer a permanently failing gateway is reopened at the
// backoff rate, never in a hot loop. Fake time (synctest) makes it exact:
// opens at 0, 20ms, then every 40ms (the ceiling) up to 1s → 26.
func TestRegistrySource_NoHotLoopWithRealTimer(t *testing.T) {
	logger := testLogger(t)
	synctest.Test(t, func(t *testing.T) {
		reg := newFakeRegistry()
		reg.failAll = status.Error(codes.Unavailable, "no gateway")
		src, err := NewRegistrySource(reg, RegistrySourceOptions{
			BackoffMin: 20 * time.Millisecond, BackoffMax: 40 * time.Millisecond, Logger: logger,
		})
		require.NoError(t, err)
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- src.Run(ctx, newRecordingSink()) }()

		time.Sleep(time.Second)
		synctest.Wait()
		assert.Equal(t, 26, reg.openCount())

		cancel()
		require.ErrorIs(t, <-done, context.Canceled)
	})
}

// Cancellation ends Run with ctx.Err() — while blocked in Recv and while
// waiting out a backoff — without a stream-end log or a reopen.
func TestRegistrySource_CancelReturnsCleanly(t *testing.T) {
	t.Run("during recv", func(t *testing.T) {
		reg := newFakeRegistry()
		src, delays := newTestRegistrySource(t, reg, registryOptions(t))
		stop := runSource(t, src, newRecordingSink())
		stream := reg.stream(t)
		stop() // asserts Run returned context.Canceled
		stream.requireAbandoned(t)
		assert.Empty(t, delays.delays, "cancellation is not a failure to back off from")
		assert.Equal(t, 1, reg.openCount())
	})
	t.Run("during backoff", func(t *testing.T) {
		reg := newFakeRegistry()
		reg.openErrs = []error{status.Error(codes.Unavailable, "no gateway")}
		opts := registryOptions(t)
		opts.BackoffMin, opts.BackoffMax = time.Hour, time.Hour
		src, err := NewRegistrySource(reg, opts) // real wait: an hour
		require.NoError(t, err)
		stop := runSource(t, src, newRecordingSink())
		require.Eventually(t, func() bool { return reg.openCount() == 1 }, testWait, time.Millisecond)
		stop() // returns promptly despite the hour-long delay
		assert.Equal(t, 1, reg.openCount())
	})
}
