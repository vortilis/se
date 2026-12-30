// registry_source_fake_test.go holds the fixtures of the registry source
// tests: a scripted fake registry.RegistrationSource whose streams the test
// feeds message by message, a Sink that records every call, a recording
// backoff wait, and wire-message builders.
package catalog

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
	"vortilis.com/vorpilot/internal/enterprise/registry"
)

// streamItem is one scripted Recv result.
type streamItem struct {
	response *controlv1.WatchRegistrationsResponse
	err      error
}

// fakeStream is one WatchRegistrations stream. Recv honors the stream ctx
// like a real gRPC client stream (Canceled once the ctx ends).
type fakeStream struct {
	ctx    context.Context
	cursor string
	items  chan streamItem
}

func (s *fakeStream) Recv() (*controlv1.WatchRegistrationsResponse, error) {
	select {
	case <-s.ctx.Done():
		return nil, status.FromContextError(s.ctx.Err()).Err()
	case item := <-s.items:
		return item.response, item.err
	}
}

// send scripts messages; fail scripts the terminal Recv error.
func (s *fakeStream) send(t *testing.T, responses ...*controlv1.WatchRegistrationsResponse) {
	t.Helper()
	for _, response := range responses {
		select {
		case s.items <- streamItem{response: response}:
		case <-time.After(testWait):
			t.Fatal("stream consumer is not reading")
		}
	}
}

func (s *fakeStream) fail(t *testing.T, err error) {
	t.Helper()
	select {
	case s.items <- streamItem{err: err}:
	case <-time.After(testWait):
		t.Fatal("stream consumer is not reading")
	}
}

// requireAbandoned asserts the source cancelled this stream's ctx.
func (s *fakeStream) requireAbandoned(t *testing.T) {
	t.Helper()
	select {
	case <-s.ctx.Done():
	case <-time.After(testWait):
		t.Fatal("stream ctx was not cancelled")
	}
}

// fakeRegistry hands every opened stream to the test. openErrs, when
// non-empty, fails the next opens in order before any stream is created;
// failAll, when set before Run, fails every open.
type fakeRegistry struct {
	mu       sync.Mutex
	openErrs []error
	failAll  error
	opens    int
	streams  chan *fakeStream
}

var _ registry.RegistrationSource = (*fakeRegistry)(nil)

func newFakeRegistry() *fakeRegistry {
	return &fakeRegistry{streams: make(chan *fakeStream, 64)}
}

func (f *fakeRegistry) ListRegistrations(context.Context, uint32) ([]*controlv1.RemoteClusterRegistration, string, error) {
	return nil, "", status.Error(codes.Unimplemented, "the registry source must not list")
}

func (f *fakeRegistry) WatchRegistrations(ctx context.Context, after string) (registry.RegistrationStream, error) {
	f.mu.Lock()
	f.opens++
	if f.failAll != nil {
		f.mu.Unlock()
		return nil, f.failAll
	}
	if len(f.openErrs) > 0 {
		err := f.openErrs[0]
		f.openErrs = f.openErrs[1:]
		f.mu.Unlock()
		return nil, err
	}
	f.mu.Unlock()
	stream := &fakeStream{ctx: ctx, cursor: after, items: make(chan streamItem)}
	f.streams <- stream
	return stream, nil
}

func (f *fakeRegistry) openCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.opens
}

// stream waits for the next opened stream and checks it starts from the
// empty cursor (always a full snapshot).
func (f *fakeRegistry) stream(t *testing.T) *fakeStream {
	t.Helper()
	select {
	case stream := <-f.streams:
		require.Empty(t, stream.cursor, "every stream must start from the empty cursor")
		return stream
	case <-time.After(testWait):
		t.Fatal("no stream was opened")
		return nil
	}
}

// sinkCall is one recorded Sink call.
type sinkCall struct {
	op      string // "replace", "upsert", "remove"
	keys    []string
	entries []Entry
}

// recordingSink records calls and exposes them through a channel.
type recordingSink struct {
	calls chan sinkCall
}

var _ Sink = (*recordingSink)(nil)

func newRecordingSink() *recordingSink { return &recordingSink{calls: make(chan sinkCall, 256)} }

func (r *recordingSink) Replace(entries []Entry) error {
	keys := make([]string, 0, len(entries))
	for _, entry := range entries {
		keys = append(keys, entry.Key())
	}
	r.calls <- sinkCall{op: "replace", keys: keys, entries: entries}
	return nil
}

func (r *recordingSink) Upsert(entry Entry, _ pbv1.ClusterUpdate_ChangeType) error {
	r.calls <- sinkCall{op: "upsert", keys: []string{entry.Key()}, entries: []Entry{entry}}
	return nil
}

func (r *recordingSink) Remove(key string) { r.calls <- sinkCall{op: "remove", keys: []string{key}} }

func (r *recordingSink) Progress(*pbv1.ValidationProgress) {}

func (r *recordingSink) next(t *testing.T) sinkCall {
	t.Helper()
	select {
	case call := <-r.calls:
		return call
	case <-time.After(testWait):
		t.Fatal("no sink call")
		return sinkCall{}
	}
}

func (r *recordingSink) expectNone(t *testing.T) {
	t.Helper()
	select {
	case call := <-r.calls:
		t.Fatalf("unexpected sink call %s %v", call.op, call.keys)
	case <-time.After(50 * time.Millisecond):
	}
}

// delayRecorder replaces the backoff wait: it records each delay and returns
// at once (honoring ctx), so reconnect tests need no real sleeping.
type delayRecorder struct {
	delays chan time.Duration
}

func newDelayRecorder() *delayRecorder { return &delayRecorder{delays: make(chan time.Duration, 256)} }

func (d *delayRecorder) wait(ctx context.Context, delay time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	d.delays <- delay
	return nil
}

func (d *delayRecorder) next(t *testing.T) time.Duration {
	t.Helper()
	select {
	case delay := <-d.delays:
		return delay
	case <-time.After(testWait):
		t.Fatal("source did not back off")
		return 0
	}
}

func registryOptions(t *testing.T) RegistrySourceOptions {
	return RegistrySourceOptions{
		BackoffMin: 100 * time.Millisecond, BackoffMax: 800 * time.Millisecond, BackoffJitter: 0, Logger: testLogger(t),
	}
}

// newTestRegistrySource builds a source with the recording wait and a fixed
// random value (0 → no jitter shortening).
func newTestRegistrySource(t *testing.T, reg *fakeRegistry, opts RegistrySourceOptions) (*RegistrySource, *delayRecorder) {
	t.Helper()
	src, err := NewRegistrySource(reg, opts)
	require.NoError(t, err)
	delays := newDelayRecorder()
	src.wait = delays.wait
	src.random = func() float64 { return 0 }
	return src, delays
}

// runSource runs src against sink until the test ends and checks that Run
// returns ctx.Err() (no spurious error) once cancelled.
func runSource(t *testing.T, src *RegistrySource, sink Sink) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- src.Run(ctx, sink) }()
	var once sync.Once
	stop = func() {
		once.Do(func() {
			cancel()
			select {
			case err := <-done:
				require.ErrorIs(t, err, context.Canceled)
			case <-time.After(testWait):
				t.Fatal("Run did not return after cancel")
			}
		})
	}
	t.Cleanup(stop)
	return stop
}

// Wire builders.

func registration(id, name string, phase controlv1.RemoteClusterRegistrationPhase) *controlv1.RemoteClusterRegistration {
	return &controlv1.RemoteClusterRegistration{
		ClusterId: id, DisplayName: name, Phase: phase,
		Provider: controlv1.RemoteClusterProvider_REMOTE_CLUSTER_PROVIDER_AGENT,
	}
}

func withProvider(r *controlv1.RemoteClusterRegistration, provider controlv1.RemoteClusterProvider) *controlv1.RemoteClusterRegistration {
	r.Provider = provider
	return r
}

const (
	regActive  = controlv1.RemoteClusterRegistrationPhase_REMOTE_CLUSTER_REGISTRATION_PHASE_ACTIVE
	regPending = controlv1.RemoteClusterRegistrationPhase_REMOTE_CLUSTER_REGISTRATION_PHASE_PENDING
	regRevoked = controlv1.RemoteClusterRegistrationPhase_REMOTE_CLUSTER_REGISTRATION_PHASE_REVOKED

	changeAdded    = controlv1.RegistrationChangeType_REGISTRATION_CHANGE_TYPE_ADDED
	changeModified = controlv1.RegistrationChangeType_REGISTRATION_CHANGE_TYPE_MODIFIED
	changeDeleted  = controlv1.RegistrationChangeType_REGISTRATION_CHANGE_TYPE_DELETED
)

func chunk(rv string, index uint32, complete, resync bool, registrations ...*controlv1.RemoteClusterRegistration) *controlv1.WatchRegistrationsResponse {
	return &controlv1.WatchRegistrationsResponse{
		ResourceVersion: rv,
		EventType: &controlv1.WatchRegistrationsResponse_Snapshot{Snapshot: &controlv1.RegistrationSnapshot{
			Registrations: registrations, ChunkIndex: index, Complete: complete, Resync: resync,
		}},
	}
}

// snapshot is a single-chunk complete snapshot.
func snapshot(rv string, resync bool, registrations ...*controlv1.RemoteClusterRegistration) *controlv1.WatchRegistrationsResponse {
	return chunk(rv, 0, true, resync, registrations...)
}

func changeMsg(rv string, kind controlv1.RegistrationChangeType, r *controlv1.RemoteClusterRegistration) *controlv1.WatchRegistrationsResponse {
	return &controlv1.WatchRegistrationsResponse{
		ResourceVersion: rv,
		EventType:       &controlv1.WatchRegistrationsResponse_Change{Change: &controlv1.RegistrationChange{Type: kind, Registration: r}},
	}
}
