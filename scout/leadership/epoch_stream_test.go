// epoch_stream_test.go verifies the epoch binding of leader-only streams:
// the end of the epoch cancels the handler and closes the stream with
// Unavailable, non-leader-only streams and a nil manager are untouched, and a
// leader without a current epoch is rejected before the handler runs. The
// port-forward authority binds its own streams the same way (pfauthority).
package leadership

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"k8s.io/client-go/kubernetes/fake"
)

const (
	epochTestLeaderOnlyStream = "/scout.v1.ClusterService/WatchClusters"
	epochTestPublicStream     = "/scout.v1.WatchService/WatchResources"
	epochTestWait             = 2 * time.Second
)

// leadingManager returns a LeaseManager that holds a live epoch, and a func
// that ends it the way client-go does on lease loss.
func leadingManager(t *testing.T) (*LeaseManager, func()) {
	t.Helper()
	manager := NewLeaseManager(fake.NewSimpleClientset(), "default", "pod-leader", testConfig(), testLogger())
	leaderCtx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	ready := make(chan struct{})
	manager.onStartedLeading(leaderCtx, ready, &atomic.Bool{})
	<-ready
	var lost atomic.Bool
	lose := func() {
		if lost.CompareAndSwap(false, true) {
			manager.onStoppedLeading(make(chan struct{}), &atomic.Bool{})
		}
	}
	t.Cleanup(lose)
	return manager, lose
}

// runStream starts the interceptor in a goroutine; started is closed once the
// handler runs, result receives the interceptor's return value.
func runStream(lm *LeaseManager, method string, handler grpc.StreamHandler) (started <-chan struct{}, result <-chan error) {
	startedCh := make(chan struct{})
	resultCh := make(chan error, 1)
	go func() {
		resultCh <- LeaderStreamInterceptor(lm)(nil, &mockServerStream{ctx: context.Background()}, streamInfo(method),
			func(srv any, stream grpc.ServerStream) error {
				close(startedCh)
				return handler(srv, stream)
			})
	}()
	return startedCh, resultCh
}

func awaitResult(t *testing.T, result <-chan error) error {
	t.Helper()
	select {
	case err := <-result:
		return err
	case <-time.After(epochTestWait):
		t.Fatal("stream handler did not return")
		return nil
	}
}

func awaitStart(t *testing.T, started <-chan struct{}) {
	t.Helper()
	select {
	case <-started:
	case <-time.After(epochTestWait):
		t.Fatal("stream handler did not start")
	}
}

func TestLeaderStreamInterceptor_EpochEndClosesLeaderOnlyStreamUnavailable(t *testing.T) {
	handlers := map[string]grpc.StreamHandler{
		"handler returns ctx error": func(_ any, stream grpc.ServerStream) error {
			<-stream.Context().Done()
			return stream.Context().Err()
		},
		"handler returns nil": func(_ any, stream grpc.ServerStream) error {
			<-stream.Context().Done()
			return nil
		},
		"handler returns Canceled status": func(_ any, stream grpc.ServerStream) error {
			<-stream.Context().Done()
			return status.Error(codes.Canceled, "stream closed")
		},
	}
	for name, handler := range handlers {
		t.Run(name, func(t *testing.T) {
			manager, lose := leadingManager(t)
			started, result := runStream(manager, epochTestLeaderOnlyStream, handler)
			awaitStart(t, started)
			lose()
			err := awaitResult(t, result)
			if status.Code(err) != codes.Unavailable {
				t.Fatalf("stream error = %v, want Unavailable", err)
			}
		})
	}
}

func TestLeaderStreamInterceptor_NewTenureEndsStreamsOfThePreviousEpoch(t *testing.T) {
	manager, _ := leadingManager(t)
	started, result := runStream(manager, epochTestLeaderOnlyStream, func(_ any, stream grpc.ServerStream) error {
		<-stream.Context().Done()
		return stream.Context().Err()
	})
	awaitStart(t, started)
	// A re-acquisition publishes a new epoch and cancels the previous one.
	ready := make(chan struct{})
	manager.onStartedLeading(context.Background(), ready, &atomic.Bool{})
	<-ready
	if err := awaitResult(t, result); status.Code(err) != codes.Unavailable {
		t.Fatalf("stream error = %v, want Unavailable", err)
	}
}

func TestLeaderStreamInterceptor_EpochEndKeepsHandlerVerdict(t *testing.T) {
	manager, lose := leadingManager(t)
	verdict := status.Error(codes.ResourceExhausted, "subscriber fell behind")
	started, result := runStream(manager, epochTestLeaderOnlyStream, func(_ any, stream grpc.ServerStream) error {
		<-stream.Context().Done()
		return verdict
	})
	awaitStart(t, started)
	lose()
	if err := awaitResult(t, result); !errors.Is(err, verdict) {
		t.Fatalf("stream error = %v, want the handler's own %v", err, verdict)
	}
}

func TestLeaderStreamInterceptor_LiveEpochPassesHandlerResult(t *testing.T) {
	manager, _ := leadingManager(t)
	var sawEpochBoundCtx bool
	_, result := runStream(manager, epochTestLeaderOnlyStream, func(_ any, stream grpc.ServerStream) error {
		_, sawEpochBoundCtx = stream.(*epochBoundStream)
		return nil
	})
	if err := awaitResult(t, result); err != nil {
		t.Fatalf("stream error = %v, want nil while the epoch is live", err)
	}
	if !sawEpochBoundCtx {
		t.Fatal("leader-only stream was not bound to the epoch")
	}
}

func TestLeaderStreamInterceptor_NonLeaderOnlyStreamUntouchedByEpochEnd(t *testing.T) {
	manager, lose := leadingManager(t)
	release := make(chan struct{})
	var ctxErrAtRelease error
	started, result := runStream(manager, epochTestPublicStream, func(_ any, stream grpc.ServerStream) error {
		if _, bound := stream.(*epochBoundStream); bound {
			return errors.New("non-leader-only stream must not be epoch-bound")
		}
		<-release
		ctxErrAtRelease = stream.Context().Err()
		return nil
	})
	awaitStart(t, started)
	lose()
	close(release)
	if err := awaitResult(t, result); err != nil {
		t.Fatalf("stream error = %v, want nil", err)
	}
	if ctxErrAtRelease != nil {
		t.Fatalf("epoch end cancelled a non-leader-only stream: %v", ctxErrAtRelease)
	}
}

func TestLeaderStreamInterceptor_NilManagerPassesStreamThrough(t *testing.T) {
	original := &mockServerStream{ctx: context.Background()}
	var got grpc.ServerStream
	err := LeaderStreamInterceptor(nil)(nil, original, streamInfo(epochTestLeaderOnlyStream), func(_ any, stream grpc.ServerStream) error {
		got = stream
		return nil
	})
	if err != nil || got != original {
		t.Fatalf("nil manager: err=%v, stream passed through=%v", err, got == original)
	}
}

func TestLeaderStreamInterceptor_LeaderWithoutEpochRejectedBeforeHandler(t *testing.T) {
	lm := mockLeaseManager("pod-leader", true) // isLeader, but no published epoch
	called := false
	err := LeaderStreamInterceptor(lm)(nil, &mockServerStream{ctx: context.Background()}, streamInfo(epochTestLeaderOnlyStream),
		func(any, grpc.ServerStream) error {
			called = true
			return nil
		})
	if status.Code(err) != codes.Unavailable || called {
		t.Fatalf("err=%v handler called=%v, want Unavailable before the handler", err, called)
	}
}

func TestEpochEndedStatus(t *testing.T) {
	other := status.Error(codes.NotFound, "gone")
	cases := []struct {
		name string
		in   error
		want codes.Code
	}{
		{"nil", nil, codes.Unavailable},
		{"context canceled", context.Canceled, codes.Unavailable},
		{"wrapped context canceled", errors.Join(errors.New("send"), context.Canceled), codes.Unavailable},
		{"canceled status", status.Error(codes.Canceled, "x"), codes.Unavailable},
		{"other status kept", other, codes.NotFound},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := status.Code(epochEndedStatus(tc.in)); got != tc.want {
				t.Fatalf("epochEndedStatus(%v) code = %s, want %s", tc.in, got, tc.want)
			}
		})
	}
	if got := epochEndedStatus(context.DeadlineExceeded); !errors.Is(got, context.DeadlineExceeded) {
		t.Fatalf("a deadline is the handler's own verdict and must be kept, got %v", got)
	}
}
