// epoch_test.go verifies follower rejection and leadership-loss cancellation.
package pfauthority

import (
	"context"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

type fakeEpochProvider struct {
	epoch string
	ctx   context.Context
	ok    bool
}

func (p fakeEpochProvider) CurrentEpoch() (string, context.Context, bool) {
	return p.epoch, p.ctx, p.ok
}

func TestEpochUnaryInterceptor_FollowerRejectedBeforeHandler(t *testing.T) {
	called := false
	_, err := EpochUnaryInterceptor(fakeEpochProvider{})(context.Background(), nil, &grpc.UnaryServerInfo{}, func(context.Context, any) (any, error) {
		called = true
		return nil, nil
	})
	if status.Code(err) != codes.Unavailable || called {
		t.Fatalf("err=%v called=%v", err, called)
	}
}

func TestEpochUnaryInterceptor_LeadershipLossCancelsHandler(t *testing.T) {
	leaderCtx, loseLeadership := context.WithCancel(context.Background())
	handlerDone := make(chan error, 1)
	go func() {
		_, err := EpochUnaryInterceptor(fakeEpochProvider{epoch: "epoch", ctx: leaderCtx, ok: true})(context.Background(), nil, &grpc.UnaryServerInfo{}, func(ctx context.Context, _ any) (any, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		})
		handlerDone <- err
	}()
	loseLeadership()
	select {
	case err := <-handlerDone:
		if err != context.Canceled {
			t.Fatalf("handler error = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("leadership loss did not cancel handler")
	}
}

type epochServerStream struct{ ctx context.Context }

func (s epochServerStream) SetHeader(metadata.MD) error  { return nil }
func (s epochServerStream) SendHeader(metadata.MD) error { return nil }
func (s epochServerStream) SetTrailer(metadata.MD)       {}
func (s epochServerStream) Context() context.Context     { return s.ctx }
func (s epochServerStream) SendMsg(any) error            { return nil }
func (s epochServerStream) RecvMsg(any) error            { return nil }

func TestEpochStreamInterceptor_LeadershipLossEndsFeed(t *testing.T) {
	leaderCtx, loseLeadership := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- EpochStreamInterceptor(fakeEpochProvider{epoch: "epoch", ctx: leaderCtx, ok: true})(nil, epochServerStream{ctx: context.Background()}, &grpc.StreamServerInfo{}, func(_ any, stream grpc.ServerStream) error {
			<-stream.Context().Done()
			return stream.Context().Err()
		})
	}()
	loseLeadership()
	select {
	case err := <-done:
		if err != context.Canceled {
			t.Fatalf("stream handler error = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("leadership loss did not end policy feed")
	}
}
