// stream_conn_test.go pins the net.Conn Scout's Kubernetes clients use over a
// tunnel stream: a deadline interrupts a waiting Read
// or Write without closing the stream and can be moved; CloseWrite sends
// close_write after what was queued and honors the write deadline; Close
// writes the queue and close_write, waits for the gateway to end the stream
// (bounded), then ends it and its goroutines, and refuses later writes; a
// stream that ends with a non-OK status is an
// error, never io.EOF; the cluster's close_write is EOF for reads while
// writes go on.
package remotecluster

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
)

// fakeDialClient is a Dial stream driven by the test.
type fakeDialClient struct {
	grpc.ClientStream
	ctx    context.Context
	cancel context.CancelFunc
	in     chan *controlv1.DialResponse
	end    chan error
	sent   chan *controlv1.DialRequest
	// gate, when set, holds every Send until it is closed.
	gate chan struct{}
}

func newFakeDialClient() *fakeDialClient {
	ctx, cancel := context.WithCancel(context.Background())
	return &fakeDialClient{
		ctx: ctx, cancel: cancel, in: make(chan *controlv1.DialResponse, 16), end: make(chan error, 1),
		sent: make(chan *controlv1.DialRequest, 64),
	}
}

func (f *fakeDialClient) Recv() (*controlv1.DialResponse, error) {
	// Frames queued before the end come first, as on a real stream.
	select {
	case response := <-f.in:
		return response, nil
	default:
	}
	select {
	case response := <-f.in:
		return response, nil
	case err := <-f.end:
		select {
		case response := <-f.in:
			f.end <- err // the end comes after it
			return response, nil
		default:
		}
		return nil, err
	case <-f.ctx.Done():
		return nil, status.FromContextError(f.ctx.Err()).Err()
	}
}

func (f *fakeDialClient) Send(request *controlv1.DialRequest) error {
	if f.gate != nil {
		select {
		case <-f.gate:
		case <-f.ctx.Done():
			return status.FromContextError(f.ctx.Err()).Err()
		}
	}
	if f.ctx.Err() != nil {
		return status.FromContextError(f.ctx.Err()).Err()
	}
	f.sent <- request
	return nil
}

func (f *fakeDialClient) Context() context.Context { return f.ctx }

func data(payload string) *controlv1.DialResponse {
	return &controlv1.DialResponse{Frame: &controlv1.DialResponse_Data{Data: []byte(payload)}}
}

func newTestStreamConn(t *testing.T, stream *fakeDialClient) (*streamConn, <-chan struct{}) {
	t.Helper()
	done := make(chan struct{})
	conn := newStreamConn(stream, stream.cancel, "route.test:443", func() { close(done) })
	t.Cleanup(func() { _ = conn.Close() })
	return conn, done
}

func awaitDone(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the connection's goroutines did not end")
	}
}

func TestStreamConn_ReadDeadlineInterruptsWithoutClosing(t *testing.T) {
	stream := newFakeDialClient()
	conn, _ := newTestStreamConn(t, stream)
	_ = conn.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
	buffer := make([]byte, 16)
	_, err := conn.Read(buffer)
	var timeout net.Error
	if !errors.Is(err, os.ErrDeadlineExceeded) || !errors.As(err, &timeout) || !timeout.Timeout() {
		t.Fatalf("read past the deadline = %v", err)
	}
	if stream.ctx.Err() != nil {
		t.Fatal("a read deadline ended the stream")
	}
	_ = conn.SetReadDeadline(time.Time{})
	stream.in <- data("after")
	if n, err := conn.Read(buffer); err != nil || string(buffer[:n]) != "after" {
		t.Fatalf("read after the deadline moved = %q, %v", buffer[:n], err)
	}
}

func TestStreamConn_WriteDeadlineInterruptsWithoutClosing(t *testing.T) {
	stream := newFakeDialClient()
	stream.gate = make(chan struct{})
	conn, _ := newTestStreamConn(t, stream)
	_ = conn.SetWriteDeadline(time.Now().Add(50 * time.Millisecond))
	payload := make([]byte, 64*1024)
	var written int
	var err error
	for err == nil {
		var n int
		n, err = conn.Write(payload)
		written += n
	}
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("write past the deadline = %v", err)
	}
	if stream.ctx.Err() != nil {
		t.Fatal("a write deadline ended the stream")
	}
	_ = conn.SetWriteDeadline(time.Time{})
	close(stream.gate)
	received := 0
	for received < written {
		select {
		case request := <-stream.sent:
			received += len(request.GetData())
		case <-time.After(5 * time.Second):
			t.Fatalf("got %d of %d queued bytes", received, written)
		}
	}
	if _, err := conn.Write([]byte("more")); err != nil {
		t.Fatalf("write after the deadline moved = %v", err)
	}
}

func TestStreamConn_CloseWriteFollowsQueuedData(t *testing.T) {
	stream := newFakeDialClient()
	conn, _ := newTestStreamConn(t, stream)
	if _, err := conn.Write([]byte("body")); err != nil {
		t.Fatal(err)
	}
	if err := conn.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if first := <-stream.sent; string(first.GetData()) != "body" {
		t.Fatalf("first frame = %v", first)
	}
	if second := <-stream.sent; !second.GetCloseWrite() {
		t.Fatalf("second frame = %v, want close_write", second)
	}
	if _, err := conn.Write([]byte("late")); !errors.Is(err, errWriteClosed) {
		t.Fatalf("write after CloseWrite = %v", err)
	}
	stream.in <- data("answer")
	buffer := make([]byte, 16)
	if n, err := conn.Read(buffer); err != nil || string(buffer[:n]) != "answer" {
		t.Fatalf("read after CloseWrite = %q, %v", buffer[:n], err)
	}
}

// Close writes what was queued, then close_write, and cancels the stream
// only once the gateway ended it: cancelling earlier would discard what gRPC
// still holds (the real stream: TestTunnelE2E_CloseDeliversWhatWasWritten).
func TestStreamConn_CloseFlushesThenEnds(t *testing.T) {
	stream := newFakeDialClient()
	stream.gate = make(chan struct{})
	conn, done := newTestStreamConn(t, stream)
	if _, err := conn.Write([]byte("last words")); err != nil {
		t.Fatal(err)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte("after close")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("write after Close = %v", err)
	}
	close(stream.gate)
	for _, want := range []string{"last words", "close_write"} {
		select {
		case request := <-stream.sent:
			if got := string(request.GetData()); request.GetCloseWrite() && want != "close_write" || !request.GetCloseWrite() && got != want {
				t.Fatalf("sent %v, want %s", request, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("Close did not send %s", want)
		}
	}
	if stream.ctx.Err() != nil {
		t.Fatal("Close cancelled the stream before the gateway ended it")
	}
	stream.end <- io.EOF // the gateway: both sides closed
	awaitDone(t, done)
	if stream.ctx.Err() == nil {
		t.Fatal("Close did not end the stream")
	}
	if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("read after Close = %v", err)
	}
}

// A peer that never ends the stream does not keep it: the bound cancels it.
func TestStreamConn_CloseIsBounded(t *testing.T) {
	previous := closeFlushBound
	closeFlushBound = 50 * time.Millisecond
	t.Cleanup(func() { closeFlushBound = previous })
	stream := newFakeDialClient()
	conn, done := newTestStreamConn(t, stream)
	_ = conn.Close()
	awaitDone(t, done)
	if stream.ctx.Err() == nil {
		t.Fatal("the bound did not end the stream")
	}
}

// CloseWrite honors the write deadline when the queue is full.
func TestStreamConn_CloseWriteHonorsTheDeadline(t *testing.T) {
	stream := newFakeDialClient()
	stream.gate = make(chan struct{})
	conn, _ := newTestStreamConn(t, stream)
	_ = conn.SetWriteDeadline(time.Now().Add(50 * time.Millisecond))
	for {
		if _, err := conn.Write(make([]byte, 64*1024)); err != nil {
			break
		}
	}
	if err := conn.CloseWrite(); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("CloseWrite on a full queue past the deadline = %v", err)
	}
	close(stream.gate)
}

// A cut stream is an error to the reader, never a clean end.
func TestStreamConn_StatusEndIsAnError(t *testing.T) {
	stream := newFakeDialClient()
	conn, done := newTestStreamConn(t, stream)
	stream.in <- data("partial")
	stream.end <- status.Error(codes.Unavailable, "the agent connection ended")
	got, err := io.ReadAll(conn)
	if string(got) != "partial" || err == nil || status.Code(err) != codes.Unavailable {
		t.Fatalf("read of a cut stream = %q, %v", got, err)
	}
	awaitDone(t, done)
}

func TestStreamConn_ClusterCloseWriteIsEOFAndWritesGoOn(t *testing.T) {
	stream := newFakeDialClient()
	conn, _ := newTestStreamConn(t, stream)
	stream.in <- data("whole answer")
	stream.in <- &controlv1.DialResponse{Frame: &controlv1.DialResponse_CloseWrite{CloseWrite: true}}
	got, err := io.ReadAll(conn)
	if err != nil || string(got) != "whole answer" {
		t.Fatalf("read up to close_write = %q, %v", got, err)
	}
	if _, err := conn.Write([]byte("still writing")); err != nil {
		t.Fatalf("write after the cluster's close_write = %v", err)
	}
	if request := <-stream.sent; string(request.GetData()) != "still writing" {
		t.Fatalf("sent %v", request)
	}
}

// A stream that ends while nobody writes still ends the sender, so the
// dial's slot is given back without Close.
func TestStreamConn_StreamEndReleasesWithoutClose(t *testing.T) {
	stream := newFakeDialClient()
	done := make(chan struct{})
	var once sync.Once
	conn := newStreamConn(stream, stream.cancel, "route.test:443", func() { once.Do(func() { close(done) }) })
	stream.end <- io.EOF
	awaitDone(t, done)
	if _, err := conn.Write([]byte("x")); err == nil {
		t.Fatal("a write after the stream ended succeeded")
	}
}

func TestConnDeadline_MovesAndClears(t *testing.T) {
	deadline := newConnDeadline()
	deadline.set(time.Now().Add(-time.Second))
	if !isClosed(deadline.wait()) {
		t.Fatal("a past deadline is not expired")
	}
	deadline.set(time.Now().Add(time.Hour))
	if isClosed(deadline.wait()) {
		t.Fatal("a future deadline is expired")
	}
	deadline.set(time.Now().Add(10 * time.Millisecond))
	select {
	case <-deadline.wait():
	case <-time.After(5 * time.Second):
		t.Fatal("the deadline did not fire")
	}
	deadline.set(time.Time{})
	if isClosed(deadline.wait()) {
		t.Fatal("a cleared deadline is expired")
	}
}
