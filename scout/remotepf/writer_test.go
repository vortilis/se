// writer_test.go pins the remote PF writer: a full queue closes no connection
// (windows bound it), control frames and then WINDOW reports
// overtake queued DATA while target errors keep their order, and only a Send
// blocked past WriterStallTimeout ends the attachment.
package remotepf

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	scoutv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/pfconfig"
)

func newWriterTestAttachment(t *testing.T, mutate func(*pfconfig.DataPlaneConfig)) *Attachment {
	t.Helper()
	cfg := pfconfig.Default().DataPlane
	if mutate != nil {
		mutate(&cfg)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	return newAttachment(ctx, newFakeTarget("writer"), cfg, func(context.Context) error { return nil })
}

func addWriterTestConnection(a *Attachment, id uint64) *remoteConnection {
	connection := a.newConnection(id)
	a.connections[id] = connection
	return connection
}

// A queue that stays full far longer than CloseTimeout — a slow network, not a
// slow reader — closes no connection: enqueueFor waits for room and stops only
// when the connection ends.
func TestRemoteAttachment_FullWriterQueueClosesNoConnection(t *testing.T) {
	a := newWriterTestAttachment(t, func(cfg *pfconfig.DataPlaneConfig) {
		cfg.WriterQueueCapacity = 1
		cfg.CloseTimeout = 10 * time.Millisecond
	})
	waiting := addWriterTestConnection(a, 1)
	ending := addWriterTestConnection(a, 2)
	a.writerQueue <- remoteOutbound{message: dataFrame(1, []byte("fills queue"))}

	queued := make(chan bool, 1)
	go func() { queued <- a.enqueueFor(waiting, dataFrame(1, []byte("waits for room"))) }()
	select {
	case ok := <-queued:
		t.Fatalf("enqueue into a full queue returned %t without room", ok)
	case <-time.After(10 * a.cfg.CloseTimeout):
	}
	if waiting.ctx.Err() != nil || a.connection(1) == nil || len(a.controlQueue) != 0 {
		t.Fatal("a full writer queue closed the connection")
	}
	<-a.writerQueue
	if !<-queued {
		t.Fatal("enqueue did not complete once the queue had room")
	}

	ended := make(chan bool, 1)
	go func() { ended <- a.enqueueFor(ending, dataFrame(2, []byte("never queued"))) }()
	a.finishConnection(ending)
	select {
	case ok := <-ended:
		if ok {
			t.Fatal("enqueue for an ended connection reported success")
		}
	case <-time.After(time.Second):
		t.Fatal("enqueue did not stop when its connection ended")
	}
}

func TestRemoteAttachment_WindowReportsGoBetweenControlAndData(t *testing.T) {
	a := newWriterTestAttachment(t, func(cfg *pfconfig.DataPlaneConfig) { cfg.WriterQueueCapacity = 2 })
	connection := addWriterTestConnection(a, 1)
	a.writerQueue <- remoteOutbound{message: dataFrame(1, []byte("data"))}
	if !connection.recv.took(a.cfg.ConnectionWindowBytes / 4) {
		t.Fatal("a quarter of the window taken did not make a WINDOW due")
	}
	a.windows.add(connection)
	a.connectionError(3, scoutv1.PortForwardConnectionErrorCode_PORT_FORWARD_CONNECTION_ERROR_CODE_PROTOCOL, "unknown connection ID")

	stream := newTestPFStream()
	defer stream.cancel()
	go a.writerLoop(stream)
	defer a.cancel()
	if got := waitPFMessage(t, stream.sent).GetFrame(); got.GetError() == nil || got.GetConnectionId() != 3 {
		t.Fatalf("first sent = %#v, want the control error", got)
	}
	if got := waitPFMessage(t, stream.sent).GetFrame(); got.GetWindow().GetConsumedBytes() != uint64(a.cfg.ConnectionWindowBytes/4) {
		t.Fatalf("second sent = %#v, want WINDOW with a quarter of the window", got)
	}
	if got := waitPFMessage(t, stream.sent).GetFrame(); string(got.GetData().GetData()) != "data" {
		t.Fatalf("third sent = %#v, want the DATA", got)
	}
}

func TestRemoteAttachment_ControlFramesOvertakeQueuedData(t *testing.T) {
	a := newWriterTestAttachment(t, func(cfg *pfconfig.DataPlaneConfig) { cfg.WriterQueueCapacity = 2 })
	a.writerQueue <- remoteOutbound{message: dataFrame(1, []byte("first"))}
	a.writerQueue <- remoteOutbound{message: dataFrame(1, []byte("second"))}
	a.connectionError(3, scoutv1.PortForwardConnectionErrorCode_PORT_FORWARD_CONNECTION_ERROR_CODE_PROTOCOL, "unknown connection ID")

	stream := newTestPFStream()
	defer stream.cancel()
	go a.writerLoop(stream)
	defer a.cancel()
	if first := waitPFMessage(t, stream.sent); first.GetFrame().GetError() == nil || first.GetFrame().GetConnectionId() != 3 {
		t.Fatalf("first sent = %#v, want the queued control error", first)
	}
	for _, want := range []string{"first", "second"} {
		if got := waitPFMessage(t, stream.sent); string(got.GetFrame().GetData().GetData()) != want {
			t.Fatalf("data after control = %#v, want %q in order", got, want)
		}
	}
}

func TestRemoteAttachment_TargetErrorFollowsQueuedData(t *testing.T) {
	a := newWriterTestAttachment(t, func(cfg *pfconfig.DataPlaneConfig) { cfg.WriterQueueCapacity = 2 })
	connection := addWriterTestConnection(a, 1)
	a.writerQueue <- remoteOutbound{message: dataFrame(1, []byte("response tail"))}
	a.connectionFailure(connection, scoutv1.PortForwardConnectionErrorCode_PORT_FORWARD_CONNECTION_ERROR_CODE_TARGET_IO, "connection reset")

	if len(a.controlQueue) != 0 {
		t.Fatal("a target-side error jumped ahead of the connection's DATA")
	}
	if data := (<-a.writerQueue).message.GetFrame().GetData(); string(data.GetData()) != "response tail" {
		t.Fatalf("first queued frame = %#v, want the DATA", data)
	}
	if failure := (<-a.writerQueue).message.GetFrame().GetError(); failure.GetCode() != scoutv1.PortForwardConnectionErrorCode_PORT_FORWARD_CONNECTION_ERROR_CODE_TARGET_IO {
		t.Fatalf("second queued frame = %#v, want TARGET_IO", failure)
	}
}

func TestRemoteAttachment_WriterReportsSendLatency(t *testing.T) {
	observed := make(chan float64, 4)
	a := newWriterTestAttachment(t, nil)
	a.writerSend = prometheus.ObserverFunc(func(seconds float64) {
		select {
		case observed <- seconds:
		default:
		}
	})
	stream := newTestPFStream()
	defer stream.cancel()
	go a.writerLoop(stream)
	defer a.cancel()
	a.writerQueue <- remoteOutbound{message: dataFrame(1, []byte("measured"))}
	waitPFMessage(t, stream.sent)
	select {
	case seconds := <-observed:
		if seconds < 0 || seconds > 5 {
			t.Fatalf("observed Send duration %fs", seconds)
		}
	case <-time.After(time.Second):
		t.Fatal("Send duration was not observed")
	}

	// A slow Send is counted and reported once per interval, then reset.
	a.noteSlowSend(2 * slowWriterSend)
	if a.slowSends != 0 || a.lastSlowSendLog.IsZero() {
		t.Fatalf("first slow send not reported: count=%d", a.slowSends)
	}
	a.noteSlowSend(2 * slowWriterSend)
	if a.slowSends != 1 {
		t.Fatalf("slow send inside the report interval: count=%d, want 1", a.slowSends)
	}
	a.noteSlowSend(slowWriterSend / 2)
	if a.slowSends != 1 {
		t.Fatal("a fast Send was counted as slow")
	}
}

// blockingPFStream models a helper that answers keepalive but stops reading.
type blockingPFStream struct {
	ctx     context.Context
	release chan struct{}
}

func (s *blockingPFStream) Context() context.Context { return s.ctx }

func (s *blockingPFStream) Recv() (*scoutv1.PortForwardData, error) {
	<-s.ctx.Done()
	return nil, s.ctx.Err()
}

func (s *blockingPFStream) Send(*scoutv1.PortForwardData) error {
	<-s.release
	return context.Canceled
}

func TestRemoteAttachment_WriterStallEndsAttachment(t *testing.T) {
	a := newWriterTestAttachment(t, func(cfg *pfconfig.DataPlaneConfig) {
		cfg.CloseTimeout = 10 * time.Millisecond
		cfg.WriterStallTimeout = 50 * time.Millisecond
	})
	connection := addWriterTestConnection(a, 1)
	stream := &blockingPFStream{ctx: context.Background(), release: make(chan struct{})}
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(stream.release) }) }
	t.Cleanup(release) // a failed check must not leave writerLoop blocked in Send
	go a.writerLoop(stream)
	a.writerQueue <- remoteOutbound{message: dataFrame(1, []byte("never read"))}

	waitPFCondition(t, func() bool { return a.ctx.Err() != nil })
	// A cancelled context sets its own error before it cancels its children, so
	// the connection is awaited rather than checked the moment a.ctx ends.
	select {
	case <-connection.ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("stalled writer ended the attachment without closing its connections")
	}
	release()
	select {
	case <-a.writerDone:
	case <-time.After(time.Second):
		t.Fatal("writer did not exit after its Send returned")
	}
}
