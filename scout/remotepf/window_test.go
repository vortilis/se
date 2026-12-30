// window_test.go verifies wire-v2 flow control of the remote PF attachment:
// the handshake speaks only wire v2, a slow target holds only its
// own connection, the helper's window gates reads of the Kubernetes stream,
// WINDOW frames are validated, the inbound queue follows bytes rather than
// frames, WINDOW reports stay live under any interleaving, and a connection
// waiting for credit leaves no goroutine behind.
package remotepf

import (
	"bytes"
	"context"
	"math/rand/v2"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/goleak"
	scoutv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/core/session"
	"vortilis.com/vorpilot/internal/enterprise/pfconfig"
)

type windowTestAttachment struct {
	attachment *Attachment
	stream     *testPFStream
	done       chan error
	mu         sync.Mutex
	targets    map[uint64]*testHTTPStream
}

// startWindowTestAttachment serves an attachment whose tunnels are test
// streams; gate makes the target of a connection block its writes.
func startWindowTestAttachment(t *testing.T, cfg pfconfig.DataPlaneConfig, helperWindow uint32, gate map[uint64]bool) *windowTestAttachment {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	pfs := newFakeTarget("pf-window")
	w := &windowTestAttachment{stream: newTestPFStream(), done: make(chan error, 1), targets: map[uint64]*testHTTPStream{}}
	pfs.open = func(_ context.Context, id uint64) (tunnelConn, error) {
		data := newTestHTTPStream(0)
		if gate[id] {
			data.writeGate = make(chan struct{})
			data.writeHit = make(chan struct{})
		}
		w.mu.Lock()
		w.targets[id] = data
		w.mu.Unlock()
		return &testTunnel{transport: newTestHTTPConnection(), errStream: newTestHTTPStream(0), data: data}, nil
	}
	w.attachment = newAttachment(ctx, pfs, cfg, func(context.Context) error { return nil })
	go func() { w.done <- w.attachment.Serve(w.stream) }()
	hello := clientHello()
	hello.GetClientHello().ConnectionWindowBytes = helperWindow
	w.stream.recv <- hello
	if message := waitPFMessage(t, w.stream.sent); message.GetServerHello() == nil {
		t.Fatalf("first server message = %#v, want ServerHello", message)
	}
	t.Cleanup(func() {
		w.attachment.stop(session.FinalizeReasonUserClose)
		w.stream.cancel()
		select {
		case <-w.done:
		case <-time.After(2 * time.Second):
			t.Error("Serve did not return")
		}
		cancel()
	})
	return w
}

func (w *windowTestAttachment) target(id uint64) *testHTTPStream {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.targets[id]
}

// open opens connections and waits for every OPEN to be accepted.
func (w *windowTestAttachment) open(t *testing.T, ids ...uint64) {
	t.Helper()
	pending := map[uint64]bool{}
	for _, id := range ids {
		w.stream.recv <- openFrame(id, []byte("nonce"))
		pending[id] = true
	}
	for len(pending) > 0 {
		if frame := waitPFMessage(t, w.stream.sent).GetFrame(); frame.GetOpen() != nil {
			delete(pending, frame.GetConnectionId())
		}
	}
}

// nextFrame waits for the next frame of connection id that matches.
func (w *windowTestAttachment) nextFrame(t *testing.T, id uint64, match func(*scoutv1.PortForwardFrame) bool) *scoutv1.PortForwardFrame {
	t.Helper()
	for {
		if frame := waitPFMessage(t, w.stream.sent).GetFrame(); frame.GetConnectionId() == id && match(frame) {
			return frame
		}
	}
}

func windowFrame(id, consumed uint64) *scoutv1.PortForwardData {
	return &scoutv1.PortForwardData{DataType: &scoutv1.PortForwardData_Frame{Frame: &scoutv1.PortForwardFrame{
		ConnectionId: id, FrameType: &scoutv1.PortForwardFrame_Window{Window: &scoutv1.PortForwardWindow{ConsumedBytes: consumed}},
	}}}
}

func TestRemoteAttachment_HandshakeSpeaksOnlyWireV2(t *testing.T) {
	cfg := pfconfig.Default().DataPlane
	tests := []struct {
		name     string
		version  scoutv1.PortForwardWireProtocol
		window   uint32
		wantCode scoutv1.PortForwardTerminalErrorCode
		wantText string
	}{
		{name: "wire v2 at the frame size", version: scoutv1.PortForwardWireProtocol_PORT_FORWARD_WIRE_PROTOCOL_V2, window: uint32(cfg.MaxFrameBytes)},
		// Helpers built before wire v2 match "wire-v1" to stop retrying and ask for an update.
		{name: "wire v1 helper", version: scoutv1.PortForwardWireProtocol_PORT_FORWARD_WIRE_PROTOCOL_V1, wantCode: scoutv1.PortForwardTerminalErrorCode_PORT_FORWARD_TERMINAL_ERROR_CODE_UNSUPPORTED_VERSION, wantText: "wire-v1"},
		{name: "unknown version", version: 7, window: testHelperWindow, wantCode: scoutv1.PortForwardTerminalErrorCode_PORT_FORWARD_TERMINAL_ERROR_CODE_UNSUPPORTED_VERSION, wantText: "wire v2"},
		{name: "window below a frame", version: scoutv1.PortForwardWireProtocol_PORT_FORWARD_WIRE_PROTOCOL_V2, window: uint32(cfg.MaxFrameBytes - 1), wantCode: scoutv1.PortForwardTerminalErrorCode_PORT_FORWARD_TERMINAL_ERROR_CODE_PROTOCOL, wantText: "window"},
		{name: "window above the bound", version: scoutv1.PortForwardWireProtocol_PORT_FORWARD_WIRE_PROTOCOL_V2, window: pfconfig.MaxConnectionWindowBytes + 1, wantCode: scoutv1.PortForwardTerminalErrorCode_PORT_FORWARD_TERMINAL_ERROR_CODE_PROTOCOL, wantText: "window"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			pfs := newFakeTarget("pf-handshake")
			attachment := newAttachment(ctx, pfs, cfg, func(context.Context) error { return nil })
			stream := newTestPFStream()
			defer stream.cancel()
			done := make(chan error, 1)
			go func() { done <- attachment.Serve(stream) }()
			stream.recv <- &scoutv1.PortForwardData{DataType: &scoutv1.PortForwardData_ClientHello{ClientHello: &scoutv1.PortForwardClientHello{
				ProtocolVersion: tc.version, ConnectionWindowBytes: tc.window,
			}}}
			reply := waitPFMessage(t, stream.sent)
			if tc.wantText == "" {
				hello := reply.GetServerHello()
				if hello.GetAcceptedVersion() != scoutv1.PortForwardWireProtocol_PORT_FORWARD_WIRE_PROTOCOL_V2 ||
					hello.GetConnectionWindowBytes() != uint32(cfg.ConnectionWindowBytes) || attachment.helperWindow != uint64(tc.window) {
					t.Fatalf("ServerHello = %#v, helper window %d; want wire v2 with Scout's window", hello, attachment.helperWindow)
				}
				attachment.stop(session.FinalizeReasonUserClose)
			} else {
				terminal := reply.GetTerminalError()
				if terminal.GetCode() != tc.wantCode || !strings.Contains(terminal.GetMessage(), tc.wantText) ||
					len(terminal.GetSupportedVersions()) != 1 || terminal.GetSupportedVersions()[0] != scoutv1.PortForwardWireProtocol_PORT_FORWARD_WIRE_PROTOCOL_V2 {
					t.Fatalf("terminal = %#v, want %s naming %q and supporting [V2]", terminal, tc.wantCode, tc.wantText)
				}
			}
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("Serve did not return")
			}
		})
	}
}

// A target that takes nothing holds only its own connection: its DATA up to
// the window is accepted, the dispatcher keeps serving the other connection,
// and once the target takes the data Scout returns the window.
func TestRemoteAttachment_SlowTargetHoldsOnlyItsConnection(t *testing.T) {
	cfg := pfconfig.Default().DataPlane
	cfg.MaxFrameBytes = 1024
	cfg.ConnectionWindowBytes = 4096
	w := startWindowTestAttachment(t, cfg, testHelperWindow, map[uint64]bool{1: true})
	w.open(t, 1, 2)

	w.stream.recv <- dataFrame(1, bytes.Repeat([]byte("a"), 1024))
	select {
	case <-w.target(1).writeHit:
	case <-time.After(time.Second):
		t.Fatal("the slow target's write did not block")
	}
	for range 3 { // fills the 4096-byte window exactly
		w.stream.recv <- dataFrame(1, bytes.Repeat([]byte("a"), 1024))
	}
	w.stream.recv <- dataFrame(2, []byte("independent"))
	waitPFCondition(t, func() bool { return string(w.target(2).written()) == "independent" })
	if w.attachment.connection(1) == nil {
		t.Fatal("DATA within the window closed the slow connection")
	}

	close(w.target(1).writeGate)
	w.nextFrame(t, 1, func(frame *scoutv1.PortForwardFrame) bool {
		return frame.GetWindow().GetConsumedBytes() == 4096
	})
	if got := w.target(1).written(); !bytes.Equal(got, bytes.Repeat([]byte("a"), 4096)) {
		t.Fatalf("slow target received %d bytes, want 4096", len(got))
	}
}

// Scout reads the Kubernetes stream only as far as the helper's window allows
// and resumes on WINDOW. A repeated total is ignored, a total that goes back
// closes the connection, and a WINDOW for an unknown connection is ignored.
func TestRemoteAttachment_HelperWindowGatesTunnelReads(t *testing.T) {
	cfg := pfconfig.Default().DataPlane
	cfg.MaxFrameBytes = 1024
	w := startWindowTestAttachment(t, cfg, 1024, nil)
	w.open(t, 1)
	w.target(1).reads <- bytes.Repeat([]byte("t"), 3000)

	received := 0
	for received < 1024 {
		received += len(w.nextFrame(t, 1, func(frame *scoutv1.PortForwardFrame) bool { return frame.GetData() != nil }).GetData().GetData())
	}
	select {
	case message := <-w.stream.sent:
		t.Fatalf("Scout sent %#v beyond the helper's window", message)
	case <-time.After(100 * time.Millisecond):
	}

	w.stream.recv <- windowFrame(1, 1024)
	for received < 2048 {
		received += len(w.nextFrame(t, 1, func(frame *scoutv1.PortForwardFrame) bool { return frame.GetData() != nil }).GetData().GetData())
	}
	if received != 2048 {
		t.Fatalf("received %d bytes after one WINDOW, want 2048", received)
	}

	w.stream.recv <- windowFrame(1, 1024) // the same total again
	w.stream.recv <- windowFrame(99, 5)   // a connection that does not exist
	select {
	case message := <-w.stream.sent:
		t.Fatalf("a repeated or unknown WINDOW produced %#v", message)
	case <-time.After(100 * time.Millisecond):
	}

	w.stream.recv <- windowFrame(1, 512)
	failure := w.nextFrame(t, 1, func(frame *scoutv1.PortForwardFrame) bool { return frame.GetError() != nil }).GetError()
	if failure.GetCode() != scoutv1.PortForwardConnectionErrorCode_PORT_FORWARD_CONNECTION_ERROR_CODE_PROTOCOL {
		t.Fatalf("WINDOW going back gave %s, want PROTOCOL", failure.GetCode())
	}
	waitPFCondition(t, func() bool { return w.attachment.connection(1) == nil })
	if w.attachment.ctx.Err() != nil {
		t.Fatal("a connection's WINDOW error ended the attachment")
	}
}

// The helper's TARGET_IO follows its DATA: Scout hands that data to the target
// before it closes the connection. Any other helper error closes at once.
func TestRemoteAttachment_HelperTargetFailureDeliversQueuedData(t *testing.T) {
	cfg := pfconfig.Default().DataPlane
	w := startWindowTestAttachment(t, cfg, testHelperWindow, map[uint64]bool{1: true})
	w.open(t, 1, 2)
	helperError := func(id uint64, code scoutv1.PortForwardConnectionErrorCode) *scoutv1.PortForwardData {
		return &scoutv1.PortForwardData{DataType: &scoutv1.PortForwardData_Frame{Frame: &scoutv1.PortForwardFrame{
			ConnectionId: id, FrameType: &scoutv1.PortForwardFrame_Error{Error: &scoutv1.PortForwardConnectionError{Code: code}},
		}}}
	}

	w.stream.recv <- dataFrame(1, []byte("last bytes"))
	select {
	case <-w.target(1).writeHit:
	case <-time.After(time.Second):
		t.Fatal("the target write did not start")
	}
	w.stream.recv <- helperError(1, scoutv1.PortForwardConnectionErrorCode_PORT_FORWARD_CONNECTION_ERROR_CODE_TARGET_IO)
	w.stream.recv <- helperError(2, scoutv1.PortForwardConnectionErrorCode_PORT_FORWARD_CONNECTION_ERROR_CODE_PROTOCOL)
	waitPFCondition(t, func() bool { return w.attachment.connection(2) == nil })
	if w.attachment.connection(1) == nil {
		t.Fatal("TARGET_IO closed the connection before its data reached the target")
	}
	close(w.target(1).writeGate)
	waitPFCondition(t, func() bool { return w.attachment.connection(1) == nil })
	if got := string(w.target(1).written()); got != "last bytes" {
		t.Fatalf("target received %q, want the data sent before TARGET_IO", got)
	}
}

func TestSendWindow_RejectsTotalsBeyondWhatWasSent(t *testing.T) {
	var window sendWindow
	window.init(1024)
	window.spend(100)
	if err := window.update(101); err == nil {
		t.Fatal("a total above the bytes sent was accepted")
	}
	if err := window.update(100); err != nil {
		t.Fatalf("a total of everything sent was refused: %v", err)
	}
	if credit, err := window.wait(context.Background()); err != nil || credit != 1024 {
		t.Fatalf("credit after full acknowledgment = %d, %v; want the whole window", credit, err)
	}
}

func TestInboundQueue_FollowsBytesNotFrames(t *testing.T) {
	queue := newInboundQueue(64 * 1024)
	var want []byte
	for i := range 10000 {
		b := []byte{byte(i)}
		queue.push(b)
		want = append(want, b...)
	}
	queue.markHalfClose()
	queue.markClose()
	queue.push([]byte("after CLOSE"))
	if chunks := len(queue.chunks); chunks != 1 {
		t.Fatalf("10000 one-byte frames took %d chunks, want 1", chunks)
	}
	done := make(chan struct{})
	data, ok := queue.next(done)
	if !ok || !bytes.Equal(data.data, want) {
		t.Fatalf("payload = %d bytes, want the 10000 bytes in order", len(data.data))
	}
	if item, _ := queue.next(done); !item.halfClose {
		t.Fatalf("second item = %#v, want HALF_CLOSE", item)
	}
	if item, _ := queue.next(done); !item.close {
		t.Fatalf("third item = %#v, want CLOSE (DATA after CLOSE dropped)", item)
	}
}

// Whatever the interleaving of delivery and reporting, a sender that respects
// the window always gets its credit back: the transfer completes, reported
// totals only grow, and at most a quarter of the window stays unreported.
func TestRecvWindow_ReportsStayLiveUnderAnyInterleaving(t *testing.T) {
	const window, total = 4096, 4096 * 64
	a := newWriterTestAttachment(t, func(cfg *pfconfig.DataPlaneConfig) {
		cfg.MaxFrameBytes = 1024
		cfg.ConnectionWindowBytes = window
	})
	receiver := a.newConnection(1)
	var sender sendWindow
	sender.init(window)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	var workers sync.WaitGroup
	defer func() { // no worker may report after the test returns
		cancel()
		workers.Wait()
	}()

	wire := make(chan int, total)
	workers.Add(3)
	go func() { // the peer: sends within its credit
		defer workers.Done()
		defer close(wire)
		for sent := 0; sent < total; {
			credit, err := sender.wait(ctx)
			if err != nil {
				return
			}
			n := min(credit, 1+rand.IntN(1024), total-sent)
			sender.spend(n)
			sent += n
			wire <- n
		}
	}()
	go func() { // the dispatcher
		defer workers.Done()
		for n := range wire {
			if err := receiver.recv.accept(n); err != nil {
				t.Errorf("DATA within the window refused: %v", err)
				cancel()
				return
			}
			receiver.inbound.push(make([]byte, n))
		}
	}()
	go func() { // the writer
		defer workers.Done()
		var last uint64
		for {
			select {
			case <-a.windows.wake:
			case <-ctx.Done():
				return
			}
			for report := a.nextWindowReport(); report != nil; report = a.nextWindowReport() {
				consumed := report.GetFrame().GetWindow().GetConsumedBytes()
				if consumed <= last {
					t.Errorf("WINDOW total %d after %d", consumed, last)
				}
				last = consumed
				if err := sender.update(consumed); err != nil {
					t.Errorf("WINDOW refused by the sender: %v", err)
				}
				runtime.Gosched()
			}
		}
	}()
	for delivered := 0; delivered < total; { // the target
		item, ok := receiver.inbound.next(ctx.Done())
		if !ok {
			t.Fatalf("transfer stalled after %d of %d bytes", delivered, total)
		}
		delivered += len(item.data)
		if receiver.recv.took(len(item.data)) {
			a.windows.add(receiver)
		}
		if rand.IntN(4) == 0 {
			runtime.Gosched()
		}
	}
	// The last due report may still be on its way through the writer.
	waitPFCondition(t, func() bool { return receiver.recv.consumed.Load()-receiver.recv.reported.Load() < window/4 })
}

// A connection waiting for the helper's credit, and its target writer, stop
// when the attachment ends.
func TestRemoteAttachment_CreditWaitLeavesNoGoroutines(t *testing.T) {
	baseline := goleak.IgnoreCurrent()
	defer goleak.VerifyNone(t, baseline)

	cfg := pfconfig.Default().DataPlane
	cfg.MaxFrameBytes = 1024
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pfs := newFakeTarget("pf-credit-wait")
	target := newTestHTTPStream(0)
	pfs.open = func(context.Context, uint64) (tunnelConn, error) {
		return &testTunnel{transport: newTestHTTPConnection(), errStream: newTestHTTPStream(0), data: target}, nil
	}
	attachment := newAttachment(ctx, pfs, cfg, func(context.Context) error { return nil })
	stream := newTestPFStream()
	done := make(chan error, 1)
	go func() { done <- attachment.Serve(stream) }()
	hello := clientHello()
	hello.GetClientHello().ConnectionWindowBytes = 1024
	stream.recv <- hello
	_ = waitPFMessage(t, stream.sent)
	stream.recv <- openFrame(1, []byte("nonce"))
	target.reads <- bytes.Repeat([]byte("t"), 2048)
	for received := 0; received < 1024; {
		if data := waitPFMessage(t, stream.sent).GetFrame().GetData(); data != nil {
			received += len(data.GetData())
		}
	}

	attachment.stop(session.FinalizeReasonUserClose)
	if !attachment.waitOwned(time.Second) {
		t.Fatal("connection workers waiting for credit did not stop")
	}
	stream.cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Serve did not return")
	}
	attachment.waitTransport()
}
