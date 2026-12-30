// attachment_test.go verifies the bounded wire-v2 server multiplexer: OPEN
// ordering, markers, isolation of connections, teardown. Flow-control windows
// are in window_test.go; the Kubernetes connection setup is the session
// package's (portforward_connection_test.go there).
package remotepf

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"
	"k8s.io/streaming/pkg/httpstream"
	scoutv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/core/session"
	"vortilis.com/vorpilot/internal/enterprise/pfconfig"
)

type testPFStream struct {
	ctx     context.Context
	cancel  context.CancelFunc
	recv    chan *scoutv1.PortForwardData
	sent    chan *scoutv1.PortForwardData
	sends   atomic.Int32
	maxSend atomic.Int32
}

type blockedPFStream struct {
	ctx         context.Context
	cancel      context.CancelFunc
	recv        chan *scoutv1.PortForwardData
	sendEntered chan struct{}
	sendOnce    sync.Once
	blockSend   bool
}

func newBlockedPFStream(blockSend bool) *blockedPFStream {
	ctx, cancel := context.WithCancel(context.Background())
	return &blockedPFStream{
		ctx: ctx, cancel: cancel, recv: make(chan *scoutv1.PortForwardData, 1),
		sendEntered: make(chan struct{}), blockSend: blockSend,
	}
}

func (s *blockedPFStream) Context() context.Context { return s.ctx }
func (s *blockedPFStream) Recv() (*scoutv1.PortForwardData, error) {
	select {
	case message := <-s.recv:
		return message, nil
	case <-s.ctx.Done():
		return nil, s.ctx.Err()
	}
}
func (s *blockedPFStream) Send(*scoutv1.PortForwardData) error {
	s.sendOnce.Do(func() { close(s.sendEntered) })
	if !s.blockSend {
		return nil
	}
	<-s.ctx.Done()
	return s.ctx.Err()
}

func newTestPFStream() *testPFStream {
	ctx, cancel := context.WithCancel(context.Background())
	return &testPFStream{ctx: ctx, cancel: cancel, recv: make(chan *scoutv1.PortForwardData, 32), sent: make(chan *scoutv1.PortForwardData, 64)}
}

func (s *testPFStream) Context() context.Context { return s.ctx }
func (s *testPFStream) Recv() (*scoutv1.PortForwardData, error) {
	select {
	case value := <-s.recv:
		return value, nil
	case <-s.ctx.Done():
		return nil, s.ctx.Err()
	}
}
func (s *testPFStream) Send(value *scoutv1.PortForwardData) error {
	active := s.sends.Add(1)
	defer s.sends.Add(-1)
	for {
		maximum := s.maxSend.Load()
		if active <= maximum || s.maxSend.CompareAndSwap(maximum, active) {
			break
		}
	}
	select {
	case s.sent <- value:
		return nil
	case <-s.ctx.Done():
		return s.ctx.Err()
	}
}

type testHTTPStream struct {
	mu        sync.Mutex
	reads     chan []byte
	remainder []byte
	writes    bytes.Buffer
	maxWrite  int
	writeGate chan struct{}
	writeHit  chan struct{}
	writeOnce sync.Once
	closed    chan struct{}
	writeDone chan struct{}
	closeOnce sync.Once
	resetOnce sync.Once
}

func newTestHTTPStream(maxWrite int) *testHTTPStream {
	return &testHTTPStream{
		reads: make(chan []byte, 16), maxWrite: maxWrite,
		closed: make(chan struct{}), writeDone: make(chan struct{}),
	}
}

func (s *testHTTPStream) Read(p []byte) (int, error) {
	s.mu.Lock()
	if len(s.remainder) > 0 {
		n := copy(p, s.remainder)
		s.remainder = s.remainder[n:]
		s.mu.Unlock()
		return n, nil
	}
	s.mu.Unlock()
	select {
	case value := <-s.reads:
		n := copy(p, value)
		s.mu.Lock()
		s.remainder = append(s.remainder[:0], value[n:]...)
		s.mu.Unlock()
		return n, nil
	case <-s.closed:
		return 0, io.EOF
	}
}

func (s *testHTTPStream) Write(p []byte) (int, error) {
	if s.writeGate != nil {
		s.writeOnce.Do(func() { close(s.writeHit) })
		select {
		case <-s.writeGate:
		case <-s.closed:
			return 0, io.ErrClosedPipe
		case <-s.writeDone:
			return 0, io.ErrClosedPipe
		}
	}
	select {
	case <-s.writeDone:
		return 0, io.ErrClosedPipe
	default:
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	n := len(p)
	if s.maxWrite > 0 && n > s.maxWrite {
		n = s.maxWrite
	}
	_, _ = s.writes.Write(p[:n])
	return n, nil
}
func (s *testHTTPStream) written() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]byte(nil), s.writes.Bytes()...)
}
func (s *testHTTPStream) Close() error { s.closeOnce.Do(func() { close(s.writeDone) }); return nil }
func (s *testHTTPStream) Reset() error {
	s.closeOnce.Do(func() { close(s.writeDone) })
	s.resetOnce.Do(func() { close(s.closed) })
	return nil
}
func (s *testHTTPStream) closeRead()           { s.resetOnce.Do(func() { close(s.closed) }) }
func (s *testHTTPStream) Headers() http.Header { return http.Header{} }
func (s *testHTTPStream) Identifier() uint32   { return 1 }

type testHTTPConnection struct {
	closed chan bool
	once   sync.Once
}

func newTestHTTPConnection() *testHTTPConnection { return &testHTTPConnection{closed: make(chan bool)} }
func (c *testHTTPConnection) CreateStream(http.Header) (httpstream.Stream, error) {
	return nil, io.ErrClosedPipe
}
func (c *testHTTPConnection) Close() error                       { c.once.Do(func() { close(c.closed) }); return nil }
func (c *testHTTPConnection) CloseChan() <-chan bool             { return c.closed }
func (c *testHTTPConnection) SetIdleTimeout(time.Duration)       {}
func (c *testHTTPConnection) RemoveStreams(...httpstream.Stream) {}

func TestRemoteAttachment_OpenPublicationIsAtomicWithFinalize(t *testing.T) {
	cfg := pfconfig.Default().DataPlane
	cfg.CloseTimeout = 50 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	entered := make(chan struct{})
	release := make(chan struct{})
	pfs := newFakeTarget("open-finalize")
	a := newAttachment(ctx, pfs, cfg, func(context.Context) error {
		close(entered)
		<-release
		return nil
	})
	drainDone := make(chan struct{})
	go func() {
		defer close(drainDone)
		for {
			select {
			case <-ctx.Done():
				return
			case <-a.writerQueue:
			case <-a.controlQueue:
			}
		}
	}()
	openDone := make(chan error, 1)
	go func() {
		openDone <- a.open(1, &scoutv1.PortForwardOpen{State: scoutv1.PortForwardOpenState_PORT_FORWARD_OPEN_STATE_REQUEST, Nonce: []byte("nonce")})
	}()
	<-entered
	a.rejectNewWork()
	close(release)
	if err := <-openDone; err != nil {
		t.Fatal(err)
	}
	if got := a.connection(1); got != nil {
		t.Fatalf("OPEN published after finalize barrier: %#v", got)
	}
	cancel()
	<-drainDone
}

func TestRemoteAttachment_ClientHelloRecordsActualHelperPort(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pfs := newFakeTarget("actual-port")
	pfs.localPort = 80
	attachment := newAttachment(
		ctx,
		pfs,
		pfconfig.Default().DataPlane,
		func(context.Context) error { return nil },
	)
	hello := clientHello()
	hello.GetClientHello().LocalPort = 49152

	if err := attachment.validateClientHello(hello); err != nil {
		t.Fatalf("validateClientHello() error = %v", err)
	}
	if got := pfs.LocalPort(); got != 49152 {
		t.Fatalf("LocalPort() = %d, want actual helper port 49152", got)
	}
}

func TestRemoteAttachment_ClientHelloWithoutPortPreservesRequestedPort(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pfs := newFakeTarget("legacy-port")
	pfs.localPort = 8080
	attachment := newAttachment(
		ctx,
		pfs,
		pfconfig.Default().DataPlane,
		func(context.Context) error { return nil },
	)

	if err := attachment.validateClientHello(clientHello()); err != nil {
		t.Fatalf("validateClientHello() error = %v", err)
	}
	if got := pfs.LocalPort(); got != 8080 {
		t.Fatalf("LocalPort() = %d, want requested port 8080", got)
	}
}

func TestRemoteAttachment_ConnectionIDHighWaterIsBoundedAcrossChurn(t *testing.T) {
	cfg := pfconfig.Default().DataPlane
	cfg.CloseTimeout = time.Second
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pfs := newFakeTarget("id-churn")
	pfs.open = func(context.Context, uint64) (tunnelConn, error) { return nil, io.ErrUnexpectedEOF }
	a := newAttachment(ctx, pfs, cfg, func(context.Context) error { return nil })
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-a.writerQueue:
			case <-a.controlQueue:
			}
		}
	}()
	for id := uint64(1); id <= 1000; id++ {
		if err := a.open(id, &scoutv1.PortForwardOpen{State: scoutv1.PortForwardOpenState_PORT_FORWARD_OPEN_STATE_REQUEST, Nonce: []byte("nonce")}); err != nil {
			t.Fatal(err)
		}
		waitPFCondition(t, func() bool { return a.connection(id) == nil })
	}
	if a.highestID != 1000 || len(a.connections) != 0 {
		t.Fatalf("churn state: highest=%d active=%d", a.highestID, len(a.connections))
	}
	if !a.waitOwned(time.Second) {
		t.Fatal("connection workers did not drain")
	}
}

func TestRemoteAttachment_RejectsNonIncreasingOpenID(t *testing.T) {
	cfg := pfconfig.Default().DataPlane
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pfs := newFakeTarget("id-order")
	var opens atomic.Int32
	pfs.open = func(context.Context, uint64) (tunnelConn, error) {
		opens.Add(1)
		return nil, io.ErrUnexpectedEOF
	}
	a := newAttachment(ctx, pfs, cfg, func(context.Context) error { return nil })
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-a.writerQueue:
			case <-a.controlQueue:
			}
		}
	}()
	if err := a.open(2, &scoutv1.PortForwardOpen{State: scoutv1.PortForwardOpenState_PORT_FORWARD_OPEN_STATE_REQUEST, Nonce: []byte("first")}); err != nil {
		t.Fatal(err)
	}
	waitPFCondition(t, func() bool { return a.connection(2) == nil && opens.Load() == 1 })
	if err := a.open(1, &scoutv1.PortForwardOpen{State: scoutv1.PortForwardOpenState_PORT_FORWARD_OPEN_STATE_REQUEST, Nonce: []byte("old")}); err != nil {
		t.Fatal(err)
	}
	if a.highestID != 2 || a.connection(1) != nil || opens.Load() != 1 {
		t.Fatalf("rejected OPEN mutated state: highest=%d connection=%v setup calls=%d", a.highestID, a.connection(1), opens.Load())
	}
	if !a.waitOwned(time.Second) {
		t.Fatal("connection workers did not drain")
	}
}

func TestRemoteAttachment_LateAndDuplicateCloseAreConnectionLocal(t *testing.T) {
	cfg := pfconfig.Default().DataPlane
	cfg.WriterQueueCapacity = 1
	cfg.CloseTimeout = 20 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pfs := newFakeTarget("late-close")
	a := newAttachment(ctx, pfs, cfg, func(context.Context) error { return nil })

	connection := a.newConnection(1)
	connection.inbound.push([]byte("queued"))
	a.connections[1] = connection
	connection.cancel()

	if err := a.dispatch(closeFrame(1)); err != nil {
		t.Fatalf("late CLOSE returned attachment error: %v", err)
	}
	if err := a.dispatch(closeFrame(1)); err != nil {
		t.Fatalf("duplicate CLOSE returned attachment error: %v", err)
	}
	delete(a.connections, 1)
	if err := a.dispatch(closeFrame(1)); err != nil {
		t.Fatalf("CLOSE for removed connection returned attachment error: %v", err)
	}
	select {
	case <-a.ctx.Done():
		t.Fatal("late CLOSE canceled the attachment")
	default:
	}
}

// A CLOSE queues behind data the target has not taken, without waiting in the
// dispatcher and without closing the connection early.
func TestRemoteAttachment_CloseQueuesBehindUntakenData(t *testing.T) {
	cfg := pfconfig.Default().DataPlane
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pfs := newFakeTarget("close-behind-data")
	a := newAttachment(ctx, pfs, cfg, func(context.Context) error { return nil })

	blocked := a.newConnection(1)
	blocked.inbound.push([]byte("queued"))
	a.connections[1] = blocked
	other := a.newConnection(2)
	a.connections[2] = other

	started := time.Now()
	if err := a.dispatch(closeFrame(1)); err != nil {
		t.Fatalf("CLOSE behind untaken data returned attachment error: %v", err)
	}
	if elapsed := time.Since(started); elapsed > 100*time.Millisecond {
		t.Fatalf("dispatcher waited %s for the CLOSE", elapsed)
	}
	if a.connection(1) == nil || blocked.ctx.Err() != nil {
		t.Fatal("CLOSE overtook the untaken data")
	}
	for _, want := range []inboundItem{{data: []byte("queued")}, {close: true}} {
		item, ok := blocked.inbound.next(ctx.Done())
		if !ok || !bytes.Equal(item.data, want.data) || item.close != want.close {
			t.Fatalf("connection 1 next = %#v, want %#v", item, want)
		}
	}
	if err := a.dispatch(closeFrame(2)); err != nil {
		t.Fatalf("CLOSE for independent connection failed: %v", err)
	}
	if item, ok := other.inbound.next(ctx.Done()); !ok || !item.close {
		t.Fatalf("independent connection next = %#v, want CLOSE", item)
	}
	if len(a.controlQueue) != 0 {
		t.Fatal("a CLOSE produced a connection error")
	}
	a.finishConnection(blocked)
	a.finishConnection(other)
}

func TestRemoteAttachment_GracefulMarkersDrainAcceptedData(t *testing.T) {
	for _, closeMarker := range []bool{false, true} {
		t.Run(map[bool]string{false: "half-close", true: "close"}[closeMarker], func(t *testing.T) {
			cfg := pfconfig.Default().DataPlane
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			pfs := newFakeTarget("tail-drain")
			a := newAttachment(ctx, pfs, cfg, func(context.Context) error { return nil })
			data := newTestHTTPStream(0)
			data.writeGate = make(chan struct{})
			data.writeHit = make(chan struct{})
			connection := a.newConnection(1)
			connection.started = true
			connection.tunnel = &testTunnel{transport: newTestHTTPConnection(), errStream: newTestHTTPStream(0), data: data}
			a.connections[1] = connection
			a.connectionWG.Add(1)
			go a.writeTunnel(connection, connection.tunnel)
			if err := a.data(1, []byte("tail")); err != nil {
				t.Fatal(err)
			}
			<-data.writeHit
			if closeMarker {
				if err := a.dispatch(&scoutv1.PortForwardData{DataType: &scoutv1.PortForwardData_Frame{Frame: &scoutv1.PortForwardFrame{ConnectionId: 1, FrameType: &scoutv1.PortForwardFrame_Close{Close: &scoutv1.PortForwardClose{}}}}}); err != nil {
					t.Fatal(err)
				}
			} else if err := a.halfClose(1); err != nil {
				t.Fatal(err)
			}
			if a.connection(1) == nil {
				t.Fatal("graceful marker overtook blocked DATA")
			}
			close(data.writeGate)
			waitPFCondition(t, func() bool {
				if closeMarker {
					return a.connection(1) == nil
				}
				connection.mu.Lock()
				defer connection.mu.Unlock()
				return connection.helperHalfApplied
			})
			if got := data.written(); !bytes.Equal(got, []byte("tail")) {
				t.Fatalf("target received %q, want tail", got)
			}
			a.finishConnection(connection)
			if !a.waitOwned(time.Second) {
				t.Fatal("write worker did not drain")
			}
		})
	}
}

func TestRemoteAttachment_WireMultiplexRemainderHalfCloseAndIsolation(t *testing.T) {
	cfg := pfconfig.Default().DataPlane
	cfg.MaxFrameBytes = 64 * 1024
	cfg.WriterQueueCapacity = 8
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pfs := newFakeTarget("pf-test")
	dataStreams := make(map[uint64]*testHTTPStream)
	var openMu sync.Mutex
	pfs.open = func(_ context.Context, id uint64) (tunnelConn, error) {
		data := newTestHTTPStream(7)
		errStream := newTestHTTPStream(0)
		openMu.Lock()
		dataStreams[id] = data
		openMu.Unlock()
		return &testTunnel{transport: newTestHTTPConnection(), errStream: errStream, data: data}, nil
	}
	attachment := newAttachment(ctx, pfs, cfg, func(context.Context) error { return nil })
	stream := newTestPFStream()
	done := make(chan error, 1)
	go func() { done <- attachment.Serve(stream) }()

	stream.recv <- clientHello()
	if hello := waitPFMessage(t, stream.sent); hello.GetServerHello() == nil {
		t.Fatalf("first server message = %#v, want ServerHello", hello)
	}
	stream.recv <- openFrame(1, []byte("one"))
	stream.recv <- openFrame(2, []byte("two"))
	acks := map[uint64]bool{}
	for len(acks) < 2 {
		message := waitPFMessage(t, stream.sent)
		if frame := message.GetFrame(); frame != nil && frame.GetOpen() != nil {
			acks[frame.GetConnectionId()] = true
		}
	}

	payload := bytes.Repeat([]byte("abcdefgh"), 5000) // >32KiB
	stream.recv <- dataFrame(1, payload)
	deadline := time.Now().Add(2 * time.Second)
	for {
		openMu.Lock()
		data := dataStreams[1]
		openMu.Unlock()
		got := data.written()
		if bytes.Equal(got, payload) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("target received %d/%d bytes", len(got), len(payload))
		}
		time.Sleep(time.Millisecond)
	}

	stream.recv <- &scoutv1.PortForwardData{DataType: &scoutv1.PortForwardData_Frame{Frame: &scoutv1.PortForwardFrame{ConnectionId: 1, FrameType: &scoutv1.PortForwardFrame_HalfClose{HalfClose: &scoutv1.PortForwardHalfClose{}}}}}
	dataStreams[1].reads <- []byte("reverse-after-half-close")
	dataStreams[2].reads <- []byte("independent")
	seen := map[uint64]string{}
	for len(seen) < 2 {
		message := waitPFMessage(t, stream.sent)
		if frame := message.GetFrame(); frame != nil && frame.GetData() != nil {
			seen[frame.GetConnectionId()] = string(frame.GetData().GetData())
		}
	}
	if seen[1] != "reverse-after-half-close" || seen[2] != "independent" {
		t.Fatalf("demultiplexed data = %#v", seen)
	}
	if stream.maxSend.Load() != 1 {
		t.Fatalf("maximum concurrent Send = %d, want 1", stream.maxSend.Load())
	}
	dataStreams[1].closeRead()
	seenHalfClose := false
	seenClose := false
	for !seenClose {
		message := waitPFMessage(t, stream.sent)
		frame := message.GetFrame()
		if frame == nil || frame.GetConnectionId() != 1 {
			continue
		}
		if frame.GetHalfClose() != nil {
			seenHalfClose = true
		}
		if frame.GetClose() != nil {
			seenClose = true
		}
	}
	if !seenHalfClose {
		t.Fatal("normal bidirectional EOF closed without target HALF_CLOSE")
	}

	attachment.stop(session.FinalizeReasonUserClose)
	stream.cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not return")
	}
}

func TestRemoteAttachment_BlockedSendDoesNotBlockHandlerReturn(t *testing.T) {
	baseline := goleak.IgnoreCurrent()
	defer goleak.VerifyNone(t, baseline)

	cfg := pfconfig.Default().DataPlane
	cfg.HandshakeTimeout = 25 * time.Millisecond
	cfg.JoinTimeout = 25 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pfs := newFakeTarget("pf-blocked-send")
	attachment := newAttachment(ctx, pfs, cfg, func(context.Context) error { return nil })
	stream := newBlockedPFStream(true)
	stream.recv <- clientHello()
	done := make(chan error, 1)
	go func() { done <- attachment.Serve(stream) }()

	select {
	case <-stream.sendEntered:
	case <-time.After(time.Second):
		t.Fatal("writer did not enter blocked Send")
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatalf("Serve error = %v, want bounded send failure", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Serve waited for blocked transport Send")
	}

	// Simulate grpc-go phase two: handler return tears down the base stream.
	stream.cancel()
	attachment.waitTransport()
}

func TestRemoteAttachment_BlockedRecvDoesNotBlockFinalization(t *testing.T) {
	baseline := goleak.IgnoreCurrent()
	defer goleak.VerifyNone(t, baseline)

	cfg := pfconfig.Default().DataPlane
	cfg.HandshakeTimeout = time.Second
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pfs := newFakeTarget("pf-blocked-recv")
	attachment := newAttachment(ctx, pfs, cfg, func(context.Context) error { return nil })
	stream := newBlockedPFStream(false)
	stream.recv <- clientHello()
	done := make(chan error, 1)
	go func() { done <- attachment.Serve(stream) }()

	select {
	case <-stream.sendEntered:
	case <-time.After(time.Second):
		t.Fatal("server handshake was not sent")
	}
	attachment.stop(session.FinalizeReasonUserClose)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Serve waited for blocked transport Recv")
	}

	stream.cancel()
	attachment.waitTransport()
}

// A failed OPEN rolls back alone, and DATA beyond Scout's window while the
// target takes nothing closes only that connection.
func TestRemoteAttachment_OpenRollbackAndWindowOverrunAreConnectionLocal(t *testing.T) {
	cfg := pfconfig.Default().DataPlane
	cfg.MaxFrameBytes = 1024
	cfg.ConnectionWindowBytes = 1024
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pfs := newFakeTarget("pf-rollback")
	blockedData := newTestHTTPStream(0)
	blockedData.writeGate = make(chan struct{})
	blockedData.writeHit = make(chan struct{})
	pfs.open = func(_ context.Context, id uint64) (tunnelConn, error) {
		if id == 1 {
			return nil, io.ErrUnexpectedEOF
		}
		return &testTunnel{transport: newTestHTTPConnection(), errStream: newTestHTTPStream(0), data: blockedData}, nil
	}
	attachment := newAttachment(ctx, pfs, cfg, func(context.Context) error { return nil })
	stream := newTestPFStream()
	done := make(chan error, 1)
	go func() { done <- attachment.Serve(stream) }()
	stream.recv <- clientHello()
	_ = waitPFMessage(t, stream.sent)

	stream.recv <- openFrame(1, []byte("rollback"))
	for {
		message := waitPFMessage(t, stream.sent)
		if frame := message.GetFrame(); frame != nil && frame.GetConnectionId() == 1 && frame.GetError() != nil {
			break
		}
	}
	waitPFCondition(t, func() bool { return attachment.connection(1) == nil })
	active, total := pfs.ConnectionStats()
	if active != 0 || total != 0 {
		t.Fatalf("failed OPEN stats = active %d, total %d; want zero", active, total)
	}

	stream.recv <- openFrame(2, []byte("bounded"))
	for {
		message := waitPFMessage(t, stream.sent)
		if frame := message.GetFrame(); frame != nil && frame.GetConnectionId() == 2 && frame.GetOpen() != nil {
			break
		}
	}
	stream.recv <- dataFrame(2, bytes.Repeat([]byte("f"), 600))
	select {
	case <-blockedData.writeHit:
	case <-time.After(time.Second):
		t.Fatal("target writer did not block")
	}
	stream.recv <- dataFrame(2, bytes.Repeat([]byte("o"), 600)) // 1200 bytes against a 1024-byte window
	for {
		message := waitPFMessage(t, stream.sent)
		if frame := message.GetFrame(); frame != nil && frame.GetConnectionId() == 2 && frame.GetError() != nil {
			if frame.GetError().GetCode() != scoutv1.PortForwardConnectionErrorCode_PORT_FORWARD_CONNECTION_ERROR_CODE_PROTOCOL {
				t.Fatalf("error code = %s, want PROTOCOL", frame.GetError().GetCode())
			}
			break
		}
	}
	waitPFCondition(t, func() bool { return attachment.connection(2) == nil })

	attachment.stop(session.FinalizeReasonUserClose)
	stream.cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Serve did not return")
	}
}

func waitPFCondition(t *testing.T, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for port-forward condition")
		}
		time.Sleep(time.Millisecond)
	}
}

// testHelperWindow is the helper's receive window in clientHello.
const testHelperWindow = 1024 * 1024

func clientHello() *scoutv1.PortForwardData {
	return &scoutv1.PortForwardData{DataType: &scoutv1.PortForwardData_ClientHello{ClientHello: &scoutv1.PortForwardClientHello{
		ProtocolVersion: scoutv1.PortForwardWireProtocol_PORT_FORWARD_WIRE_PROTOCOL_V2, ConnectionWindowBytes: testHelperWindow,
	}}}
}
func openFrame(id uint64, nonce []byte) *scoutv1.PortForwardData {
	return &scoutv1.PortForwardData{DataType: &scoutv1.PortForwardData_Frame{Frame: &scoutv1.PortForwardFrame{ConnectionId: id, FrameType: &scoutv1.PortForwardFrame_Open{Open: &scoutv1.PortForwardOpen{State: scoutv1.PortForwardOpenState_PORT_FORWARD_OPEN_STATE_REQUEST, Nonce: nonce}}}}}
}
func dataFrame(id uint64, payload []byte) *scoutv1.PortForwardData {
	return &scoutv1.PortForwardData{DataType: &scoutv1.PortForwardData_Frame{Frame: &scoutv1.PortForwardFrame{ConnectionId: id, FrameType: &scoutv1.PortForwardFrame_Data{Data: &scoutv1.PortForwardPayload{Data: payload}}}}}
}
func closeFrame(id uint64) *scoutv1.PortForwardData {
	return &scoutv1.PortForwardData{DataType: &scoutv1.PortForwardData_Frame{Frame: &scoutv1.PortForwardFrame{ConnectionId: id, FrameType: &scoutv1.PortForwardFrame_Close{Close: &scoutv1.PortForwardClose{}}}}}
}
func waitPFMessage(t *testing.T, messages <-chan *scoutv1.PortForwardData) *scoutv1.PortForwardData {
	t.Helper()
	select {
	case message := <-messages:
		return message
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for port-forward message")
		return nil
	}
}
