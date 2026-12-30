// attachment.go implements the wire-v2 server-side multiplexer. Each logical
// helper connection owns an independent Kubernetes upgraded transport, opened
// by the session (session.PortForwardSession.OpenConnection), and its own
// flow-control windows (window.go); writer.go serializes the frames onto the
// helper's stream.
package remotepf

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	scoutv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/core/session"
	"vortilis.com/vorpilot/internal/enterprise/pfconfig"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// Stream is the narrow helper transport used by the multiplexer. grpc-go
// permits one concurrent Send and one concurrent Recv.
type Stream interface {
	Send(*scoutv1.PortForwardData) error
	Recv() (*scoutv1.PortForwardData, error)
	Context() context.Context
}

// tunnelConn is one Kubernetes port-forward connection to the target
// (session.PortForwardConnection).
type tunnelConn interface {
	Write([]byte) (int, error)
	Read([]byte) (int, error)
	CloseWrite() error
	ErrorStream() io.Reader
	Close()
}

// target is what an attachment needs of the session it multiplexes.
type target interface {
	ID() string
	SetRemoteLocalPort(int32) error
	OpenConnection(ctx context.Context, connectionID uint64, setupTimeout time.Duration) (tunnelConn, error)
	MarkConnectionStarted()
	MarkConnectionEnded()
	Logger() *logpkg.Logger
}

// sessionTarget adapts *session.PortForwardSession to target.
type sessionTarget struct{ *session.PortForwardSession }

// OpenConnection returns a nil interface on error, never a typed nil.
func (t sessionTarget) OpenConnection(ctx context.Context, connectionID uint64, setupTimeout time.Duration) (tunnelConn, error) {
	connection, err := t.PortForwardSession.OpenConnection(ctx, connectionID, setupTimeout)
	if err != nil {
		return nil, err
	}
	return connection, nil
}

type remoteConnection struct {
	id      uint64
	ctx     context.Context
	cancel  context.CancelFunc
	inbound *inboundQueue
	recv    recvWindow
	send    sendWindow
	tunnel  tunnelConn

	mu                sync.Mutex
	started           bool
	helperHalfClose   bool
	helperHalfApplied bool
	targetHalfClose   bool
	finishOnce        sync.Once

	// Guarded by Attachment.connectionsMu (admission.go): ending — no frame of
	// the helper can matter to the connection any more, since endingSince;
	// waitingSlot — admitted at the limit, waiting for an ending connection's
	// slot before its tunnel opens.
	ending      bool
	endingSince time.Time
	waitingSlot bool
}

type remoteOutbound struct {
	message *scoutv1.PortForwardData
	result  chan error
}

// Attachment is the one helper attached to a remote session (Manager.Claim).
type Attachment struct {
	ctx       context.Context
	cancel    context.CancelFunc
	session   target
	cfg       pfconfig.DataPlaneConfig
	checkOpen func(context.Context) error
	// writerSend observes every Send of the writer (metrics.go); nil without
	// metrics. Set before the writer starts.
	writerSend prometheus.Observer

	streamMu sync.Mutex
	stream   Stream

	writerQueue chan remoteOutbound
	// controlQueue carries frames that must not wait behind queued DATA:
	// handshake, terminal errors, and errors for connections being abandoned.
	// The writer drains it first, then windows (writer.go).
	controlQueue chan remoteOutbound
	windows      *windowReports
	// helperWindow is the helper's receive window per connection from its
	// ClientHello. Set before the first OPEN is dispatched.
	helperWindow uint64
	received     chan *scoutv1.PortForwardData
	recvErr      chan error
	receiverDone chan struct{}
	writerDone   chan struct{}

	connectionsMu sync.Mutex
	connections   map[uint64]*remoteConnection
	highestID     uint64
	// waiting counts the connections waiting for a slot (admission.go);
	// slotFreed is closed and replaced whenever a connection finishes.
	waiting      int
	slotFreed    chan struct{}
	connectionWG sync.WaitGroup
	stopOnce     sync.Once
	closing      atomic.Bool
	// terminalQueued: stop left the reason in the queue without waiting for it,
	// so Serve waits for the writer before it returns and gRPC ends the stream.
	terminalQueued atomic.Bool

	// Writer goroutine only (noteSlowSend).
	slowSends       int
	lastSlowSendLog time.Time
}

func newAttachment(parent context.Context, t target, cfg pfconfig.DataPlaneConfig, checkOpen func(context.Context) error) *Attachment {
	ctx, cancel := context.WithCancel(parent)
	return &Attachment{
		ctx: ctx, cancel: cancel, session: t, cfg: cfg, checkOpen: checkOpen,
		writerQueue:  make(chan remoteOutbound, cfg.WriterQueueCapacity),
		controlQueue: make(chan remoteOutbound, 2*cfg.MaxConnectionsPerSession),
		windows:      newWindowReports(),
		received:     make(chan *scoutv1.PortForwardData, 1), recvErr: make(chan error, 1),
		receiverDone: make(chan struct{}), writerDone: make(chan struct{}),
		connections: make(map[uint64]*remoteConnection, cfg.MaxConnectionsPerSession),
		slotFreed:   make(chan struct{}),
	}
}

// Serve owns the helper handshake and dispatch. Finalization deliberately does
// not wait for receiverDone/writerDone; the RPC must return first so grpc-go can
// unblock a base transport call.
func (a *Attachment) Serve(stream Stream) error {
	a.streamMu.Lock()
	if a.stream != nil {
		a.streamMu.Unlock()
		return fmt.Errorf("port-forward helper is already attached")
	}
	a.stream = stream
	a.streamMu.Unlock()

	go a.receiveLoop(stream)
	go a.writerLoop(stream)
	first, err := a.waitForMessage(a.cfg.HandshakeTimeout)
	if err != nil {
		a.stop(FinalizeReasonHelperDisconnect)
		return err
	}
	if err := a.validateClientHello(first); err != nil {
		a.sendHandshakeTerminal(err)
		a.stop(FinalizeReasonHelperDisconnect)
		return err
	}
	if err := a.sendBounded(&scoutv1.PortForwardData{DataType: &scoutv1.PortForwardData_ServerHello{ServerHello: &scoutv1.PortForwardServerHello{
		AcceptedVersion: WireProtocol,
		MaxFrameBytes:   uint32(a.cfg.MaxFrameBytes), MaxConnections: uint32(a.cfg.MaxConnectionsPerSession),
		WriterQueueCapacity: uint32(a.cfg.WriterQueueCapacity), ConnectionWindowBytes: uint32(a.cfg.ConnectionWindowBytes),
	}}}, a.cfg.HandshakeTimeout); err != nil {
		a.stop(FinalizeReasonHelperDisconnect)
		return fmt.Errorf("send port-forward ServerHello: %w", err)
	}
	if logger := a.sessionLogger(); logger != nil {
		logger.TypedInfof(logpkg.LogTypeSession, "Remote port-forward session %s attached: wire v2, connection window %d bytes helper / %d bytes Scout",
			a.session.ID(), a.helperWindow, a.cfg.ConnectionWindowBytes)
	}
	for {
		select {
		case <-a.ctx.Done():
			if a.terminalQueued.Load() {
				select {
				case <-a.writerDone:
				case <-time.After(a.cfg.TerminalNotifyTimeout):
				}
			}
			return context.Cause(a.ctx)
		case err := <-a.recvErr:
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		case message := <-a.received:
			if err := a.dispatch(message); err != nil {
				a.enqueueTerminal(scoutv1.PortForwardTerminalErrorCode_PORT_FORWARD_TERMINAL_ERROR_CODE_PROTOCOL, err.Error())
				return err
			}
		}
	}
}

func (a *Attachment) receiveLoop(stream Stream) {
	defer close(a.receiverDone)
	for {
		message, err := stream.Recv()
		if err != nil {
			select {
			case a.recvErr <- err:
			default:
			}
			return
		}
		select {
		case a.received <- message:
		case <-a.ctx.Done():
			return
		}
	}
}

func (a *Attachment) waitForMessage(timeout time.Duration) (*scoutv1.PortForwardData, error) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-a.ctx.Done():
		return nil, context.Cause(a.ctx)
	case <-timer.C:
		return nil, fmt.Errorf("port-forward ClientHello timeout")
	case err := <-a.recvErr:
		return nil, err
	case message := <-a.received:
		return message, nil
	}
}

// errUnsupportedWireVersion marks a ClientHello of another wire version; it is
// answered with UNSUPPORTED_VERSION rather than PROTOCOL.
var errUnsupportedWireVersion = errors.New("unsupported port-forward wire version")

func (a *Attachment) validateClientHello(message *scoutv1.PortForwardData) error {
	if message == nil || message.GetClientHello() == nil {
		return fmt.Errorf("first port-forward message must be ClientHello")
	}
	hello := message.GetClientHello()
	switch version := hello.GetProtocolVersion(); version {
	case WireProtocol:
	case scoutv1.PortForwardWireProtocol_PORT_FORWARD_WIRE_PROTOCOL_V1:
		// Helpers built before wire v2 recognize "wire-v1" in this text as a
		// version mismatch, stop retrying and tell the user to update vorpf.
		return fmt.Errorf("%w: this helper speaks only wire-v1, Scout requires wire v2; update vorpf", errUnsupportedWireVersion)
	default:
		return fmt.Errorf("%w %s: Scout speaks wire v2", errUnsupportedWireVersion, version)
	}
	window := hello.GetConnectionWindowBytes()
	if int(window) < a.cfg.MaxFrameBytes || window > pfconfig.MaxConnectionWindowBytes {
		return fmt.Errorf("helper connection window must be between %d and %d bytes", a.cfg.MaxFrameBytes, pfconfig.MaxConnectionWindowBytes)
	}
	a.helperWindow = uint64(window)
	if port := hello.GetLocalPort(); port != 0 {
		if port > 65535 {
			return fmt.Errorf("helper local port must be between 1 and 65535")
		}
		if err := a.session.SetRemoteLocalPort(int32(port)); err != nil {
			return fmt.Errorf("record helper local port: %w", err)
		}
	}
	return nil
}

func (a *Attachment) sendHandshakeTerminal(err error) {
	code := scoutv1.PortForwardTerminalErrorCode_PORT_FORWARD_TERMINAL_ERROR_CODE_PROTOCOL
	if errors.Is(err, errUnsupportedWireVersion) {
		code = scoutv1.PortForwardTerminalErrorCode_PORT_FORWARD_TERMINAL_ERROR_CODE_UNSUPPORTED_VERSION
	}
	_ = a.sendBounded(&scoutv1.PortForwardData{DataType: &scoutv1.PortForwardData_TerminalError{TerminalError: &scoutv1.PortForwardTerminalError{
		Code: code, Message: err.Error(), SupportedVersions: []scoutv1.PortForwardWireProtocol{WireProtocol},
	}}}, a.cfg.HandshakeTimeout)
}

func (a *Attachment) dispatch(message *scoutv1.PortForwardData) error {
	if message == nil || message.GetFrame() == nil {
		return fmt.Errorf("non-frame traffic after handshake")
	}
	frame := message.GetFrame()
	if frame.GetConnectionId() == 0 {
		return fmt.Errorf("connection ID zero is invalid")
	}
	switch {
	case frame.GetOpen() != nil:
		return a.open(frame.GetConnectionId(), frame.GetOpen())
	case frame.GetData() != nil:
		return a.data(frame.GetConnectionId(), frame.GetData().GetData())
	case frame.GetHalfClose() != nil:
		return a.halfClose(frame.GetConnectionId())
	case frame.GetClose() != nil:
		return a.close(frame.GetConnectionId())
	case frame.GetWindow() != nil:
		return a.window(frame.GetConnectionId(), frame.GetWindow().GetConsumedBytes())
	case frame.GetError() != nil:
		if connection := a.connection(frame.GetConnectionId()); connection != nil {
			// A failure of the helper's local end follows the DATA it sent: hand
			// that data to the target, then close. Other errors abandon now.
			if frame.GetError().GetCode() == scoutv1.PortForwardConnectionErrorCode_PORT_FORWARD_CONNECTION_ERROR_CODE_TARGET_IO && a.markEnding(connection) {
				connection.inbound.markClose()
			} else {
				a.finishConnection(connection)
			}
			// The helper controls the message text; log only the typed code.
			if logger := a.sessionLogger(); logger != nil {
				logger.TypedInfof(logpkg.LogTypeSession, "Helper closed remote port-forward connection %d of session %s: %s", connection.id, a.session.ID(), frame.GetError().GetCode())
			}
		}
		return nil
	default:
		return fmt.Errorf("frame has no type")
	}
}

func (a *Attachment) open(id uint64, open *scoutv1.PortForwardOpen) error {
	if open.GetState() != scoutv1.PortForwardOpenState_PORT_FORWARD_OPEN_STATE_REQUEST || len(open.GetNonce()) == 0 {
		a.connectionError(id, scoutv1.PortForwardConnectionErrorCode_PORT_FORWARD_CONNECTION_ERROR_CODE_PROTOCOL, "invalid OPEN request")
		return nil
	}
	if err := a.checkOpen(a.ctx); err != nil {
		a.connectionError(id, scoutv1.PortForwardConnectionErrorCode_PORT_FORWARD_CONNECTION_ERROR_CODE_OPEN_FAILED, err.Error())
		return nil
	}
	a.connectionsMu.Lock()
	if a.closing.Load() || id <= a.highestID {
		a.connectionsMu.Unlock()
		a.connectionError(id, scoutv1.PortForwardConnectionErrorCode_PORT_FORWARD_CONNECTION_ERROR_CODE_PROTOCOL, "session is closing or connection ID was reused")
		return nil
	}
	decision := a.admissionLocked(time.Now())
	if decision == admitRefused {
		a.connectionsMu.Unlock()
		a.connectionError(id, scoutv1.PortForwardConnectionErrorCode_PORT_FORWARD_CONNECTION_ERROR_CODE_BACKPRESSURE, "connection limit reached")
		return nil
	}
	// A waiting connection is in the map from the start, so the helper's error
	// for an OPEN it gave up on finds and ends it.
	connection := a.newConnection(id)
	wait := decision == admitAfterWait
	if wait {
		connection.waitingSlot = true
		a.waiting++
	}
	a.connections[id] = connection
	a.highestID = id
	a.connectionWG.Add(1)
	a.connectionsMu.Unlock()
	nonce := append([]byte(nil), open.GetNonce()...)
	go func() {
		defer a.connectionWG.Done()
		if wait && !a.awaitSlot(connection) {
			if connection.ctx.Err() == nil {
				a.connectionError(id, scoutv1.PortForwardConnectionErrorCode_PORT_FORWARD_CONNECTION_ERROR_CODE_BACKPRESSURE, "connection limit reached")
				a.finishConnection(connection)
			}
			return
		}
		a.openTunnel(connection, nonce)
	}()
	return nil
}

// openTunnel opens the Kubernetes connection of an admitted OPEN and accepts
// the OPEN, or reports OPEN_FAILED.
func (a *Attachment) openTunnel(connection *remoteConnection, nonce []byte) {
	id := connection.id
	tunnel, err := a.session.OpenConnection(connection.ctx, id, a.cfg.CloseTimeout)
	if err != nil {
		a.connectionError(id, scoutv1.PortForwardConnectionErrorCode_PORT_FORWARD_CONNECTION_ERROR_CODE_OPEN_FAILED, err.Error())
		a.finishConnection(connection)
		return
	}
	connection.mu.Lock()
	if connection.ctx.Err() != nil {
		connection.mu.Unlock()
		tunnel.Close()
		return
	}
	connection.tunnel = tunnel
	connection.started = true
	a.session.MarkConnectionStarted()
	connection.mu.Unlock()
	if !a.enqueueFor(connection, &scoutv1.PortForwardData{DataType: &scoutv1.PortForwardData_Frame{Frame: &scoutv1.PortForwardFrame{ConnectionId: id, FrameType: &scoutv1.PortForwardFrame_Open{Open: &scoutv1.PortForwardOpen{State: scoutv1.PortForwardOpenState_PORT_FORWARD_OPEN_STATE_ACCEPTED, Nonce: nonce}}}}}) {
		a.finishConnection(connection)
		return
	}
	a.startTunnelLoops(connection)
}

func (a *Attachment) data(id uint64, payload []byte) error {
	connection := a.connection(id)
	if connection == nil {
		a.connectionError(id, scoutv1.PortForwardConnectionErrorCode_PORT_FORWARD_CONNECTION_ERROR_CODE_PROTOCOL, "unknown connection ID")
		return nil
	}
	if len(payload) == 0 || len(payload) > a.cfg.MaxFrameBytes {
		a.connectionError(id, scoutv1.PortForwardConnectionErrorCode_PORT_FORWARD_CONNECTION_ERROR_CODE_PROTOCOL, "invalid DATA frame size")
		a.finishConnection(connection)
		return nil
	}
	connection.mu.Lock()
	opened := connection.started
	halfClosed := connection.helperHalfClose
	connection.mu.Unlock()
	if !opened {
		a.connectionError(id, scoutv1.PortForwardConnectionErrorCode_PORT_FORWARD_CONNECTION_ERROR_CODE_PROTOCOL, "DATA received before OPEN was accepted")
		a.finishConnection(connection)
		return nil
	}
	if halfClosed {
		a.connectionError(id, scoutv1.PortForwardConnectionErrorCode_PORT_FORWARD_CONNECTION_ERROR_CODE_PROTOCOL, "DATA received after HALF_CLOSE")
		a.finishConnection(connection)
		return nil
	}
	if connection.ctx.Err() != nil {
		return nil
	}
	// The window bounds the queue, so the dispatcher never waits on a slow
	// target and the other connections keep moving.
	if err := connection.recv.accept(len(payload)); err != nil {
		a.connectionError(id, scoutv1.PortForwardConnectionErrorCode_PORT_FORWARD_CONNECTION_ERROR_CODE_PROTOCOL, err.Error())
		a.finishConnection(connection)
		return nil
	}
	connection.inbound.push(payload)
	return nil
}

func (a *Attachment) close(id uint64) error {
	// A connection remains addressable briefly while finishConnection cancels
	// its workers. A late or duplicate CLOSE belongs to that connection and must
	// not turn ordinary teardown into a terminal attachment protocol error.
	if connection := a.connection(id); connection != nil {
		if a.markEnding(connection) {
			connection.inbound.markClose()
		} else {
			a.finishConnection(connection) // waiting for a slot: nothing to drain
		}
	}
	return nil
}

func (a *Attachment) halfClose(id uint64) error {
	connection := a.connection(id)
	if connection == nil {
		a.connectionError(id, scoutv1.PortForwardConnectionErrorCode_PORT_FORWARD_CONNECTION_ERROR_CODE_PROTOCOL, "unknown connection ID")
		return nil
	}
	connection.mu.Lock()
	valid := connection.started && !connection.helperHalfClose
	if valid {
		connection.helperHalfClose = true
	}
	// The target closed its side first: with this HALF_CLOSE both directions
	// are closed and the connection only finishes from here (the helper's CLOSE
	// follows). A target EOF that comes later is marked by Scout's own final
	// CLOSE (normalClose) or, while Scout still writes, by the helper's CLOSE.
	targetClosed := connection.targetHalfClose
	connection.mu.Unlock()
	if !valid {
		a.connectionError(id, scoutv1.PortForwardConnectionErrorCode_PORT_FORWARD_CONNECTION_ERROR_CODE_PROTOCOL, "duplicate or premature HALF_CLOSE")
		a.finishConnection(connection)
		return nil
	}
	if targetClosed {
		a.markEnding(connection)
	}
	// Serialize the marker behind already accepted DATA. The writer then closes
	// the Kubernetes stream's write direction with an empty FIN DATA frame while
	// its read direction remains available for the target response.
	connection.inbound.markHalfClose()
	return nil
}

func (a *Attachment) startTunnelLoops(connection *remoteConnection) {
	connection.mu.Lock()
	tunnel := connection.tunnel
	connection.mu.Unlock()
	if tunnel == nil {
		return
	}
	a.connectionWG.Add(3)
	go a.writeTunnel(connection, tunnel)
	go a.readTunnel(connection, tunnel)
	go a.readTunnelError(connection, tunnel)
}

// writeTunnel hands the helper's input to the Kubernetes stream. Each write
// returns window to the helper; a target that stops reading holds only this
// connection's window.
func (a *Attachment) writeTunnel(connection *remoteConnection, tunnel tunnelConn) {
	defer a.connectionWG.Done()
	for {
		item, ok := connection.inbound.next(connection.ctx.Done())
		if !ok {
			return
		}
		switch {
		case item.close:
			a.finishConnection(connection)
			return
		case item.halfClose:
			if !a.applyHelperHalfClose(connection, tunnel) {
				return
			}
		default:
			if err := writeAll(tunnel, item.data); err != nil {
				if connection.ctx.Err() != nil {
					return
				}
				a.connectionFailure(connection, scoutv1.PortForwardConnectionErrorCode_PORT_FORWARD_CONNECTION_ERROR_CODE_TARGET_IO, err.Error())
				a.finishConnection(connection)
				return
			}
			if connection.recv.took(len(item.data)) {
				a.windows.add(connection)
			}
		}
	}
}

func (a *Attachment) applyHelperHalfClose(connection *remoteConnection, tunnel tunnelConn) bool {
	if err := tunnel.CloseWrite(); err != nil {
		if connection.ctx.Err() == nil {
			a.connectionFailure(connection, scoutv1.PortForwardConnectionErrorCode_PORT_FORWARD_CONNECTION_ERROR_CODE_TARGET_IO, err.Error())
			a.finishConnection(connection)
		}
		return false
	}
	connection.mu.Lock()
	connection.helperHalfApplied = true
	bothClosed := connection.targetHalfClose
	connection.mu.Unlock()
	if bothClosed {
		a.normalClose(connection)
	}
	return true
}

// readTunnel forwards the target's output to the helper. It reads only as much
// as the helper's window allows; with no credit it stops reading, so a slow
// local reader slows only its own target, through the Kubernetes stream.
func (a *Attachment) readTunnel(connection *remoteConnection, tunnel tunnelConn) {
	defer a.connectionWG.Done()
	buffer := make([]byte, a.cfg.MaxFrameBytes)
	for {
		credit, err := connection.send.wait(connection.ctx)
		if err != nil {
			return
		}
		n, err := tunnel.Read(buffer[:min(len(buffer), credit)])
		if n > 0 {
			connection.send.spend(n)
			payload := append([]byte(nil), buffer[:n]...)
			if !a.enqueueFor(connection, &scoutv1.PortForwardData{DataType: &scoutv1.PortForwardData_Frame{Frame: &scoutv1.PortForwardFrame{ConnectionId: connection.id, FrameType: &scoutv1.PortForwardFrame_Data{Data: &scoutv1.PortForwardPayload{Data: payload}}}}}) {
				return
			}
		}
		if err != nil {
			a.handleTunnelReadEnd(connection, err)
			return
		}
	}
}

func (a *Attachment) handleTunnelReadEnd(connection *remoteConnection, err error) {
	if connection.ctx.Err() != nil {
		return
	}
	if !errors.Is(err, io.EOF) {
		a.connectionFailure(connection, scoutv1.PortForwardConnectionErrorCode_PORT_FORWARD_CONNECTION_ERROR_CODE_TARGET_IO, err.Error())
		a.finishConnection(connection)
		return
	}
	connection.mu.Lock()
	already := connection.targetHalfClose
	connection.targetHalfClose = true
	helperHalfClosed := connection.helperHalfApplied
	connection.mu.Unlock()
	if !already && !a.enqueueFor(connection, &scoutv1.PortForwardData{DataType: &scoutv1.PortForwardData_Frame{Frame: &scoutv1.PortForwardFrame{ConnectionId: connection.id, FrameType: &scoutv1.PortForwardFrame_HalfClose{HalfClose: &scoutv1.PortForwardHalfClose{}}}}}) {
		a.finishConnection(connection)
		return
	}
	if helperHalfClosed {
		a.normalClose(connection)
	}
}

func (a *Attachment) readTunnelError(connection *remoteConnection, tunnel tunnelConn) {
	defer a.connectionWG.Done()
	message, err := io.ReadAll(io.LimitReader(tunnel.ErrorStream(), int64(a.cfg.MaxFrameBytes)+1))
	if connection.ctx.Err() != nil {
		return
	}
	if len(message) > 0 {
		a.connectionFailure(connection, scoutv1.PortForwardConnectionErrorCode_PORT_FORWARD_CONNECTION_ERROR_CODE_TARGET_IO, string(message))
		a.finishConnection(connection)
	} else if err != nil && connection.ctx.Err() == nil {
		a.connectionFailure(connection, scoutv1.PortForwardConnectionErrorCode_PORT_FORWARD_CONNECTION_ERROR_CODE_TARGET_IO, err.Error())
		a.finishConnection(connection)
	}
}

func writeAll(writer io.Writer, payload []byte) error {
	for len(payload) > 0 {
		n, err := writer.Write(payload)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		payload = payload[n:]
	}
	return nil
}

func (a *Attachment) connection(id uint64) *remoteConnection {
	a.connectionsMu.Lock()
	defer a.connectionsMu.Unlock()
	return a.connections[id]
}

func (a *Attachment) finishConnection(connection *remoteConnection) {
	if connection == nil {
		return
	}
	connection.finishOnce.Do(func() {
		connection.cancel()
		connection.mu.Lock()
		tunnel := connection.tunnel
		started := connection.started
		connection.mu.Unlock()
		if tunnel != nil {
			tunnel.Close()
		}
		a.connectionsMu.Lock()
		delete(a.connections, connection.id)
		a.releaseLocked(connection)
		a.connectionsMu.Unlock()
		if started {
			a.session.MarkConnectionEnded()
		}
	})
}

// accessChangedMessage is known to vorpf, which shows a text of its own for it.
const accessChangedMessage = "cluster access changed or became unavailable; create a new port forward"

func (a *Attachment) stop(reason session.FinalizeReason) {
	a.stopOnce.Do(func() {
		a.rejectNewWork()
		switch reason {
		case FinalizeReasonAuthorityDeny:
			// Closed at once, without a wait here: Serve gives the writer its time.
			a.terminalQueued.Store(true)
			a.enqueueTerminal(scoutv1.PortForwardTerminalErrorCode_PORT_FORWARD_TERMINAL_ERROR_CODE_POLICY_DENIED, "port-forward authority denied the session")
		case FinalizeReasonAuthorityLost:
			// Every session of this scout-pf ends at the same moment: no wait here
			// either.
			a.terminalQueued.Store(true)
			a.enqueueTerminal(scoutv1.PortForwardTerminalErrorCode_PORT_FORWARD_TERMINAL_ERROR_CODE_SESSION_CLOSED, accessChangedMessage)
		case session.FinalizeReasonReaper:
			a.sendTerminalBestEffort(
				scoutv1.PortForwardTerminalErrorCode_PORT_FORWARD_TERMINAL_ERROR_CODE_SESSION_CLOSED,
				"port-forward session reaped after idle timeout",
			)
		case session.FinalizeReasonCredentialRotation:
			a.sendTerminalBestEffort(
				scoutv1.PortForwardTerminalErrorCode_PORT_FORWARD_TERMINAL_ERROR_CODE_SESSION_CLOSED,
				accessChangedMessage,
			)
		case FinalizeReasonLinkReused:
			// vorpf knows this text (its ActiveFailureMessage); an older one says
			// that the port forward stopped and has to be created again.
			a.sendTerminalBestEffort(
				scoutv1.PortForwardTerminalErrorCode_PORT_FORWARD_TERMINAL_ERROR_CODE_SESSION_CLOSED,
				"the link of this port forward was used a second time; create a new port forward",
			)
		}
		a.cancel()
		a.connectionsMu.Lock()
		connections := make([]*remoteConnection, 0, len(a.connections))
		for _, connection := range a.connections {
			connections = append(connections, connection)
		}
		a.connectionsMu.Unlock()
		for _, connection := range connections {
			a.finishConnection(connection)
		}
	})
}

func (a *Attachment) rejectNewWork() {
	a.connectionsMu.Lock()
	a.closing.Store(true)
	a.connectionsMu.Unlock()
}

func (a *Attachment) sendTerminalBestEffort(code scoutv1.PortForwardTerminalErrorCode, message string) {
	a.streamMu.Lock()
	attached := a.stream != nil
	a.streamMu.Unlock()
	if !attached || a.cfg.TerminalNotifyTimeout <= 0 {
		return
	}
	_ = a.sendBounded(&scoutv1.PortForwardData{DataType: &scoutv1.PortForwardData_TerminalError{TerminalError: &scoutv1.PortForwardTerminalError{
		Code: code, Message: message,
	}}}, a.cfg.TerminalNotifyTimeout)
}

func (a *Attachment) waitOwned(timeout time.Duration) bool {
	done := make(chan struct{})
	go func() { a.connectionWG.Wait(); close(done) }()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
		return true
	case <-timer.C:
		return false
	}
}

func (a *Attachment) waitOwnedUnbounded() {
	a.connectionWG.Wait()
}

func (a *Attachment) waitTransport() {
	<-a.receiverDone
	<-a.writerDone
}
