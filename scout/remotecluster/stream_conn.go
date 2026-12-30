// stream_conn.go is the net.Conn Scout's Kubernetes clients use for an agent
// cluster: one Dial stream through the tunnel gateway. TLS to the
// cluster's API runs end to end inside it.
//
// FLOW CONTROL. One goroutine receives and one sends; each side buffers at
// most a few frames. A reader that stops reading stops the receiver, which
// stops taking frames from the stream: its window fills, and the gateway and
// the agent stop sending — for this connection only.
//
// DEADLINES. A deadline makes a waiting Read or Write return
// os.ErrDeadlineExceeded; the stream stays open, and moving the deadline
// lets the next call wait again — the net.Conn contract HTTP clients and
// port-forward rely on. Write returns once its data is queued; the sender
// goroutine writes it to the stream.
//
// ENDING. CloseWrite sends close_write: the cluster side reads EOF and may
// still answer. Close returns at once; in the background the sender writes
// what Write queued, sends close_write and waits for the gateway to end the
// stream — it does once both sides closed — and only then cancels it, all
// within closeFlushBound: cancelling earlier would discard frames gRPC still
// holds. A stream that ends with a non-OK status is an error to Read, not
// io.EOF: a cut connection must not look like a complete answer.
package remotecluster

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
	"vortilis.com/vorpilot/internal/enterprise/tunnelwire"
)

// streamConnFrames bounds the frames each side of a connection buffers.
const streamConnFrames = 4

// closeFlushBound bounds how long a closed connection finishes its stream
// (ENDING). A variable only so tests can shorten it.
var closeFlushBound = 5 * time.Second

// tunnelAddr names the cluster end of a tunneled connection.
type tunnelAddr string

func (a tunnelAddr) Network() string { return "agent-tunnel" }
func (a tunnelAddr) String() string  { return string(a) }

type outgoingFrame struct {
	data       []byte
	closeWrite bool
}

// streamConn is safe for one concurrent reader, one concurrent writer and
// Close, as net.Conn requires.
type streamConn struct {
	stream controlv1.AgentTunnelDialService_DialClient
	cancel context.CancelFunc
	remote tunnelAddr

	incoming chan []byte // closed by the receiver when the stream ends for reading
	readErr  error       // why incoming was closed; written before closing it
	pending  []byte      // the rest of the frame Read is consuming
	readMu   sync.Mutex
	recvDone chan struct{} // closed when the receiver ended: the stream is over

	outgoing       chan outgoingFrame
	sendDone       chan struct{} // closed when the sender ended
	sendErr        error         // why it ended early; written before closing sendDone
	closeWriteSent bool          // the sender's own state
	writeMu        sync.Mutex
	writeShut      bool // CloseWrite was called; guarded by writeMu

	closing    chan struct{}
	closeOnce  sync.Once
	flushBound time.Duration // closeFlushBound when the connection was made

	readDeadline, writeDeadline connDeadline
}

// newStreamConn takes over stream (opened, Opened already received); cancel
// ends it. onDone runs once both goroutines ended — the stream is over.
func newStreamConn(stream controlv1.AgentTunnelDialService_DialClient, cancel context.CancelFunc, remote string, onDone func()) *streamConn {
	conn := &streamConn{
		stream: stream, cancel: cancel, remote: tunnelAddr(remote),
		incoming: make(chan []byte, streamConnFrames), recvDone: make(chan struct{}),
		outgoing: make(chan outgoingFrame, streamConnFrames),
		sendDone: make(chan struct{}), closing: make(chan struct{}), flushBound: closeFlushBound,
		readDeadline: newConnDeadline(), writeDeadline: newConnDeadline(),
	}
	// Two goroutines per connection; the one that ends last runs onDone.
	var running atomic.Int32
	running.Store(2)
	ended := func() {
		if running.Add(-1) == 0 && onDone != nil {
			onDone()
		}
	}
	go func() {
		defer ended()
		conn.receive()
	}()
	go func() {
		defer ended()
		conn.send()
	}()
	return conn
}

// receive moves frames from the stream to Read until the stream ends.
func (c *streamConn) receive() {
	defer close(c.recvDone)
	delivering := true
	finish := func(err error) {
		if delivering {
			c.readErr = err
			close(c.incoming)
			delivering = false
		}
	}
	for {
		response, err := c.stream.Recv()
		if err != nil {
			if errors.Is(err, io.EOF) {
				finish(io.EOF)
			} else {
				finish(fmt.Errorf("agent tunnel stream ended: %w", err))
			}
			// The stream is over: whatever is still queued cannot be sent.
			c.cancel()
			return
		}
		switch frame := response.GetFrame().(type) {
		case *controlv1.DialResponse_Data:
			if !delivering {
				continue // data after close_write: a broken peer, ignored
			}
			select {
			case c.incoming <- frame.Data:
			case <-c.closing:
				finish(net.ErrClosed)
			}
		case *controlv1.DialResponse_CloseWrite:
			finish(io.EOF)
		}
	}
}

// send moves queued writes to the stream; after Close it finishes the stream
// (ENDING).
func (c *streamConn) send() {
	defer close(c.sendDone)
	for {
		select {
		case frame := <-c.outgoing:
			if err := c.sendFrame(frame); err != nil {
				c.sendErr = err
				c.cancel()
				return
			}
		case <-c.closing:
			c.finish()
			return
		case <-c.recvDone:
			c.sendErr = net.ErrClosed // the stream is over: nothing can be sent
			return
		}
	}
}

// finish writes what is queued, sends close_write and waits for the stream's
// end, within closeFlushBound; then cancels it.
func (c *streamConn) finish() {
	bound := time.AfterFunc(c.flushBound, c.cancel)
	defer bound.Stop()
	defer c.cancel()
	for queued := true; queued; {
		select {
		case frame := <-c.outgoing:
			if c.sendFrame(frame) != nil {
				return
			}
		default:
			queued = false
		}
	}
	if !c.closeWriteSent && c.sendFrame(outgoingFrame{closeWrite: true}) != nil {
		return
	}
	// Frames gRPC still holds go out before the stream ends; the bound
	// cancels a peer that never closes its side.
	<-c.recvDone
}

func (c *streamConn) sendFrame(frame outgoingFrame) error {
	request := &controlv1.DialRequest{Frame: &controlv1.DialRequest_Data{Data: frame.data}}
	if frame.closeWrite {
		request = &controlv1.DialRequest{Frame: &controlv1.DialRequest_CloseWrite{CloseWrite: true}}
		c.closeWriteSent = true
	}
	if err := c.stream.Send(request); err != nil {
		return fmt.Errorf("agent tunnel stream send: %w", err)
	}
	return nil
}

func (c *streamConn) Read(b []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if isClosed(c.closing) {
		return 0, net.ErrClosed
	}
	if isClosed(c.readDeadline.wait()) {
		return 0, os.ErrDeadlineExceeded
	}
	if len(b) == 0 {
		return 0, nil
	}
	if len(c.pending) == 0 {
		select {
		case frame, ok := <-c.incoming:
			if !ok {
				return 0, c.readErr
			}
			c.pending = frame
		case <-c.readDeadline.wait():
			return 0, os.ErrDeadlineExceeded
		case <-c.closing:
			return 0, net.ErrClosed
		}
	}
	n := copy(b, c.pending)
	c.pending = c.pending[n:]
	return n, nil
}

func (c *streamConn) Write(b []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.writeShut {
		return 0, errWriteClosed
	}
	written := 0
	for written < len(b) {
		size := min(len(b)-written, tunnelwire.MaxChunkBytes)
		frame := outgoingFrame{data: append([]byte(nil), b[written:written+size]...)}
		if err := c.enqueue(frame); err != nil {
			return written, err
		}
		written += size
	}
	return written, nil
}

var errWriteClosed = errors.New("agent tunnel connection: write side closed")

// enqueue waits for room in the send queue. CALLER HOLDS writeMu.
func (c *streamConn) enqueue(frame outgoingFrame) error {
	if isClosed(c.closing) {
		// Checked first: with room in the queue the select below could take
		// the frame after Close, and nothing would ever send it.
		return net.ErrClosed
	}
	if isClosed(c.writeDeadline.wait()) {
		return os.ErrDeadlineExceeded
	}
	if isClosed(c.sendDone) {
		// The stream is over: queuing would hide that from the writer.
		if c.sendErr != nil {
			return c.sendErr
		}
		return net.ErrClosed
	}
	select {
	case c.outgoing <- frame:
		return nil
	case <-c.writeDeadline.wait():
		return os.ErrDeadlineExceeded
	case <-c.sendDone:
		if c.sendErr != nil {
			return c.sendErr
		}
		return net.ErrClosed
	case <-c.closing:
		return net.ErrClosed
	}
}

// CloseWrite tells the cluster side that nothing more comes; reading goes on.
func (c *streamConn) CloseWrite() error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.writeShut {
		return nil
	}
	if err := c.enqueue(outgoingFrame{closeWrite: true}); err != nil {
		return err // the write deadline applies here too
	}
	c.writeShut = true
	return nil
}

// Close returns at once; queued writes are flushed in the background.
func (c *streamConn) Close() error {
	c.closeOnce.Do(func() { close(c.closing) })
	return nil
}

func (c *streamConn) LocalAddr() net.Addr  { return tunnelAddr("scout") }
func (c *streamConn) RemoteAddr() net.Addr { return c.remote }

func (c *streamConn) SetDeadline(t time.Time) error {
	c.readDeadline.set(t)
	c.writeDeadline.set(t)
	return nil
}

func (c *streamConn) SetReadDeadline(t time.Time) error {
	c.readDeadline.set(t)
	return nil
}

func (c *streamConn) SetWriteDeadline(t time.Time) error {
	c.writeDeadline.set(t)
	return nil
}

var _ net.Conn = (*streamConn)(nil)
