// window.go implements wire-v2 flow control for one helper
// attachment: a receive window and a send window per connection,
// the byte-bounded queue between the dispatcher and the Kubernetes stream, and
// the queue of WINDOW reports the writer sends ahead of DATA.
//
// Each direction of each connection has its own window, so a slow reader on
// either end holds only its own connection. Scout reads a connection's
// Kubernetes stream only while the helper's window has room, which leaves the
// rest to the agent tunnel's stream window or TCP; the helper does the same
// with its local socket. Neither receiver ever waits for room: a peer that
// sends beyond the window breaks the protocol for that connection.
package remotepf

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"

	scoutv1 "vortilis.com/vorpilot/gen/go/scout/v1"
)

var errWindowExceeded = errors.New("DATA exceeds the connection window")

// inboundItem is the next piece of helper input for the Kubernetes stream:
// DATA, or the HALF_CLOSE / CLOSE that followed it.
type inboundItem struct {
	data      []byte
	halfClose bool
	close     bool
}

// inboundQueue holds the helper's DATA for one connection until writeTunnel
// hands it to the Kubernetes stream, then the helper's HALF_CLOSE and CLOSE.
// The dispatcher pushes without waiting; recvWindow keeps the payload within
// one window. Small frames are coalesced into chunks of at most maxChunk bytes,
// so memory follows the bytes held, not the number of frames.
type inboundQueue struct {
	mu        sync.Mutex
	chunks    [][]byte
	halfClose bool
	close     bool
	ready     chan struct{} // cap 1: something was queued
	maxChunk  int
}

func newInboundQueue(maxChunk int) *inboundQueue {
	return &inboundQueue{ready: make(chan struct{}, 1), maxChunk: maxChunk}
}

// push copies data behind the queued payload. DATA after CLOSE is dropped: the
// connection ends at CLOSE.
func (q *inboundQueue) push(data []byte) {
	q.mu.Lock()
	if q.close {
		q.mu.Unlock()
		return
	}
	if last := len(q.chunks) - 1; last >= 0 && len(q.chunks[last])+len(data) <= q.maxChunk {
		q.chunks[last] = append(q.chunks[last], data...)
	} else {
		q.chunks = append(q.chunks, append([]byte(nil), data...))
	}
	q.mu.Unlock()
	q.signal()
}

// markHalfClose queues the helper's HALF_CLOSE behind the payload.
func (q *inboundQueue) markHalfClose() {
	q.mu.Lock()
	q.halfClose = true
	q.mu.Unlock()
	q.signal()
}

// markClose queues the helper's CLOSE behind the payload and HALF_CLOSE.
func (q *inboundQueue) markClose() {
	q.mu.Lock()
	q.close = true
	q.mu.Unlock()
	q.signal()
}

func (q *inboundQueue) signal() {
	select {
	case q.ready <- struct{}{}:
	default:
	}
}

// next returns the payload first, then HALF_CLOSE once, then CLOSE. It waits
// until one is queued and reports false once done closes. Only writeTunnel
// calls it.
func (q *inboundQueue) next(done <-chan struct{}) (inboundItem, bool) {
	for {
		q.mu.Lock()
		switch {
		case len(q.chunks) > 0:
			data := q.chunks[0]
			q.chunks[0] = nil
			q.chunks = q.chunks[1:]
			q.mu.Unlock()
			return inboundItem{data: data}, true
		case q.halfClose:
			q.halfClose = false
			q.mu.Unlock()
			return inboundItem{halfClose: true}, true
		case q.close:
			q.mu.Unlock()
			return inboundItem{close: true}, true
		}
		q.mu.Unlock()
		select {
		case <-q.ready:
		case <-done:
			return inboundItem{}, false
		}
	}
}

// recvWindow is Scout's receive side of one connection. The dispatcher checks
// helper DATA against it, writeTunnel records what the target took, and the
// writer reports that total to the helper.
//
// A report is due once the target has taken a quarter of the window beyond the
// last report. The flag keeps a connection in windowReports at most once; the
// writer clears it before it reads the total, so growth after the read either
// shows in it or marks the connection again. A tail below a quarter of the
// window may stay unreported, but then the helper still has three quarters of
// the window to send, and more DATA brings the report.
type recvWindow struct {
	size     uint64
	received uint64        // dispatcher goroutine only
	consumed atomic.Uint64 // writeTunnel adds what the target took
	reported atomic.Uint64 // last total sent to the helper; the writer stores it
	due      atomic.Bool
}

// accept admits n bytes of helper DATA, or refuses DATA beyond the window.
// Only the dispatcher calls it.
func (w *recvWindow) accept(n int) error {
	if w.received+uint64(n)-w.reported.Load() > w.size {
		return errWindowExceeded
	}
	w.received += uint64(n)
	return nil
}

// took records n bytes handed to the target. It reports true when a WINDOW
// has just become due and the caller must queue the connection.
func (w *recvWindow) took(n int) bool {
	consumed := w.consumed.Add(uint64(n))
	return consumed-w.reported.Load() >= w.size/4 && w.due.CompareAndSwap(false, true)
}

// report returns the total to send in a WINDOW, or false when the helper has
// it already. Only the writer calls it.
func (w *recvWindow) report() (uint64, bool) {
	w.due.Store(false)
	consumed := w.consumed.Load()
	if consumed <= w.reported.Load() {
		return 0, false
	}
	w.reported.Store(consumed)
	return consumed, true
}

// sendWindow is Scout's send side of one connection: readTunnel waits for
// credit before it reads the Kubernetes stream, and the helper's WINDOW frames
// return it.
type sendWindow struct {
	mu     sync.Mutex
	size   uint64
	sent   uint64
	acked  uint64
	credit chan struct{} // cap 1: the helper returned credit
}

func (w *sendWindow) init(size uint64) {
	w.size = size
	w.credit = make(chan struct{}, 1)
}

// wait returns the bytes readTunnel may read now, at least one, or the cause
// once ctx ends. It has a single caller per connection.
func (w *sendWindow) wait(ctx context.Context) (int, error) {
	for {
		w.mu.Lock()
		available := w.acked + w.size - w.sent // never above size, which fits int
		w.mu.Unlock()
		if available > 0 {
			return int(available), nil
		}
		select {
		case <-w.credit:
		case <-ctx.Done():
			return 0, context.Cause(ctx)
		}
	}
}

// spend records n bytes of DATA queued for the helper.
func (w *sendWindow) spend(n int) {
	w.mu.Lock()
	w.sent += uint64(n)
	w.mu.Unlock()
}

// update applies the helper's consumed total. A total below the last one or
// above the bytes sent breaks the protocol; the same total again is ignored.
func (w *sendWindow) update(consumed uint64) error {
	w.mu.Lock()
	acked, sent := w.acked, w.sent
	if consumed > acked && consumed <= sent {
		w.acked = consumed
	}
	w.mu.Unlock()
	switch {
	case consumed < acked:
		return fmt.Errorf("WINDOW went back from %d to %d bytes", acked, consumed)
	case consumed > sent:
		return fmt.Errorf("WINDOW acknowledges %d bytes but %d were sent", consumed, sent)
	case consumed == acked:
		return nil
	}
	select {
	case w.credit <- struct{}{}:
	default:
	}
	return nil
}

// windowReports queues the connections whose WINDOW is due. recvWindow.due
// keeps each connection in it at most once, so it holds at most one entry per
// connection and never drops one; the writer takes it ahead of DATA.
type windowReports struct {
	mu      sync.Mutex
	pending []*remoteConnection
	wake    chan struct{} // cap 1
}

func newWindowReports() *windowReports {
	return &windowReports{wake: make(chan struct{}, 1)}
}

func (r *windowReports) add(connection *remoteConnection) {
	r.mu.Lock()
	r.pending = append(r.pending, connection)
	r.mu.Unlock()
	select {
	case r.wake <- struct{}{}:
	default:
	}
}

func (r *windowReports) take() *remoteConnection {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.pending) == 0 {
		return nil
	}
	connection := r.pending[0]
	r.pending[0] = nil
	r.pending = r.pending[1:]
	return connection
}

// nextWindowReport builds the next due WINDOW, skipping connections that have
// ended or whose total the helper has already. Only the writer calls it.
func (a *Attachment) nextWindowReport() *scoutv1.PortForwardData {
	for {
		connection := a.windows.take()
		if connection == nil {
			return nil
		}
		if connection.ctx.Err() != nil {
			continue
		}
		if consumed, ok := connection.recv.report(); ok {
			return &scoutv1.PortForwardData{DataType: &scoutv1.PortForwardData_Frame{Frame: &scoutv1.PortForwardFrame{
				ConnectionId: connection.id,
				FrameType:    &scoutv1.PortForwardFrame_Window{Window: &scoutv1.PortForwardWindow{ConsumedBytes: consumed}},
			}}}
		}
	}
}

// window applies a helper WINDOW. A connection that has already ended is
// ignored: its WINDOW may cross the CLOSE.
func (a *Attachment) window(id uint64, consumed uint64) error {
	connection := a.connection(id)
	if connection == nil {
		return nil
	}
	if err := connection.send.update(consumed); err != nil {
		a.connectionError(id, scoutv1.PortForwardConnectionErrorCode_PORT_FORWARD_CONNECTION_ERROR_CODE_PROTOCOL, err.Error())
		a.finishConnection(connection)
	}
	return nil
}

// newConnection builds connection id with both windows: Scout's own for helper
// DATA and the helper's from its ClientHello for Scout's DATA.
func (a *Attachment) newConnection(id uint64) *remoteConnection {
	ctx, cancel := context.WithCancel(a.ctx)
	connection := &remoteConnection{id: id, ctx: ctx, cancel: cancel, inbound: newInboundQueue(a.cfg.MaxFrameBytes)}
	connection.recv.size = uint64(a.cfg.ConnectionWindowBytes)
	connection.send.init(a.helperWindow)
	return connection
}
