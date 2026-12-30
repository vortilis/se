// admission_test.go verifies an OPEN at the connection limit: it waits
// for the slot of an ending connection — after the helper's CLOSE, after a
// HALF_CLOSE that follows the target's EOF, after Scout's own final CLOSE — and
// gets it once that connection finishes; it is refused after slotWait when the
// ending connection is stuck, and at once when nothing is ending or the ending
// one is stuck for longer; a waiting OPEN the helper gives up on or closes
// leaves nothing behind and cannot grow the waiting set; waiting never opens
// more tunnels than the limit.
package remotepf

import (
	"context"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	scoutv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/core/session"
	"vortilis.com/vorpilot/internal/enterprise/pfconfig"
)

// gateTunnel is a target the test drives: writes wait for writes (a target
// that does not read until released), reads end with EOF once eof is closed
// (the target closed its side), and CloseWrite waits for halfClose.
type gateTunnel struct {
	writes    chan struct{}
	eof       chan struct{}
	halfClose chan struct{}
	closed    chan struct{}
	once      sync.Once
	onClose   func()
	// closeGate, when set, holds Close until it is closed: the connection then
	// stays in the map after Scout queued its final frame.
	closeGate chan struct{}
}

func newGateTunnel() *gateTunnel {
	return &gateTunnel{writes: make(chan struct{}), eof: make(chan struct{}), halfClose: make(chan struct{}), closed: make(chan struct{})}
}

func (g *gateTunnel) Write(p []byte) (int, error) {
	select {
	case <-g.writes:
		return len(p), nil
	case <-g.closed:
		return 0, io.ErrClosedPipe
	}
}

func (g *gateTunnel) Read([]byte) (int, error) {
	select {
	case <-g.eof:
		return 0, io.EOF
	case <-g.closed:
		return 0, io.ErrClosedPipe
	}
}

func (g *gateTunnel) CloseWrite() error {
	select {
	case <-g.halfClose:
		return nil
	case <-g.closed:
		return io.ErrClosedPipe
	}
}

func (g *gateTunnel) ErrorStream() io.Reader { return strings.NewReader("") }

func (g *gateTunnel) Close() {
	g.once.Do(func() {
		if g.closeGate != nil {
			<-g.closeGate
		}
		close(g.closed)
		if g.onClose != nil {
			g.onClose()
		}
	})
}

// admissionHarness is an attached session whose connection id opens
// tunnels[id], counting the tunnels open at once.
type admissionHarness struct {
	attachment *Attachment
	stream     *testPFStream
	tunnels    map[uint64]*gateTunnel
	open       atomic.Int32
	maxOpen    atomic.Int32
}

func startAdmission(t *testing.T, cfg pfconfig.DataPlaneConfig, ids ...uint64) *admissionHarness {
	t.Helper()
	h := &admissionHarness{stream: newTestPFStream(), tunnels: map[uint64]*gateTunnel{}}
	for _, id := range ids {
		tunnel := newGateTunnel()
		tunnel.onClose = func() { h.open.Add(-1) }
		h.tunnels[id] = tunnel
	}
	pfs := newFakeTarget("pf-admission")
	pfs.open = func(_ context.Context, id uint64) (tunnelConn, error) {
		tunnel, ok := h.tunnels[id]
		if !ok {
			return nil, fmt.Errorf("the test registered no tunnel for connection %d", id)
		}
		updateMax(&h.maxOpen, h.open.Add(1))
		return tunnel, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	h.attachment = newAttachment(ctx, pfs, cfg, func(context.Context) error { return nil })
	done := make(chan error, 1)
	go func() { done <- h.attachment.Serve(h.stream) }()
	h.stream.recv <- clientHello()
	_ = waitPFMessage(t, h.stream.sent)
	t.Cleanup(func() {
		h.attachment.stop(session.FinalizeReasonUserClose)
		h.stream.cancel()
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("Serve did not return")
		}
	})
	return h
}

func updateMax(maximum *atomic.Int32, value int32) {
	for current := maximum.Load(); value > current && !maximum.CompareAndSwap(current, value); current = maximum.Load() {
	}
}

// frameFor waits for the next frame of connection id that matches, skipping
// the rest.
func (h *admissionHarness) frameFor(t *testing.T, id uint64, match func(*scoutv1.PortForwardFrame) bool) *scoutv1.PortForwardFrame {
	t.Helper()
	for {
		if frame := waitPFMessage(t, h.stream.sent).GetFrame(); frame != nil && frame.GetConnectionId() == id && match(frame) {
			return frame
		}
	}
}

func (h *admissionHarness) accepted(t *testing.T, id uint64) {
	t.Helper()
	h.frameFor(t, id, func(f *scoutv1.PortForwardFrame) bool {
		return f.GetOpen().GetState() == scoutv1.PortForwardOpenState_PORT_FORWARD_OPEN_STATE_ACCEPTED
	})
}

// quietFor fails on any frame for connection id within d.
func (h *admissionHarness) quietFor(t *testing.T, id uint64, d time.Duration) {
	t.Helper()
	deadline := time.After(d)
	for {
		select {
		case message := <-h.stream.sent:
			if frame := message.GetFrame(); frame != nil && frame.GetConnectionId() == id {
				t.Fatalf("frame for connection %d while it waits: %v", id, frame)
			}
		case <-deadline:
			return
		}
	}
}

func (h *admissionHarness) counts() (ending, waiting int) {
	h.attachment.connectionsMu.Lock()
	defer h.attachment.connectionsMu.Unlock()
	for _, connection := range h.attachment.connections {
		if connection.ending {
			ending++
		}
	}
	return ending, h.attachment.waiting
}

func (h *admissionHarness) mapSize() int {
	h.attachment.connectionsMu.Lock()
	defer h.attachment.connectionsMu.Unlock()
	return len(h.attachment.connections)
}

func helperError(id uint64, code scoutv1.PortForwardConnectionErrorCode) *scoutv1.PortForwardData {
	return &scoutv1.PortForwardData{DataType: &scoutv1.PortForwardData_Frame{Frame: &scoutv1.PortForwardFrame{
		ConnectionId: id, FrameType: &scoutv1.PortForwardFrame_Error{Error: &scoutv1.PortForwardConnectionError{Code: code}},
	}}}
}

func isBackpressure(f *scoutv1.PortForwardFrame) bool {
	return f.GetError().GetCode() == scoutv1.PortForwardConnectionErrorCode_PORT_FORWARD_CONNECTION_ERROR_CODE_BACKPRESSURE
}

func oneSlot() pfconfig.DataPlaneConfig {
	cfg := pfconfig.Default().DataPlane
	cfg.MaxConnectionsPerSession = 1
	return cfg
}

// The helper's last bytes, its CLOSE and its next OPEN arrive back to back while
// Scout still writes the bytes to the target: the OPEN waits and gets the slot
// once the old connection finishes, instead of BACKPRESSURE.
func TestAdmission_OpenAfterCloseWaitsForTheSlot(t *testing.T) {
	h := startAdmission(t, oneSlot(), 1, 2)
	h.stream.recv <- openFrame(1, []byte("one"))
	h.accepted(t, 1)

	h.stream.recv <- dataFrame(1, []byte("last bytes"))
	h.stream.recv <- closeFrame(1)
	h.stream.recv <- openFrame(2, []byte("two"))
	waitPFCondition(t, func() bool { return h.attachment.connection(2) != nil })
	h.quietFor(t, 2, 100*time.Millisecond)

	close(h.tunnels[1].writes) // the target takes the bytes; connection 1 finishes
	h.accepted(t, 2)
	if h.attachment.connection(1) != nil {
		t.Fatal("connection 1 is still registered")
	}
	if ending, waiting := h.counts(); ending != 0 || waiting != 0 {
		t.Fatalf("ending, waiting = %d, %d; want 0, 0", ending, waiting)
	}
}

// When the target closed first, the helper's HALF_CLOSE is its last frame: an
// OPEN right behind it waits while Scout still closes the old stream.
func TestAdmission_OpenAfterHalfCloseFollowingTargetEOFWaits(t *testing.T) {
	h := startAdmission(t, oneSlot(), 1, 2)
	h.stream.recv <- openFrame(1, []byte("one"))
	h.accepted(t, 1)

	close(h.tunnels[1].eof)
	h.frameFor(t, 1, func(f *scoutv1.PortForwardFrame) bool { return f.GetHalfClose() != nil })
	h.stream.recv <- halfCloseFrame(1)
	h.stream.recv <- openFrame(2, []byte("two"))
	waitPFCondition(t, func() bool { return h.attachment.connection(2) != nil })
	h.quietFor(t, 2, 100*time.Millisecond)

	close(h.tunnels[1].halfClose) // Scout's CloseWrite completes; connection 1 finishes
	h.accepted(t, 2)
}

// An ending connection stuck on a target that does not read keeps its slot:
// the waiting OPEN is refused after slotWait and the old one is untouched. Once
// it has been ending for longer, an OPEN is refused at once rather than made to
// wait for it again.
func TestAdmission_StuckEndingConnectionRefusesAfterTheWait(t *testing.T) {
	cfg := oneSlot()
	cfg.CloseTimeout = 150 * time.Millisecond // slotWait = min(CloseTimeout, maxSlotWait)
	h := startAdmission(t, cfg, 1, 2, 3)
	h.stream.recv <- openFrame(1, []byte("one"))
	h.accepted(t, 1)

	h.stream.recv <- dataFrame(1, []byte("never read"))
	h.stream.recv <- closeFrame(1)
	started := time.Now()
	h.stream.recv <- openFrame(2, []byte("two"))
	h.frameFor(t, 2, isBackpressure)
	if elapsed := time.Since(started); elapsed < cfg.CloseTimeout/2 {
		t.Fatalf("BACKPRESSURE after %s, want after about slotWait (%s)", elapsed, cfg.CloseTimeout)
	}
	waitPFCondition(t, func() bool { return h.attachment.connection(2) == nil })
	if h.attachment.connection(1) == nil {
		t.Fatal("the stuck connection was dropped")
	}
	if ending, waiting := h.counts(); ending != 1 || waiting != 0 {
		t.Fatalf("ending, waiting = %d, %d; want 1, 0", ending, waiting)
	}

	started = time.Now()
	h.stream.recv <- openFrame(3, []byte("three"))
	h.frameFor(t, 3, isBackpressure)
	if elapsed := time.Since(started); elapsed >= cfg.CloseTimeout/2 {
		t.Fatalf("OPEN behind a connection stuck for longer than slotWait refused after %s, want at once", elapsed)
	}
}

// CLOSE or TARGET_IO for an OPEN that still waits ends that OPEN at once — it
// has no tunnel and no data — and does not count as ending: pairs of OPEN and
// CLOSE cannot grow the waiting set beyond the ending connections.
func TestAdmission_ClosingAWaitingOpenEndsItWithoutCountingIt(t *testing.T) {
	ids := []uint64{1}
	for id := uint64(2); id <= 41; id++ {
		ids = append(ids, id)
	}
	h := startAdmission(t, oneSlot(), ids...)
	h.stream.recv <- openFrame(1, []byte("one"))
	h.accepted(t, 1)
	h.stream.recv <- dataFrame(1, []byte("stuck"))
	h.stream.recv <- closeFrame(1)

	for id := uint64(2); id <= 41; id++ {
		h.stream.recv <- openFrame(id, []byte{byte(id)})
		if id%2 == 0 {
			h.stream.recv <- closeFrame(id)
		} else {
			h.stream.recv <- helperError(id, scoutv1.PortForwardConnectionErrorCode_PORT_FORWARD_CONNECTION_ERROR_CODE_TARGET_IO)
		}
	}
	waitPFCondition(t, func() bool { return h.attachment.connection(41) == nil && h.mapSize() <= 2 })
	if ending, waiting := h.counts(); ending != 1 || waiting > 1 {
		t.Fatalf("ending, waiting = %d, %d; want 1 and at most 1", ending, waiting)
	}
	if opened := h.maxOpen.Load(); opened != 1 {
		t.Fatalf("tunnels opened = %d, want only connection 1's", opened)
	}
}

// Scout's own final CLOSE — the target closed after the helper half-closed —
// frees the helper's slot before the connection leaves the map; an OPEN behind
// it waits for that instead of BACKPRESSURE.
func TestAdmission_OpenAfterScoutsFinalCloseWaits(t *testing.T) {
	h := startAdmission(t, oneSlot(), 1, 2)
	gate := make(chan struct{})
	h.tunnels[1].closeGate = gate
	h.stream.recv <- openFrame(1, []byte("one"))
	h.accepted(t, 1)

	close(h.tunnels[1].halfClose)
	h.stream.recv <- halfCloseFrame(1)
	waitPFCondition(t, func() bool {
		connection := h.attachment.connection(1)
		connection.mu.Lock()
		defer connection.mu.Unlock()
		return connection.helperHalfApplied
	})
	close(h.tunnels[1].eof) // the target closes: Scout sends HALF_CLOSE and its final CLOSE
	h.frameFor(t, 1, func(f *scoutv1.PortForwardFrame) bool { return f.GetClose() != nil })

	h.stream.recv <- openFrame(2, []byte("two"))
	waitPFCondition(t, func() bool { return h.attachment.connection(2) != nil })
	h.quietFor(t, 2, 100*time.Millisecond)
	close(gate) // Scout's teardown of connection 1 completes
	h.accepted(t, 2)
}

// The helper gives up on a waiting OPEN (its own OPEN timeout): the connection
// is removed at once, never accepted later, and the next OPEN gets the slot.
func TestAdmission_HelperAbandonsAWaitingOpen(t *testing.T) {
	h := startAdmission(t, oneSlot(), 1, 2, 3)
	h.stream.recv <- openFrame(1, []byte("one"))
	h.accepted(t, 1)

	h.stream.recv <- dataFrame(1, []byte("last bytes"))
	h.stream.recv <- closeFrame(1)
	h.stream.recv <- openFrame(2, []byte("two"))
	waitPFCondition(t, func() bool { return h.attachment.connection(2) != nil })
	h.stream.recv <- helperError(2, scoutv1.PortForwardConnectionErrorCode_PORT_FORWARD_CONNECTION_ERROR_CODE_OPEN_FAILED)
	waitPFCondition(t, func() bool { return h.attachment.connection(2) == nil })
	if _, waiting := h.counts(); waiting != 0 {
		t.Fatalf("waiting = %d after the helper gave up, want 0", waiting)
	}

	close(h.tunnels[1].writes)
	waitPFCondition(t, func() bool { return h.attachment.connection(1) == nil })
	h.quietFor(t, 2, 100*time.Millisecond) // neither ACCEPTED nor BACKPRESSURE for the abandoned OPEN
	h.stream.recv <- openFrame(3, []byte("three"))
	h.accepted(t, 3)
	if opened := h.maxOpen.Load(); opened != 1 {
		t.Fatalf("tunnels open at once = %d, want 1 (connection 2 never opened)", opened)
	}
}

// No more OPENs wait than connections are ending, and waiting never opens more
// tunnels than the limit.
func TestAdmission_WaitingIsBoundedByEndingConnections(t *testing.T) {
	cfg := pfconfig.Default().DataPlane
	cfg.MaxConnectionsPerSession = 2
	h := startAdmission(t, cfg, 1, 2, 3, 4, 5)
	for id := uint64(1); id <= 2; id++ {
		h.stream.recv <- openFrame(id, []byte{byte(id)})
		h.accepted(t, id)
	}
	for id := uint64(1); id <= 2; id++ {
		h.stream.recv <- dataFrame(id, []byte("last bytes"))
		h.stream.recv <- closeFrame(id)
	}
	for id := uint64(3); id <= 5; id++ {
		h.stream.recv <- openFrame(id, []byte{byte(id)})
	}
	h.frameFor(t, 5, isBackpressure) // two ending connections, two waiting OPENs: the third is refused
	if ending, waiting := h.counts(); ending != 2 || waiting != 2 {
		t.Fatalf("ending, waiting = %d, %d; want 2, 2", ending, waiting)
	}

	close(h.tunnels[1].writes)
	close(h.tunnels[2].writes)
	// The two waiting OPENs open their tunnels concurrently: accepted in any order.
	for pending := map[uint64]bool{3: true, 4: true}; len(pending) > 0; {
		frame := waitPFMessage(t, h.stream.sent).GetFrame()
		if frame.GetOpen().GetState() == scoutv1.PortForwardOpenState_PORT_FORWARD_OPEN_STATE_ACCEPTED {
			delete(pending, frame.GetConnectionId())
		}
	}
	if opened := h.maxOpen.Load(); opened > 2 {
		t.Fatalf("tunnels open at once = %d, want at most the limit 2", opened)
	}
}
