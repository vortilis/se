// writer.go serializes the frames of all connections of one helper attachment
// onto its gRPC stream.
//
// Flow control is per connection (wire v2): a connection queues
// DATA only within the helper's window, so the queue holds at most a window per
// connection and a frame waiting for room waits for the stream, never for a
// slow reader. The writer takes the control lane first — the handshake,
// terminal notifications and errors for connections being abandoned — then
// due WINDOW reports, then DATA, so neither waits behind queued DATA. Errors
// raised by the target side of a live connection stay in the connection's
// order, after the DATA that preceded them. The helper never stops reading
// its stream for one slow reader, so only a Send blocked longer than
// WriterStallTimeout — the helper or the network stopped — ends the attachment.
package remotepf

import (
	"context"
	"fmt"
	"time"

	scoutv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

const (
	slowWriterSend         = time.Second
	slowWriterSendLogEvery = 10 * time.Second
)

func (a *Attachment) writerLoop(stream Stream) {
	defer close(a.writerDone)
	// The helper answers keepalive pings even when it no longer reads the
	// stream, so a blocked Send is the only signal that it stopped consuming.
	stalled := time.AfterFunc(time.Hour, func() { a.stop(FinalizeReasonHelperDisconnect) })
	stalled.Stop()
	defer stalled.Stop()
	for {
		outbound, ok := a.nextOutbound()
		if !ok {
			return
		}
		if a.cfg.WriterStallTimeout > 0 {
			stalled.Reset(a.cfg.WriterStallTimeout)
		}
		started := time.Now()
		err := stream.Send(outbound.message)
		stalled.Stop()
		elapsed := time.Since(started)
		if a.writerSend != nil {
			a.writerSend.Observe(elapsed.Seconds())
		}
		a.noteSlowSend(elapsed)
		if outbound.result != nil {
			outbound.result <- err
		}
		if err != nil {
			a.cancel()
			return
		}
	}
}

// noteSlowSend reports Sends blocked for a second or more, at most once per
// slowWriterSendLogEvery per attachment. While Send is blocked, connections
// with DATA to send stop reading their tunnels; with per-connection windows
// that means the helper or the network is slow, not one of its readers. Only
// the writer goroutine calls it.
func (a *Attachment) noteSlowSend(elapsed time.Duration) {
	if elapsed < slowWriterSend {
		return
	}
	a.slowSends++
	now := time.Now()
	if now.Sub(a.lastSlowSendLog) < slowWriterSendLogEvery {
		return
	}
	if logger := a.sessionLogger(); logger != nil {
		logger.TypedWarnf(logpkg.LogTypeSession, "Remote port-forward session %s: a send to the helper was blocked for %s (%d such sends since the last report); its connections stopped reading their tunnels meanwhile",
			a.session.ID(), elapsed.Round(time.Millisecond), a.slowSends)
	}
	a.slowSends = 0
	a.lastSlowSendLog = now
}

// nextOutbound prefers the control lane, then due WINDOW reports, and
// otherwise takes whichever frame is ready first. It reports false once the
// attachment is done.
func (a *Attachment) nextOutbound() (remoteOutbound, bool) {
	for {
		select {
		case outbound := <-a.controlQueue:
			return outbound, true
		default:
		}
		if report := a.nextWindowReport(); report != nil {
			return remoteOutbound{message: report}, true
		}
		select {
		case <-a.ctx.Done():
			return remoteOutbound{}, false
		case outbound := <-a.controlQueue:
			return outbound, true
		case <-a.windows.wake:
		case outbound := <-a.writerQueue:
			return outbound, true
		}
	}
}

// sendBounded sends one control frame and waits for the writer's result.
func (a *Attachment) sendBounded(message *scoutv1.PortForwardData, timeout time.Duration) error {
	result := make(chan error, 1)
	outbound := remoteOutbound{message: message, result: result}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case a.controlQueue <- outbound:
	case <-a.ctx.Done():
		return context.Cause(a.ctx)
	case <-timer.C:
		return fmt.Errorf("port-forward send queue timeout")
	}
	select {
	case err := <-result:
		return err
	case <-a.ctx.Done():
		return context.Cause(a.ctx)
	case <-timer.C:
		return fmt.Errorf("port-forward send timeout")
	}
}

func (a *Attachment) enqueueTerminal(code scoutv1.PortForwardTerminalErrorCode, message string) {
	terminal := &scoutv1.PortForwardData{DataType: &scoutv1.PortForwardData_TerminalError{TerminalError: &scoutv1.PortForwardTerminalError{Code: code, Message: message}}}
	select {
	case a.controlQueue <- remoteOutbound{message: terminal}:
	default:
	}
}

// enqueueFor queues a frame of one live connection behind its earlier frames.
// It waits for room as long as the connection lives: the window bounds what
// the connection can queue, and a stalled stream is WriterStallTimeout's case.
// It reports false when the connection or the attachment ended first.
func (a *Attachment) enqueueFor(connection *remoteConnection, message *scoutv1.PortForwardData) bool {
	select {
	case a.writerQueue <- remoteOutbound{message: message}:
		return true
	case <-connection.ctx.Done():
		return false
	case <-a.ctx.Done():
		return false
	}
}

// sessionLogger tolerates attachments built without a session logger (tests).
func (a *Attachment) sessionLogger() *logpkg.Logger {
	if a.session == nil {
		return nil
	}
	return a.session.Logger()
}

// enqueueControl waits at most CloseTimeout for room in the control lane. The
// writer drains that lane first, so it is full only while Send itself is
// blocked; the writer stall bound owns that case, and dropping a notification
// is safer than holding the caller, often the dispatcher, any longer.
func (a *Attachment) enqueueControl(message *scoutv1.PortForwardData) bool {
	select {
	case a.controlQueue <- remoteOutbound{message: message}:
		return true
	default:
	}
	timer := time.NewTimer(a.cfg.CloseTimeout)
	defer timer.Stop()
	select {
	case a.controlQueue <- remoteOutbound{message: message}:
		return true
	case <-a.ctx.Done():
		return false
	case <-timer.C:
		return false
	}
}

func connectionErrorFrame(id uint64, code scoutv1.PortForwardConnectionErrorCode, message string) *scoutv1.PortForwardData {
	return &scoutv1.PortForwardData{DataType: &scoutv1.PortForwardData_Frame{Frame: &scoutv1.PortForwardFrame{ConnectionId: id, FrameType: &scoutv1.PortForwardFrame_Error{Error: &scoutv1.PortForwardConnectionError{Code: code, Message: message}}}}}
}

// connectionError reports an error for a connection that is being abandoned
// or never started, so it may overtake that connection's queued DATA.
func (a *Attachment) connectionError(id uint64, code scoutv1.PortForwardConnectionErrorCode, message string) {
	a.enqueueControl(connectionErrorFrame(id, code, message))
}

// connectionFailure reports a target-side error of a live connection after the
// DATA it already produced, so the helper still delivers that data first. The
// helper frees its slot on it, so the connection is marked ending first.
func (a *Attachment) connectionFailure(connection *remoteConnection, code scoutv1.PortForwardConnectionErrorCode, message string) {
	a.markEnding(connection)
	a.enqueueFor(connection, connectionErrorFrame(connection.id, code, message))
}

// normalClose sends Scout's final CLOSE and ends the connection. The helper
// frees its slot on that CLOSE, possibly before the connection leaves the map,
// so it is marked ending first (admission.go).
func (a *Attachment) normalClose(connection *remoteConnection) {
	a.markEnding(connection)
	a.enqueueFor(connection, &scoutv1.PortForwardData{DataType: &scoutv1.PortForwardData_Frame{Frame: &scoutv1.PortForwardFrame{ConnectionId: connection.id, FrameType: &scoutv1.PortForwardFrame_Close{Close: &scoutv1.PortForwardClose{Reason: scoutv1.PortForwardConnectionCloseReason_PORT_FORWARD_CONNECTION_CLOSE_REASON_NORMAL}}}}})
	a.finishConnection(connection)
}
