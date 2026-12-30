// admission.go decides when a helper's OPEN gets one of the session's
// MaxConnectionsPerSession slots.
//
// A slot is held until the connection has really finished: after the helper is
// done with a connection Scout may still be writing the helper's data to the
// target, with no time bound, so freeing the slot earlier would let the session
// hold more buffers and Kubernetes streams than the limit. What happens at the
// limit is the point here. The helper frees its own slot as soon as it has sent
// or received a connection's final frame, so its next OPEN routinely reaches
// the dispatcher before Scout has finished the old connection. A
// connection is therefore marked ending as soon as no frame of the helper can
// matter to it any more, and an OPEN that finds the session full while some
// connection has been ending for less than slotWait waits up to slotWait for a
// slot; otherwise it is refused at once, as before. A waiting connection opens
// no tunnel and holds no data — only its map entry, a goroutine and a timer —
// and is admitted only while fewer OPENs wait than connections are ending, so
// the tunnels stay within the limit and the map within about twice it.
package remotepf

import "time"

// maxSlotWait caps the wait so that, with the tunnel's setup after it
// (CloseTimeout, 5 s by default), an OPEN is answered well within the helper's
// own OPEN bound (10 s in vorpf). An ending connection normally finishes within
// milliseconds.
const maxSlotWait = 3 * time.Second

func (a *Attachment) slotWait() time.Duration { return min(a.cfg.CloseTimeout, maxSlotWait) }

type admission int

const (
	admitNow admission = iota
	admitAfterWait
	admitRefused
)

// admissionLocked decides a new OPEN. Live connections — every one in the map
// except those still waiting — hold the slots; ending ones count until they
// finish. Callers hold connectionsMu.
func (a *Attachment) admissionLocked(now time.Time) admission {
	if len(a.connections)-a.waiting < a.cfg.MaxConnectionsPerSession {
		return admitNow
	}
	if a.waiting < a.recentlyEndingLocked(now) {
		return admitAfterWait
	}
	return admitRefused
}

// recentlyEndingLocked counts the connections marked ending less than slotWait
// ago. One ending for longer is stuck — a target that stopped reading — and
// waiting for it would only delay each refusal. It runs at the limit only, over
// at most about twice the limit.
func (a *Attachment) recentlyEndingLocked(now time.Time) int {
	wait := a.slotWait()
	count := 0
	for _, connection := range a.connections {
		if connection.ending && now.Sub(connection.endingSince) < wait {
			count++
		}
	}
	return count
}

// markEnding records that no frame of the helper can matter to the connection
// any more: the helper's CLOSE or TARGET_IO error, its HALF_CLOSE after the
// target's EOF (both directions closed), or Scout's own final CLOSE or error
// about to go out. From here the connection only finishes. It reports false for
// a connection still waiting for a slot: that one has no tunnel and no data, so
// the caller ends it at once — counting it as ending would let a client that is
// not vorpf grow the waiting set without bound.
func (a *Attachment) markEnding(connection *remoteConnection) bool {
	a.connectionsMu.Lock()
	defer a.connectionsMu.Unlock()
	if connection.waitingSlot {
		return false
	}
	if !connection.ending && a.connections[connection.id] == connection {
		connection.ending = true
		connection.endingSince = time.Now()
	}
	return true
}

// releaseLocked drops a finished connection's wait and wakes the waiting OPENs.
// finishConnection calls it once per connection, holding connectionsMu, after
// removing the connection from the map.
func (a *Attachment) releaseLocked(connection *remoteConnection) {
	if connection.waitingSlot {
		connection.waitingSlot = false
		a.waiting--
	}
	close(a.slotFreed)
	a.slotFreed = make(chan struct{})
}

// awaitSlot waits up to slotWait for a slot and takes it. It reports false when
// the time ran out, or when the connection ended or the session began closing
// first.
func (a *Attachment) awaitSlot(connection *remoteConnection) bool {
	timer := time.NewTimer(a.slotWait())
	defer timer.Stop()
	for {
		taken, waiting, freed := a.trySlot(connection)
		if !waiting {
			return taken
		}
		select {
		case <-freed:
		case <-timer.C:
			taken, _, _ = a.trySlot(connection) // a slot freed at the same moment still counts
			return taken
		case <-connection.ctx.Done():
			return false
		}
	}
}

// trySlot takes a free slot for a waiting connection. waiting reports whether
// to keep waiting, on freed; it is false once the slot is taken, the
// connection has ended or the session is closing.
func (a *Attachment) trySlot(connection *remoteConnection) (taken, waiting bool, freed <-chan struct{}) {
	a.connectionsMu.Lock()
	defer a.connectionsMu.Unlock()
	if !connection.waitingSlot || a.closing.Load() || connection.ctx.Err() != nil {
		return false, false, nil
	}
	if len(a.connections)-a.waiting < a.cfg.MaxConnectionsPerSession {
		connection.waitingSlot = false
		a.waiting--
		return true, false, nil
	}
	return false, true, a.slotFreed
}
