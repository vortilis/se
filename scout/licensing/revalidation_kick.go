// revalidation_kick.go — the wake-up a validator's loop needs when something OTHER than its
// own timer changes the license state.
//
// WHY IT EXISTS. A validator picks its next cadence once, at the moment it arms its timer,
// from the state it sees then: 48h while everything is fine, InvalidRetryInterval (~2m) once
// the license needs watching. But the offline-grace ceiling is applied by the MANAGER, on
// every state write, driven by the one-minute expiry tick — a path that never touches the
// timer. By its timer alone a license that lapses mid-run would keep the 48-hour cadence it
// was given while still Active, and a hub that is back online would go on showing "reconnect
// to restore it" for up to two days.
//
// So the validator subscribes to the manager's OnStateChange, which fires on every real
// transition, and its loop waits on this channel alongside its timer.
//
// DESIGN CONSTRAINTS, both load-bearing:
//
//   - The send NEVER blocks. signal() runs on whichever goroutine wrote the state — the
//     expiry tick, an RPC handler, the file watcher — and none of them may be parked by a
//     validator that happens to be mid-round-trip. A blocking send here would also drag the
//     callback into the lock graph; a non-blocking one cannot be part of any cycle.
//   - One slot is enough. This is an edge-triggered "look again", not a queue: two
//     transitions arriving before the loop wakes are answered by one look at the CURRENT
//     state, and dropping the second is correct rather than lossy.
//
// A validator always has one: besides fast retry it also wakes for a license appearing after
// a startup check that found none. Every method stays nil-safe — C() on a nil kick
// returns a nil channel, whose select case can never be chosen.
package licensing

// revalidationKick is a one-slot, edge-triggered wake-up for a validation loop.
// The zero value is not usable — construct with newRevalidationKick.
type revalidationKick struct{ ch chan struct{} }

func newRevalidationKick() *revalidationKick {
	return &revalidationKick{ch: make(chan struct{}, 1)}
}

// signal asks the loop to look at the state again. Non-blocking: a pending kick that has not
// been consumed yet already carries the same request.
func (k *revalidationKick) signal() {
	if k == nil {
		return
	}
	select {
	case k.ch <- struct{}{}:
	default:
	}
}

// drain discards a pending kick.
//
// Called after every validation the loop itself performs, because such a kick is stale by
// construction: it announces the state that validation just produced. Without it, a failed
// check would flip the license to invalid, fire the callback, and send the loop straight back
// out to the platform a second time.
func (k *revalidationKick) drain() {
	if k == nil {
		return
	}
	select {
	case <-k.ch:
	default:
	}
}

// C is the receive side for the loop's select. Nil on a nil kick, which makes the case
// unselectable rather than requiring the loop to branch.
func (k *revalidationKick) C() <-chan struct{} {
	if k == nil {
		return nil
	}
	return k.ch
}
