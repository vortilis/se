// resolver.go answers what the hub may do under the license it holds — or under none.
// A license in force gives its own seats; without one a standalone hub
// runs free: everything works, for up to FreeSeats people at a time.
//
// "Without one" covers every way of not having a license: never entered, refused by the
// platform, over for more than 14 days, out of contact for more than 14 days, or a file that
// cannot be read. None of them stops the hub, so there is one free state and no per-cause
// rules; the cause stays in the manager (State, StatusMessage) for the License page.
//
// Mode is captured at construction time (single-process lifetime invariant) so
// consumer code paths do not thread mode through every call.
//
// State-change aggregation: the Resolver subscribes to the manager's OnStateChange;
// consumers see only effective transitions via Resolver.OnStateChange(cb).
//
// Concurrency model: manager is set ONCE in NewResolver and never modified afterwards → safe to
// read without lock. r.mu guards only the effectiveState cache and the consumer callback
// slice, both of which mutate at runtime.
package licensing

import (
	"sync"

	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// FreeSeats is how many users may work at a time on a hub without a license in force. The
// only place the number is written: the seat checks, the metric and the UI read it from here.
const FreeSeats = 10

// FreeLeaseHours is the longest kubectl lease of a hub without a license in force. A lease
// outlives the seat it was given with, so a long one would let any number of people take turns.
const FreeLeaseHours = 72

// Resolver decides the hub's effective license state and seat limit.
type Resolver struct {
	manager *LicenseManager // set once in NewResolver, lockless reads; nil = licensing is off
	mode    OperatingMode   // baked in at construction

	mu             sync.RWMutex
	effectiveState LicenseState          // current effective state (recomputed on a manager change)
	callbacks      []StateChangeCallback // consumer callbacks; fired only on effective transitions
	log            *logpkg.Logger        // optional; nil-safe in helpers
}

// NewResolver returns a Resolver over the license manager and registers an internal listener
// on its OnStateChange. A nil manager means licensing is off (a Scout that was not built as
// a hub). log may be nil (tests).
func NewResolver(manager *LicenseManager, mode OperatingMode, log *logpkg.Logger) *Resolver {
	r := &Resolver{manager: manager, mode: mode, log: log}
	r.effectiveState = r.computeEffective()
	// A hub started with a license that is over has no transition to warn about.
	if manager != nil && r.effectiveState == StateFree && manager.State() != StateNoLicense {
		r.logTransition(StateFree, StateFree)
	}
	if manager != nil {
		manager.OnStateChange(func(_, _ LicenseState) { r.onManagerChanged() })
	}
	return r
}

// free reports whether the hub may run without a license: a standalone one that has a manager,
// i.e. was built with licensing.
func (r *Resolver) free() bool { return r.mode == ModeStandalone && r.manager != nil }

// computeEffective reads the immutable manager/mode, so it takes no lock of its own.
func (r *Resolver) computeEffective() LicenseState {
	if r.manager != nil {
		if s := r.manager.State(); grantsAccess(s) {
			return s
		}
	}
	if r.free() {
		return StateFree
	}
	return StateNoLicense
}

// onManagerChanged is invoked when the manager's state changes. It recomputes the effective
// state under lock, snapshots callbacks, and fires them OUTSIDE the lock (race-free against
// concurrent OnStateChange registrations).
func (r *Resolver) onManagerChanged() {
	r.mu.Lock()
	old := r.effectiveState
	newState := r.computeEffective()
	r.effectiveState = newState
	cbs := append([]StateChangeCallback(nil), r.callbacks...)
	r.mu.Unlock()

	if old == newState {
		return // no effective transition (e.g. a refused license whose file went away)
	}
	r.logTransition(old, newState)
	for _, cb := range cbs {
		cb(old, newState)
	}
}

// logTransition says it as a warning when a license stops giving its seats: with licensing
// hidden from the UI the log and the metrics are the only places it shows.
func (r *Resolver) logTransition(old, newState LicenseState) {
	if r.log == nil {
		return
	}
	if newState == StateFree {
		r.log.TypedWarnf(logpkg.LogTypeLicensing,
			"the license is not in force (%s): the hub works without it, for up to %d people at a time", r.manager.State(), FreeSeats)
		return
	}
	r.log.TypedInfof(logpkg.LogTypeLicensing, "resolver effective transition: %s -> %s", old, newState)
}

// OnStateChange registers a callback that fires when the EFFECTIVE state transitions.
// Multiple subscribers supported. Callbacks fire outside Resolver's lock.
func (r *Resolver) OnStateChange(cb StateChangeCallback) {
	if r == nil || cb == nil {
		return
	}
	r.mu.Lock()
	r.callbacks = append(r.callbacks, cb)
	r.mu.Unlock()
}

// EffectiveState returns the cached effective state: the license's own while it is in force,
// StateFree on a hub without one, StateNoLicense where licensing is off.
func (r *Resolver) EffectiveState() LicenseState {
	if r == nil {
		return StateNoLicense
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.effectiveState
}

// Licensed returns the manager while its license is in force, or nil: for what a license says
// about itself (plan, expiry). What the hub may do is IsActive and MaxUsers, which hold
// without a license too.
func (r *Resolver) Licensed() *LicenseManager {
	if r == nil || r.manager == nil || !r.manager.IsActive() {
		return nil
	}
	return r.manager
}

// IsActive reports whether the hub works: under a license or free. False only where licensing
// was never built, on a nil Resolver included.
func (r *Resolver) IsActive() bool {
	return r != nil && (r.free() || r.Licensed() != nil)
}

// MaxUsers returns how many users may hold a seat now. Zero means unlimited, and only a signed
// certificate can say so; every other case is FreeSeats — never zero, because "we do not know"
// must not open the hub to everyone. The state and the number come from one read of the
// manager, so a license ending in between cannot pair one with the other.
func (r *Resolver) MaxUsers() int {
	if r != nil && r.manager != nil {
		if seats, entitled := r.manager.EntitledSeats(); entitled {
			return seats
		}
	}
	return FreeSeats
}

// IsDeploymentBlocked reports a standalone process without a license manager. A hub always has
// one, so this does not happen to a user: it is the guard against a process assembled without
// licensing serving everything to everyone. The caller denies EVERY method except the
// alwaysAllowed and licenseExempt sets.
//
// Server CE and Desktop are never asked: they run the open core's own Scout, which has no
// licensing.
//
// Nil-safe (nil receiver → false, matching the nil-resolver pass-through in the interceptor).
func (r *Resolver) IsDeploymentBlocked() bool {
	return r != nil && r.mode == ModeStandalone && !r.IsActive()
}

// Mode returns the operating mode captured at construction.
func (r *Resolver) Mode() OperatingMode {
	if r == nil {
		return ""
	}
	return r.mode
}

// PortForwardAllowed reports whether server port-forward may run: on every hub, licensed or
// free. (Server CE, the open core's own Scout, gets everything except port-forward.)
//
// A nil resolver answers false. The interceptor never asks it (a nil resolver means
// licensing is off and every method passes), so only pfauthority sees that answer, and
// refusing is the safe default there.
func (r *Resolver) PortForwardAllowed() bool {
	return r.IsActive()
}

// Manager returns the LicenseManager whatever its state, or nil: for the License page, which
// shows a refused license and why, and for the expiry tick.
func (r *Resolver) Manager() *LicenseManager {
	if r == nil {
		return nil
	}
	return r.manager
}
