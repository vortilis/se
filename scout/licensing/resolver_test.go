// resolver_test.go tests Resolver: a license in force gives its own seats, a hub without one
// runs free on FreeSeats, no path turns a missing license into "unlimited",
// the state-change aggregation, race-freedom of callback dispatch, nil-safety.
package licensing

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// stateForceManager is a minimal LicenseManager constructed with mode + state
// pre-populated for resolver testing without going through file I/O.
func stateForceManager(t *testing.T, mode OperatingMode, state LicenseState, plan Plan) *LicenseManager {
	t.Helper()
	mgr := NewLicenseManager("/nonexistent", mode, EncryptionConfig{}, nil)
	mgr.mu.Lock()
	mgr.state = state
	if state != StateNoLicense && plan != PlanNone {
		mgr.current = &LicenseData{
			Plan:    plan,
			Expiry:  time.Now().Add(7 * 24 * time.Hour),
			Created: time.Now().Add(-1 * 24 * time.Hour),
		}
	}
	mgr.mu.Unlock()
	return mgr
}

// seatsManager is a standalone manager in state whose certificate names seats.
func seatsManager(t *testing.T, state LicenseState, seats int) *LicenseManager {
	t.Helper()
	mgr := stateForceManager(t, ModeStandalone, state, PlanServerStd)
	mgr.current.MaxUsers = &seats
	return mgr
}

// What the hub may do, for every state its license can be in.
func TestResolver_WhatTheHubMayDo(t *testing.T) {
	noData := stateForceManager(t, ModeStandalone, StateInvalid, PlanNone) // an unreadable file
	cases := []struct {
		name    string
		manager *LicenseManager
		state   LicenseState
		seats   int
	}{
		{"never licensed", stateForceManager(t, ModeStandalone, StateNoLicense, PlanNone), StateFree, FreeSeats},
		{"in force", seatsManager(t, StateActive, 25), StateActive, 25},
		{"ends soon", seatsManager(t, StateExpiringSoon, 25), StateExpiringSoon, 25},
		{"ended less than 14 days ago", seatsManager(t, StateExpired, 25), StateExpired, 25},
		{"in force, signed as unlimited", seatsManager(t, StateActive, 0), StateActive, 0},
		{"in force, fewer seats than free", seatsManager(t, StateActive, 5), StateActive, 5},
		{"refused, over, or out of contact", seatsManager(t, StateInvalid, 25), StateFree, FreeSeats},
		{"refused, signed as unlimited", seatsManager(t, StateInvalid, 0), StateFree, FreeSeats},
		{"unreadable", noData, StateFree, FreeSeats},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := NewResolver(c.manager, ModeStandalone, nil)
			if got := r.EffectiveState(); got != c.state {
				t.Errorf("EffectiveState = %q, want %q", got, c.state)
			}
			if got := r.MaxUsers(); got != c.seats {
				t.Errorf("MaxUsers = %d, want %d", got, c.seats)
			}
			if !r.IsActive() || r.IsDeploymentBlocked() || !r.PortForwardAllowed() {
				t.Errorf("active %v, blocked %v, port-forward %v: a hub works in every state",
					r.IsActive(), r.IsDeploymentBlocked(), r.PortForwardAllowed())
			}
			if licensed := r.Licensed() != nil; licensed != (c.state != StateFree) {
				t.Errorf("Licensed = %v in state %q", licensed, c.state)
			}
		})
	}
}

// Without a manager the process is refused everything.
func TestResolver_WithoutLicensing(t *testing.T) {
	broken := NewResolver(nil, ModeStandalone, nil)
	if !broken.IsDeploymentBlocked() || broken.IsActive() || broken.PortForwardAllowed() || broken.EffectiveState() != StateNoLicense {
		t.Errorf("without licensing: blocked %v, active %v, port-forward %v, state %q",
			broken.IsDeploymentBlocked(), broken.IsActive(), broken.PortForwardAllowed(), broken.EffectiveState())
	}
	if got := broken.MaxUsers(); got != FreeSeats {
		t.Errorf("MaxUsers without a manager = %d, want %d: unknown is never unlimited", got, FreeSeats)
	}
}

func TestResolver_NilSafe(t *testing.T) {
	var r *Resolver
	r.OnStateChange(func(_, _ LicenseState) {}) // must not panic
	if r.IsActive() || r.IsDeploymentBlocked() || r.PortForwardAllowed() || r.Licensed() != nil ||
		r.Manager() != nil || r.Mode() != "" || r.EffectiveState() != StateNoLicense || r.MaxUsers() != FreeSeats {
		t.Error("a nil resolver must answer: nothing active, nothing blocked, no port-forward, the free seats")
	}
}

// Losing a license and getting one back are transitions the consumers hear about; moves
// between two states without a license in force are not.
func TestResolver_ReportsOnlyEffectiveTransitions(t *testing.T) {
	seats := 25
	data := &LicenseData{Plan: PlanServerStd, MaxUsers: &seats, Expiry: time.Now().Add(30 * 24 * time.Hour)}
	mgr := NewLicenseManager("", ModeStandalone, EncryptionConfig{}, nil)
	r := NewResolver(mgr, ModeStandalone, nil)

	type move struct{ from, to LicenseState }
	var got []move
	r.OnStateChange(func(from, to LicenseState) { got = append(got, move{from, to}) })

	mgr.ForceState(data, StateActive)
	mgr.ForceState(data, StateInvalid)
	mgr.ForceState(nil, StateNoLicense) // free → free: nothing to report
	mgr.ForceState(data, StateActive)

	want := []move{{StateFree, StateActive}, {StateActive, StateFree}, {StateFree, StateActive}}
	if len(got) != len(want) {
		t.Fatalf("transitions = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("transition %d = %v, want %v", i, got[i], want[i])
		}
	}
}

// The seat limit is read while the license goes and comes: it is one of the two numbers,
// never the zero of an unloaded certificate.
func TestResolver_MaxUsersWhileTheLicenseChanges(t *testing.T) {
	seats := 25
	data := &LicenseData{Plan: PlanServerStd, MaxUsers: &seats, Expiry: time.Now().Add(30 * 24 * time.Hour)}
	mgr := NewLicenseManager("", ModeStandalone, EncryptionConfig{}, nil)
	r := NewResolver(mgr, ModeStandalone, nil)

	var stop atomic.Bool
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for !stop.Load() {
			mgr.ForceState(data, StateActive)
			mgr.ForceState(nil, StateNoLicense)
		}
	}()
	for range 20000 {
		if got := r.MaxUsers(); got != seats && got != FreeSeats {
			t.Errorf("MaxUsers = %d, want %d or %d", got, seats, FreeSeats)
			break
		}
	}
	stop.Store(true)
	wg.Wait()
}

// TestResolver_CallbackRaceFreedom ensures a callback that registers another
// callback does not deadlock or race with concurrent dispatch.
func TestResolver_CallbackRaceFreedom(t *testing.T) {
	mgr := stateForceManager(t, ModeStandalone, StateNoLicense, PlanNone)
	r := NewResolver(mgr, ModeStandalone, nil)

	done := make(chan struct{})
	r.OnStateChange(func(_, _ LicenseState) {
		// Register another callback during dispatch — must not deadlock.
		r.OnStateChange(func(_, _ LicenseState) {})
		close(done)
	})
	go mgr.ForceState(&LicenseData{Plan: PlanServerStd, Expiry: time.Now().Add(24 * time.Hour)}, StateActive)

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("callback did not fire / deadlocked")
	}
}
