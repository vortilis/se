// seats_test.go covers the hub's ledger of seats: one person
// holds one seat whatever they use; the one rule for new access and the running
// UI session it spares; a kubectl admission and its undo; freeing a seat — the
// administrator takes it in the same step, nobody gets in while the hold is
// written, the person freed is held out in the UI, port-forward and kubectl, and
// a hold that is not written changes nothing; and an administrator's session
// without a seat. Who is kept out by the policy is access_test.go.
package oidc

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"vortilis.com/vorpilot/internal/identity"
)

type seatHarness struct {
	*SessionRegistry
	rule SeatRule
	ttl  time.Duration
	// limit and kubectl are read by the rule and the ledger.
	limit   int
	kubectl map[string]time.Time
	access  *fakeAccess
}

func newSeatHarness(t *testing.T, limit int) *seatHarness {
	t.Helper()
	log := testRegistryLogger()
	cfg := testSessionConfig("admins")
	r := NewSessionRegistry(cfg, nil, log)
	t.Cleanup(r.Stop)
	r.SetStreamGate(NewStreamGate())
	h := &seatHarness{SessionRegistry: r, ttl: cfg.SessionTTL, limit: limit, kubectl: map[string]time.Time{}, access: newFakeAccess()}
	r.SetAccessSource(h.access)
	h.rule = r.SeatRule(func() int { return h.limit })
	h.rule.SetKubectlUse(func(time.Time) map[string]time.Time { return h.kubectl })
	return h
}

// free is the administrator's release: the hold is published while it runs.
func (h *seatHarness) free(t *testing.T, user, admin string) bool {
	t.Helper()
	seated, err := h.rule.ReleaseSeat(user, admin, func() error {
		h.access.release(user, time.Now().Add(ReleaseHold))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return seated
}

func (h *seatHarness) signIn(t *testing.T, users ...string) {
	t.Helper()
	for _, user := range users {
		if _, _, err := h.TouchOrRegisterWithSeatLimit(user, h.ttl, h.limit); err != nil {
			t.Fatalf("%s got no seat: %v", user, err)
		}
	}
}

func (h *seatHarness) users() string { return strings.Join(h.ListActiveUsers(h.ttl), ",") }

func wantNoSeat(t *testing.T, what string, err error) *SeatError {
	t.Helper()
	var seat *SeatError
	if !errors.As(err, &seat) || !strings.Contains(err.Error(), "no available seats") {
		t.Fatalf("%s: err = %v, want no available seats", what, err)
	}
	return seat
}

func TestSeats_OnePersonHoldsOneSeatWhateverTheyUse(t *testing.T) {
	h := newSeatHarness(t, 2)
	h.signIn(t, "alice@example.com")
	h.kubectl["Alice@example.com"] = time.Now()
	if !h.ReservePortForwardSeat("lease-1", "alice@example.com", h.ttl, h.limit) {
		t.Fatal("alice's port-forward was refused")
	}
	h.kubectl["bob@example.com"] = time.Now().Add(-time.Minute)

	seats := h.Seats(h.ttl)
	if len(seats) != 2 || h.CountDistinctUsers(h.ttl) != 2 {
		t.Fatalf("seats = %+v, want alice and bob", seats)
	}
	if alice := seats[0]; alice.User != "alice@example.com" || !alice.UI || !alice.PortForward || !alice.Kubectl || alice.LastSeen.IsZero() {
		t.Errorf("alice = %+v, want every use", alice)
	}
	if bob := seats[1]; bob.User != "bob@example.com" || bob.UI || bob.PortForward || !bob.Kubectl {
		t.Errorf("bob = %+v, want kubectl alone", bob)
	}
}

func TestSeats_ARunningSessionGoesOnOverTheLimitAndNothingNewStarts(t *testing.T) {
	h := newSeatHarness(t, 0)
	h.signIn(t, "alice@example.com", "bob@example.com", "carol@example.com")
	h.limit = 2 // the license ended

	if known, _, err := h.TouchOrRegisterWithSeatLimit("alice@example.com", h.ttl, h.limit); err != nil || !known {
		t.Fatalf("a running session was refused: known=%v err=%v", known, err)
	}
	if h.ReservePortForwardSeat("lease-1", "alice@example.com", h.ttl, h.limit) {
		t.Error("a new port-forward was allowed over the limit")
	}
	wantNoSeat(t, "alice's lease over the limit", h.rule.MayRenew("alice@example.com"))
	_, err := h.rule.AdmitKubectl("alice@example.com")
	wantNoSeat(t, "alice's token over the limit", err)

	// Two people left on two seats: theirs, and nobody else's.
	signedIn(t, h.SessionRegistry, 2*h.ttl, "carol@example.com")
	if err := h.rule.MayRenew("alice@example.com"); err != nil {
		t.Errorf("a holder's lease at the limit: %v", err)
	}
	if seat := wantNoSeat(t, "dave at the limit", h.rule.MayRenew("dave@example.com")); seat.Occupied != 2 || seat.Limit != 2 {
		t.Errorf("refusal = %+v, want 2 of 2", seat)
	}
}

func TestSeats_KubectlTakesASeatAndGivesItBackWhenNothingWasIssued(t *testing.T) {
	h := newSeatHarness(t, 1)
	undo, err := h.rule.AdmitKubectl("alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if h.users() != "alice@example.com" {
		t.Fatalf("seats = %s, want alice from the admission on", h.users())
	}
	_, _, err = h.TouchOrRegisterWithSeatLimit("bob@example.com", h.ttl, h.limit)
	wantNoSeat(t, "bob's sign-in", err)
	undo()
	h.signIn(t, "bob@example.com")

	// An undo that comes after a later admission takes nothing.
	h.limit = 0
	first, _ := h.rule.AdmitKubectl("carol@example.com")
	time.Sleep(time.Millisecond)
	if _, err := h.rule.AdmitKubectl("carol@example.com"); err != nil {
		t.Fatal(err)
	}
	first()
	if h.users() != "bob@example.com,carol@example.com" {
		t.Fatalf("seats = %s, want carol's second admission kept", h.users())
	}
}

func TestSeats_RequestsOfOnePersonAtOnceAreUndoneApart(t *testing.T) {
	for name, order := range map[string][]int{"the first undone first": {0, 1}, "the last undone first": {1, 0}} {
		h := newSeatHarness(t, 1)
		var undo []func()
		for range 2 {
			back, err := h.rule.AdmitKubectl("alice@example.com")
			if err != nil {
				t.Fatal(err)
			}
			undo = append(undo, back)
			time.Sleep(time.Millisecond)
		}
		undo[order[0]]()
		if h.users() != "alice@example.com" {
			t.Errorf("%s: the seat of the request still running went", name)
		}
		undo[order[1]]()
		if h.users() != "" {
			t.Errorf("%s: seats = %s after both failed", name, h.users())
		}
	}
}

func TestSeats_ManyAtOnceNeverPassTheLimit(t *testing.T) {
	h := newSeatHarness(t, 5)
	var wg sync.WaitGroup
	for i := range 40 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			user := fmt.Sprintf("user-%d@example.com", i)
			switch i % 3 {
			case 0:
				_, _, _ = h.TouchOrRegisterWithSeatLimit(user, h.ttl, h.limit)
			case 1:
				_, _ = h.rule.AdmitKubectl(user)
			default:
				h.ReservePortForwardSeat(user, user, h.ttl, h.limit)
			}
		}()
	}
	wg.Wait()
	if got := h.CountDistinctUsers(h.ttl); got != 5 {
		t.Fatalf("seats = %d, want 5", got)
	}
}

func TestReleaseSeat_TheAdministratorTakesItAndThePersonIsHeldOut(t *testing.T) {
	h := newSeatHarness(t, 1)
	h.signIn(t, "bob@example.com")
	h.kubectl["bob@example.com"] = time.Now()
	h.ReservePortForwardSeat("lease-1", "bob@example.com", h.ttl, h.limit)

	if !h.free(t, "Bob@example.com", "root@example.com") {
		t.Fatal("the administrator got no seat")
	}
	if h.users() != "root@example.com" {
		t.Fatalf("seats = %s, want root alone", h.users())
	}

	// Held out everywhere, with room for them too.
	h.limit = 10
	_, _, err := h.TouchOrRegisterWithSeatLimit("bob@example.com", h.ttl, h.limit)
	if seat := wantNoSeat(t, "bob's sign-in", err); seat.Hold <= 0 || seat.Hold > ReleaseHold {
		t.Errorf("hold = %s", seat.Hold)
	}
	// The web UI tells the freed seat from the full hub by these words
	// (grpcWeb-guards.ts).
	if !strings.Contains(err.Error(), "an administrator freed yours") {
		t.Errorf("text = %q", err)
	}
	wantNoSeat(t, "bob's lease", h.rule.MayRenew("bob@example.com"))
	if h.ReservePortForwardSeat("lease-2", "bob@example.com", h.ttl, h.limit) {
		t.Error("bob's port-forward was allowed")
	}
	if h.IsBlocked("bob@example.com") {
		t.Error("bob is blocked")
	}

	h.access.release("Bob@example.com", time.Now().Add(-time.Second))
	h.signIn(t, "bob@example.com")
}

func TestReleaseSeat_NobodyGetsInWhileTheHoldIsWritten(t *testing.T) {
	h := newSeatHarness(t, 1)
	h.signIn(t, "bob@example.com")
	seated, err := h.rule.ReleaseSeat("bob@example.com", "root@example.com", func() error {
		h.access.release("bob@example.com", time.Now().Add(ReleaseHold))
		h.DropKeptOut() // the watch brought the hold first
		_, _, err := h.TouchOrRegisterWithSeatLimit("carol@example.com", h.ttl, h.limit)
		wantNoSeat(t, "carol, between the hold and the exchange", err)
		return nil
	})
	if err != nil || !seated || h.users() != "root@example.com" {
		t.Fatalf("seated = %v, err = %v, seats = %s", seated, err, h.users())
	}
	if len(h.releasing) != 0 {
		t.Errorf("still releasing %v", h.releasing)
	}
}

func TestReleaseSeat_AHoldThatIsNotWrittenChangesNothing(t *testing.T) {
	h := newSeatHarness(t, 1)
	h.signIn(t, "bob@example.com")
	refused := errors.New("the API server does not answer")
	if seated, err := h.rule.ReleaseSeat("bob@example.com", "root@example.com", func() error { return refused }); seated || !errors.Is(err, refused) {
		t.Fatalf("seated = %v, err = %v", seated, err)
	}
	if h.users() != "bob@example.com" || len(h.releasing) != 0 {
		t.Fatalf("seats = %s, releasing %v; want bob's kept", h.users(), h.releasing)
	}
	h.signIn(t, "bob@example.com")
}

func TestReleaseSeat_ForSomeoneWithoutASeatTakesNone(t *testing.T) {
	h := newSeatHarness(t, 2)
	h.signIn(t, "alice@example.com")
	_, err := h.rule.ReleaseSeat("bob@example.com", "root@example.com", func() error {
		if h.users() != "alice@example.com" {
			t.Errorf("seats = %s while bob, who has none, is freed", h.users())
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestReleaseSeat_OneIsNotEnoughWhileMoreHoldSeatsThanAllowed(t *testing.T) {
	h := newSeatHarness(t, 0)
	h.signIn(t, "alice@example.com", "bob@example.com", "carol@example.com")
	h.limit = 2
	if h.free(t, "alice@example.com", "root@example.com") {
		t.Fatal("seated with two others on two seats")
	}
	if !h.free(t, "bob@example.com", "root@example.com") {
		t.Fatal("no seat with one other on two seats")
	}
}

func TestSeats_CleanupForgetsWhatRanOut(t *testing.T) {
	h := newSeatHarness(t, 5)
	h.kubectlAdmitted["old@example.com"] = []time.Time{time.Now().Add(-h.ttl - time.Second)}
	h.kubectlAdmitted["new@example.com"] = []time.Time{time.Now().Add(-h.ttl - time.Second), time.Now()}
	h.cleanupExpired()
	if len(h.kubectlAdmitted) != 1 {
		t.Fatalf("left %v, want the new one", h.kubectlAdmitted)
	}
}

func TestSeatRule_WithoutARegistryAllowsEverything(t *testing.T) {
	var none *SessionRegistry
	for _, rule := range []SeatRule{{}, none.SeatRule(func() int { return 1 })} {
		undo, err := rule.AdmitKubectl("alice@example.com")
		undo()
		rule.SetKubectlUse(nil)
		seated, holdErr := rule.ReleaseSeat("a", "b", func() error { return nil })
		if err != nil || holdErr != nil || rule.MayRenew("alice@example.com") != nil || rule.Seats() != nil || seated {
			t.Fatalf("rule %+v does something", rule)
		}
	}
}

func TestGetSession_AnAdministratorWithoutASeatManages(t *testing.T) {
	h := newSeatHarness(t, 1)
	h.signIn(t, "alice@example.com")
	admin := identity.ContextWithIdentity(context.Background(), "root@example.com", []string{"admins"})

	response, err := HandleGetSession(admin, h.oidcCfg, h.SessionRegistry, h.limit)
	if err != nil {
		t.Fatal(err)
	}
	if !response.GetManagement() || !response.GetIsAdmin() || response.GetCurrentSeats() != 1 || response.GetMaxSeats() != 1 ||
		strings.Join(response.GetActiveUsers(), ",") != "alice@example.com" {
		t.Fatalf("session = %+v, want management over alice's seat", response)
	}
	if h.users() != "alice@example.com" {
		t.Fatalf("seats = %s: management took one", h.users())
	}

	// Anyone else is refused, and an administrator takes the first free seat.
	_, err = HandleGetSession(identity.ContextWithIdentity(context.Background(), "bob@example.com", nil), h.oidcCfg, h.SessionRegistry, h.limit)
	if status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("bob: %v", err)
	}
	signedIn(t, h.SessionRegistry, 2*h.ttl, "alice@example.com")
	if response, err = HandleGetSession(admin, h.oidcCfg, h.SessionRegistry, h.limit); err != nil || response.GetManagement() {
		t.Fatalf("session with a free seat = %+v, %v", response, err)
	}
}
