// seats_test.go covers seats in the RPCs: kubectl's methods
// take a seat first and give it back when nothing was issued, a refusal names
// the seats and reaches the user, the session hook renews nothing without one
// and still records the activity, a hub without a license caps the lease and
// says so; the administrator's list and freeing of seats, with the kubectl lease
// ended and the administrator told when that fails, also on a kick.
package rpc

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	sescoutv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/kubeaccess"
	"vortilis.com/vorpilot/internal/enterprise/oidc"
	"vortilis.com/vorpilot/internal/enterprise/oidcconfig"
	"vortilis.com/vorpilot/internal/enterprise/visibility"
	"vortilis.com/vorpilot/internal/identity"
)

// fakeSeats is the ledger the services ask.
type fakeSeats struct {
	refuse   error
	admitted []string
	undone   int
	seats    []oidc.Seat
	released []string
	seated   bool
}

func (f *fakeSeats) AdmitKubectl(user string) (func(), error) {
	if f.refuse != nil {
		return func() {}, f.refuse
	}
	f.admitted = append(f.admitted, user)
	return func() { f.undone++ }, nil
}
func (f *fakeSeats) Limit() int         { return 10 }
func (f *fakeSeats) Seats() []oidc.Seat { return f.seats }
func (f *fakeSeats) ReleaseSeat(user, admin string, hold func() error) (bool, error) {
	if err := hold(); err != nil {
		return false, err
	}
	f.released = append(f.released, user+" for "+admin)
	return f.seated, nil
}

func TestKubeAccess_IssueApproveAndRenewTakeASeat(t *testing.T) {
	ctx := freshUser("dev")
	calls := map[string]func(*KubeAccessService) error{
		"issue": func(s *KubeAccessService) error {
			_, err := s.IssueKubeToken(ctx, &sescoutv1.IssueKubeTokenRequest{})
			return err
		},
		"approve": func(s *KubeAccessService) error {
			_, err := s.ApproveKubeToken(ctx, &sescoutv1.ApproveKubeTokenRequest{Id: "0123456789abcdef0123", SecretHash: strings.Repeat("a", 64)})
			return err
		},
		"renew": func(s *KubeAccessService) error {
			_, err := s.RenewKubeLease(ctx, &sescoutv1.RenewKubeLeaseRequest{})
			return err
		},
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			h := newKubeHarness(t)
			seats := &fakeSeats{}
			h.svc.backend.Seats = seats
			if err := call(h.svc); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(seats.admitted, []string{"alice@example.com"}) || seats.undone != 0 {
				t.Fatalf("admitted %v, undone %d", seats.admitted, seats.undone)
			}

			h.writer.reset()
			seats.refuse = &oidc.SeatError{Occupied: 10, Limit: 10}
			err := call(h.svc)
			wantCode(t, err, codes.ResourceExhausted)
			if message := status.Convert(err).Message(); !strings.Contains(message, "10/10") || !strings.Contains(message, "administrator") {
				t.Errorf("message = %q, want the seats and whom to ask", message)
			}
			seats.refuse = oidc.ErrUserBlocked
			wantCode(t, call(h.svc), codes.PermissionDenied)
			if calls := h.writer.called(); len(calls) != 0 {
				t.Errorf("writer calls without a seat: %v", calls)
			}
		})
	}
}

func TestKubeAccess_AFailedIssueGivesTheSeatBack(t *testing.T) {
	h := newKubeHarness(t)
	seats := &fakeSeats{}
	h.svc.backend.Seats = seats
	for err, code := range map[error]codes.Code{
		kubeaccess.ErrTokenLimit:                     codes.ResourceExhausted,
		&oidc.SeatError{Occupied: 11, Limit: 10}:     codes.ResourceExhausted, // the limit moved in between
		oidc.ErrUserBlocked:                          codes.PermissionDenied,
		errors.New("the API server does not answer"): codes.Internal,
	} {
		h.writer.issueErr = err
		seats.undone = 0
		_, got := h.svc.IssueKubeToken(freshUser(), &sescoutv1.IssueKubeTokenRequest{})
		wantCode(t, got, code)
		if seats.undone != 1 {
			t.Errorf("%v: the seat was given back %d times", err, seats.undone)
		}
	}
}

func TestKubeAccess_WithoutALicenseTheLeaseIsCappedAndThePolicySaysSo(t *testing.T) {
	h := newKubeHarness(t)
	h.svc.backend.Rules = kubeaccess.LeaseRules{CapHours: func() int { return 8 }}
	renewed, err := h.svc.RenewKubeLease(freshUser(), &sescoutv1.RenewKubeLeaseRequest{})
	if err != nil || !renewed.GetLeaseExpiresAt().AsTime().Equal(kubeNow.Add(8*time.Hour)) {
		t.Fatalf("renewed until %s, %v; want 8 h", renewed.GetLeaseExpiresAt().AsTime(), err)
	}
	policy, err := h.svc.GetKubectlPolicy(freshUser("admins"), &sescoutv1.GetKubectlPolicyRequest{})
	if err != nil || policy.GetLeaseCapHours() != 8 || policy.GetPolicy().GetLeaseHours() != 24 {
		t.Fatalf("policy = %d h under a cap of %d h, %v; want the stored 24 under 8", policy.GetPolicy().GetLeaseHours(), policy.GetLeaseCapHours(), err)
	}
	// "Reset everyone" rewrites the policy: the cap must not get into it.
	if _, err := h.svc.ResetKubeLeases(freshUser("admins"), &sescoutv1.ResetKubeLeasesRequest{All: true}); err != nil {
		t.Fatal(err)
	}
	if written := h.policy.written; len(written) != 1 || written[0].LeaseHours != 24 {
		t.Fatalf("policy written = %+v, want 24 h", written)
	}
}

// refusingWriter refuses every renewal for want of a seat.
type refusingWriter struct{ *fakeKubeWriter }

func (w refusingWriter) Renew(_ context.Context, identity kubeaccess.Identity, _ visibility.KubectlSettings) (bool, error) {
	w.record("renew:" + identity.User)
	return false, &oidc.SeatError{Occupied: 11, Limit: 10}
}

func TestKubeAccess_SessionHookWithoutASeatRecordsTheActivityOnly(t *testing.T) {
	h := newKubeHarness(t)
	h.svc.backend.Writer = refusingWriter{h.writer}
	h.reader.set("alice@example.com", []kubeaccess.Token{{ID: "0123456789abcdef0123", User: "alice@example.com"}},
		&kubeaccess.Grant{User: "alice@example.com"})
	h.svc.observe(context.Background(), sessionWork{identity: kubeaccess.Identity{User: "alice@example.com"}, fresh: true, issuedAt: kubeNow})
	if calls := h.writer.called(); !slices.Equal(calls, []string{"renew:alice@example.com", "activity:alice@example.com"}) {
		t.Fatalf("calls = %v", calls)
	}
}

// failingLeases records the leases ended and answers err.
type failingLeases struct {
	ended []string
	err   error
}

func (f *failingLeases) ResetLease(_ context.Context, user string) error {
	f.ended = append(f.ended, user)
	return f.err
}

func TestHubAdmin_ListSeats(t *testing.T) {
	seen := time.Unix(1_700_000_000, 0)
	svc := NewHubAdminService(oidcconfig.ForAdminGroups("admins"), nil, nil)
	_, err := svc.ListSeats(hubAdminCtx(), &sescoutv1.ListSeatsRequest{})
	wantCode(t, err, codes.FailedPrecondition)

	svc.SetSeats(&fakeSeats{seats: []oidc.Seat{
		{User: "alice@example.com", UI: true, Kubectl: true, LastSeen: seen},
		{User: "bob@example.com", PortForward: true},
	}})
	response, err := svc.ListSeats(hubAdminCtx(), &sescoutv1.ListSeatsRequest{})
	if err != nil {
		t.Fatal(err)
	}
	rows := response.GetSeats()
	if response.GetMaxSeats() != 10 || len(rows) != 2 {
		t.Fatalf("seats = %v", response)
	}
	if alice := rows[0]; alice.GetEmail() != "alice@example.com" || !alice.GetUi() || !alice.GetKubectl() || alice.GetPortForward() || alice.GetLastSeenUnix() != seen.Unix() {
		t.Errorf("alice = %v", alice)
	}
	if bob := rows[1]; !bob.GetPortForward() || bob.GetUi() || bob.GetKubectl() || bob.GetLastSeenUnix() != 0 {
		t.Errorf("bob = %v", bob)
	}
	if len(response.GetHeld()) != 0 {
		t.Errorf("held without a policy = %v", response.GetHeld())
	}

	until := time.Now().Add(5 * time.Minute).UTC().Truncate(time.Second)
	access := &fakeHubAccess{snapshot: visibility.ParseSnapshot("1", []byte(`{"schemaVersion":1,"access":{"blocked":{"erin@example.com":{}},"released":{
		"carol@example.com":{"until":"`+until.Format(time.RFC3339)+`","by":"root@example.com"},
		"erin@example.com":{"until":"`+until.Format(time.RFC3339)+`","by":"root@example.com"},
		"dave@example.com":{"until":"2026-01-01T00:00:00Z"}}}}`))}
	svc.SetAccess(access, access.close)
	response, err = svc.ListSeats(hubAdminCtx(), &sescoutv1.ListSeatsRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if held := response.GetHeld(); len(held) != 1 || held[0].GetEmail() != "carol@example.com" || held[0].GetUntilUnix() != until.Unix() || held[0].GetFreedBy() != "root@example.com" {
		t.Errorf("held = %v, want carol alone", held)
	}
}

func TestHubAdmin_ReleaseSeat(t *testing.T) {
	seats, leases, access := &fakeSeats{seated: true}, &failingLeases{}, &fakeHubAccess{}
	svc := newAccessService(t, oidcconfig.ForAdminGroups("admins"), access)
	svc.SetSeats(seats)
	svc.SetKubectlLeases(leases)

	response, err := svc.ReleaseSeat(hubAdminCtx(), &sescoutv1.ReleaseSeatRequest{Email: " Bob@example.com "})
	if err != nil || !response.GetCallerHasSeat() {
		t.Fatalf("ReleaseSeat = %v, %v", response, err)
	}
	if !slices.Equal(seats.released, []string{"bob@example.com for admin@example.com"}) || !slices.Equal(leases.ended, []string{"bob@example.com"}) {
		t.Fatalf("released %v, leases ended %v", seats.released, leases.ended)
	}
	if !slices.Equal(access.calls, []string{"release bob@example.com by admin@example.com", "close bob@example.com"}) {
		t.Fatalf("calls = %q", access.calls)
	}

	for _, email := range []string{"", "ADMIN@example.com"} {
		_, err := svc.ReleaseSeat(hubAdminCtx(), &sescoutv1.ReleaseSeatRequest{Email: email})
		wantCode(t, err, codes.InvalidArgument)
	}

	// The hold keeps kubectl out with the rest, so the seat is free; the lease
	// would come back after it.
	leases.err = errors.New("the API server does not answer")
	_, err = svc.ReleaseSeat(hubAdminCtx(), &sescoutv1.ReleaseSeatRequest{Email: "carol@example.com"})
	wantCode(t, err, codes.Unavailable)
	if !slices.Contains(seats.released, "carol@example.com for admin@example.com") || !slices.Contains(access.calls, "close carol@example.com") {
		t.Fatalf("released %v, calls %q; want carol out all the same", seats.released, access.calls)
	}
	if message := status.Convert(err).Message(); !strings.Contains(message, "the seat is free") || !strings.Contains(message, "kubectl lease failed") {
		t.Errorf("message = %q, want what was done and what was not", message)
	}
}

func TestHubAdmin_KickEndsKubectlToo(t *testing.T) {
	access, leases := &fakeHubAccess{}, &failingLeases{}
	svc := newAccessService(t, oidcconfig.ForAdminGroups("admins"), access)
	svc.SetKubectlLeases(leases)
	if _, err := svc.KickUser(hubAdminCtx(), &sescoutv1.KickUserRequest{Email: "Bob@example.com"}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(leases.ended, []string{"bob@example.com"}) {
		t.Fatalf("leases ended = %v", leases.ended)
	}
	leases.err = errors.New("the API server does not answer")
	_, err := svc.KickUser(hubAdminCtx(), &sescoutv1.KickUserRequest{Email: "eve@example.com"})
	wantCode(t, err, codes.Unavailable)
	if !slices.Contains(access.calls, "close eve@example.com") {
		t.Fatalf("calls = %q: the block does not depend on kubectl", access.calls)
	}
}

func TestHubAdmin_SeatsAreForAdministrators(t *testing.T) {
	seats := &fakeSeats{}
	user := identity.ContextWithIdentity(context.Background(), "bob@example.com", []string{"dev"})
	for name, svc := range map[string]*HubAdminService{
		"a user":            NewHubAdminService(oidcconfig.ForAdminGroups("admins"), nil, nil),
		"a hub, no guard":   NewHubAdminService(nil, nil, nil),
		"a user, no ledger": NewHubAdminService(oidcconfig.ForAdminGroups("admins"), nil, nil),
	} {
		if name != "a user, no ledger" {
			svc.SetSeats(seats)
		}
		_, err := svc.ListSeats(user, &sescoutv1.ListSeatsRequest{})
		wantCode(t, err, codes.PermissionDenied)
		_, err = svc.ReleaseSeat(user, &sescoutv1.ReleaseSeatRequest{Email: "alice@example.com"})
		wantCode(t, err, codes.PermissionDenied)
	}
	if len(seats.released) != 0 {
		t.Fatalf("released %v", seats.released)
	}
}

func TestHubSession_ManagementIsNotObserved(t *testing.T) {
	cfg := hubSessionConfig()
	log := newTestLogger(t)
	registry := oidc.NewSessionRegistry(cfg, nil, log)
	defer registry.Stop()
	if _, _, err := registry.TouchOrRegisterWithSeatLimit("alice@example.com", time.Hour, 1); err != nil {
		t.Fatal(err)
	}
	svc := NewHubSessionService(cfg, registry, func() int { return 1 })
	observed := 0
	svc.SetSessionObserver(func(context.Context) { observed++ })
	response, err := svc.GetSession(hubAdminCtx(), &sescoutv1.GetSessionRequest{})
	if err != nil || !response.GetManagement() {
		t.Fatalf("GetSession = %v, %v; want management", response, err)
	}
	if observed != 0 {
		t.Fatal("a session without a seat was observed: it would renew kubectl")
	}
}
