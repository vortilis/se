// stream_gate_identity_test.go tests the identity recheck of the stream gate:
// each stream records the identity it was opened with; a
// recheck closes, with the check's status, every stream of the user (any
// case) or of anyone whose identity no longer holds — scoped to a cluster or
// not — and leaves the rest; a stream whose identity fails right after it
// registered never reaches its handler; without a check nothing closes; a
// recheck with the caller's own check closes with that check's status.
package oidc

import (
	"context"
	"sync"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// identityRecorder is a check refusing the users in refused, recording what
// it was asked.
type identityRecorder struct {
	mu      sync.Mutex
	refused map[string]error
	seen    []StreamIdentity
}

func (r *identityRecorder) check(ident StreamIdentity) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seen = append(r.seen, ident)
	return r.refused[ident.User]
}

func (r *identityRecorder) refuse(user string, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.refused[user] = err
}

func TestRecheckUser_ClosesTheUsersStreamsWhoseIdentityFails(t *testing.T) {
	g := NewStreamGate()
	checks := &identityRecorder{refused: map[string]error{}}
	g.SetIdentityCheck(checks.check)
	aliceProd := startScopedStream(t, g, identityCtx("alice@example.com", "dev"), "prod", notFoundRefusal("prod"))
	aliceCatalog := startScopedStream(t, g, identityCtx("Alice@Example.com", "dev"), "", nil) // unscoped, other case
	bob := startScopedStream(t, g, identityCtx("bob@example.com", "dev"), "prod", notFoundRefusal("prod"))

	if n := g.RecheckUser("alice@example.com"); n != 0 {
		t.Fatalf("closed %d streams while every identity holds", n)
	}
	changed := status.Error(codes.Unavailable, "your groups changed; reconnecting")
	checks.refuse("alice@example.com", changed)
	checks.refuse("Alice@Example.com", changed)
	checks.refuse("bob@example.com", changed) // not rechecked: RecheckUser names alice
	if n := g.RecheckUser("ALICE@example.com"); n != 2 {
		t.Fatalf("closed %d streams, want alice's 2", n)
	}
	for _, run := range []*scopedRun{aliceProd, aliceCatalog} {
		if err := run.wait(t); status.Code(err) != codes.Unavailable || status.Convert(err).Message() != "your groups changed; reconnecting" {
			t.Fatalf("closed stream status = %v", err)
		}
	}
	if !bob.running() {
		t.Fatal("another user's stream must stay open")
	}
	if n := g.RecheckAll(); n != 1 {
		t.Fatalf("RecheckAll closed %d streams, want bob's", n)
	}
	if err := bob.wait(t); status.Code(err) != codes.Unavailable {
		t.Fatalf("bob's status = %v", err)
	}
}

func TestRecheck_TheCheckSeesWhatTheStreamWasOpenedWith(t *testing.T) {
	g := NewStreamGate()
	checks := &identityRecorder{refused: map[string]error{}}
	g.SetIdentityCheck(checks.check)
	run := startScopedStream(t, g, withGroupsFromObject(identityCtx("alice@example.com", "dev", "sre")), "", nil)
	g.RecheckUser("alice@example.com")

	checks.mu.Lock()
	seen := append([]StreamIdentity{}, checks.seen...)
	checks.mu.Unlock()
	if len(seen) != 2 { // once on registering, once on the recheck
		t.Fatalf("the check ran %d times, want 2", len(seen))
	}
	for _, ident := range seen {
		if ident.Method != gatedMethod || ident.User != "alice@example.com" || len(ident.Groups) != 2 || !ident.GroupsFromObject {
			t.Fatalf("identity = %+v", ident)
		}
	}
	g.CancelAll()
	_ = run.wait(t)
}

func TestCheckIdentity_RefusesAStreamWhoseIdentityFailsOnRegistering(t *testing.T) {
	g := NewStreamGate()
	refused := status.Error(codes.PermissionDenied, "you can sign in once an administrator has set your groups; ask an administrator")
	g.SetIdentityCheck(func(StreamIdentity) error { return refused })
	interceptor := StreamGateStreamInterceptor(g, refuseNobody, func() bool { return false }, func(string) bool { return true }, nil)
	reached := false
	err := interceptor(nil, &fakeServerStream{ctx: identityCtx("alice@example.com")}, &grpc.StreamServerInfo{FullMethod: gatedMethod},
		func(interface{}, grpc.ServerStream) error { reached = true; return nil })
	if reached || status.Code(err) != codes.PermissionDenied {
		t.Fatalf("reached = %v, err = %v", reached, err)
	}
	// A stream without a user is never checked.
	err = interceptor(nil, &fakeServerStream{ctx: context.Background()}, &grpc.StreamServerInfo{FullMethod: gatedMethod},
		func(interface{}, grpc.ServerStream) error { reached = true; return nil })
	if !reached || err != nil {
		t.Fatalf("an identity-less stream: reached = %v, err = %v", reached, err)
	}
}

func TestRecheck_WithoutACheckOrGateClosesNothing(t *testing.T) {
	g := NewStreamGate()
	run := startScopedStream(t, g, identityCtx("alice@example.com", "dev"), "prod", notFoundRefusal("prod"))
	if g.RecheckUser("alice@example.com") != 0 || g.RecheckAll() != 0 || g.RecheckUser("") != 0 {
		t.Fatal("without a check nothing closes")
	}
	var nilGate *StreamGate
	nilGate.SetIdentityCheck(func(StreamIdentity) error { return nil })
	if nilGate.RecheckUser("alice@example.com") != 0 || nilGate.RecheckAll() != 0 {
		t.Fatal("a nil gate closes nothing")
	}
	if !run.running() {
		t.Fatal("the stream must stay open")
	}
	g.CancelAll()
	_ = run.wait(t)
}

// RecheckWhereWith closes with the caller's own check, not the installed one,
// and only the streams match picks; without a check or a
// match it closes nothing.
func TestRecheckWhereWith_ClosesWithTheCallersCheck(t *testing.T) {
	g := NewStreamGate()
	g.SetIdentityCheck(func(StreamIdentity) error { return nil })
	alice := startScopedStream(t, g, identityCtx("alice@example.com", "dev"), "prod", notFoundRefusal("prod"))
	bob := startScopedStream(t, g, identityCtx("bob@example.com", "dev"), "", nil)
	closedTerminal := status.Error(codes.Aborted, "your groups changed; this terminal is closed, open a new one")
	refuseAll := func(StreamIdentity) error { return closedTerminal }
	if g.RecheckWhereWith(func(string) bool { return true }, nil) != 0 || g.RecheckWhereWith(nil, refuseAll) != 0 {
		t.Fatal("closed without a check or a match")
	}
	if n := g.RecheckWhereWith(func(user string) bool { return user == "alice@example.com" }, refuseAll); n != 1 {
		t.Fatalf("closed %d streams, want alice's", n)
	}
	if err := alice.wait(t); status.Code(err) != codes.Aborted {
		t.Fatalf("alice's status = %v, want the caller's", err)
	}
	if !bob.running() {
		t.Fatal("a stream match did not pick closed")
	}
	var nilGate *StreamGate
	if nilGate.RecheckWhereWith(func(string) bool { return true }, refuseAll) != 0 {
		t.Fatal("a nil gate closes nothing")
	}
	g.CancelAll()
	_ = bob.wait(t)
}
