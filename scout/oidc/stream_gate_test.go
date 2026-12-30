// stream_gate_test.go covers StreamGate (cancel registry) and the post-OIDC
// session-enforcement interceptors: registration, CancelAll/CancelUser teardown,
// rejection of people kept out (unary+stream), the TOCTOU re-check, and nil-safety.
// fakeServerStream is guard_test.go's, withUser identity_helpers_test.go's.
package oidc

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"vortilis.com/vorpilot/internal/identity"
)

// count returns the number of tracked entries (test-only accessor).
func (g *StreamGate) count() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.entries)
}

// --- StreamGate ---

func TestStreamGate_AddRemove_NilSafe(t *testing.T) {
	var nilGate *StreamGate
	if id := nilGate.Add(func() {}, "u"); id != 0 {
		t.Errorf("nil gate Add should return 0, got %d", id)
	}
	nilGate.Remove(1) // must not panic
	if nilGate.CancelAll() != 0 || nilGate.CancelUser("u") != 0 {
		t.Error("nil gate Cancel* should return 0")
	}

	g := NewStreamGate()
	if g.Add(nil, "u") != 0 {
		t.Error("Add(nil cancel) should return 0")
	}
	id := g.Add(func() {}, "u")
	if id == 0 || g.count() != 1 {
		t.Fatalf("Add: id=%d count=%d", id, g.count())
	}
	g.Remove(id)
	if g.count() != 0 {
		t.Errorf("Remove: count=%d, want 0", g.count())
	}
	g.Remove(id) // idempotent
}

func TestStreamGate_CancelAll(t *testing.T) {
	g := NewStreamGate()
	var flags [3]atomic.Bool
	for i := range flags {
		i := i
		g.Add(func() { flags[i].Store(true) }, "u")
	}
	if n := g.CancelAll(); n != 3 {
		t.Fatalf("CancelAll returned %d, want 3", n)
	}
	for i := range flags {
		if !flags[i].Load() {
			t.Errorf("cancel %d not called", i)
		}
	}
}

func TestStreamGate_CancelUser_CaseInsensitive(t *testing.T) {
	g := NewStreamGate()
	var alice, ALICE, bob atomic.Bool
	g.Add(func() { alice.Store(true) }, "alice@example.com")
	g.Add(func() { ALICE.Store(true) }, "ALICE@EXAMPLE.COM")
	g.Add(func() { bob.Store(true) }, "bob@example.com")

	if n := g.CancelUser("Alice@Example.com"); n != 2 {
		t.Fatalf("CancelUser returned %d, want 2", n)
	}
	if !alice.Load() || !ALICE.Load() {
		t.Error("alice streams (both cases) should be cancelled")
	}
	if bob.Load() {
		t.Error("bob stream must NOT be cancelled")
	}
}

func TestStreamGate_CancelUser_EmptyEmailNoMatch(t *testing.T) {
	g := NewStreamGate()
	var called atomic.Bool
	g.Add(func() { called.Store(true) }, "") // no-identity stream (e.g. reflection)
	if n := g.CancelUser(""); n != 0 {
		t.Errorf("CancelUser(\"\") returned %d, want 0", n)
	}
	if called.Load() {
		t.Error("empty-user entry must not be cancelled by CancelUser")
	}
	// CancelAll still tears it down.
	if n := g.CancelAll(); n != 1 || !called.Load() {
		t.Errorf("CancelAll should cancel the empty-user entry, n=%d", n)
	}
}

// TestStreamGate_CancelOutsideLock proves cancel funcs run OUTSIDE g.mu: a cancel
// that itself calls Remove must not deadlock.
func TestStreamGate_CancelOutsideLock(t *testing.T) {
	g := NewStreamGate()
	var id uint64
	id = g.Add(func() { g.Remove(id) }, "u")

	done := make(chan struct{})
	go func() { g.CancelAll(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("CancelAll deadlocked (cancel called under lock?)")
	}
}

func TestStreamGate_ConcurrentAddRemoveCancelAll(t *testing.T) {
	g := NewStreamGate()
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			id := g.Add(func() {}, "u")
			g.CancelAll()
			g.Remove(id)
		}()
	}
	wg.Wait() // race detector asserts no data race / deadlock
}

// --- session-enforcement interceptors ---

func aliceStream() *fakeServerStream {
	return &fakeServerStream{ctx: withUser(context.Background(), "alice@example.com")}
}

const gatedMethod = "/scout.v1.WatchService/WatchResources"

func passHandler(_ interface{}, _ grpc.ServerStream) error { return nil }

// refuseNobody and refuseUser stand for SessionRegistry.AccessRefusal.
func refuseNobody(context.Context) error { return nil }

func refuseUser(user string) func(context.Context) error {
	return func(ctx context.Context) error {
		if identity.UserFromContext(ctx) == user {
			return status.Error(codes.PermissionDenied, "blocked by admin")
		}
		return nil
	}
}

func TestStreamGateStreamInterceptor_NilGate_PassThrough(t *testing.T) {
	interceptor := StreamGateStreamInterceptor(nil, refuseUser("alice@example.com"), nil, func(string) bool { return true }, nil)
	if err := interceptor(nil, aliceStream(), &grpc.StreamServerInfo{FullMethod: gatedMethod}, passHandler); err != nil {
		t.Errorf("nil gate must pass through, got %v", err)
	}
}

func TestStreamGateStreamInterceptor_BlockedUser_Rejected(t *testing.T) {
	g := NewStreamGate()
	interceptor := StreamGateStreamInterceptor(g, refuseUser("alice@example.com"), func() bool { return false }, func(string) bool { return true }, nil)

	var handlerCalled atomic.Bool
	h := func(interface{}, grpc.ServerStream) error { handlerCalled.Store(true); return nil }
	err := interceptor(nil, aliceStream(), &grpc.StreamServerInfo{FullMethod: gatedMethod}, h)

	if st, _ := status.FromError(err); err == nil || st.Code() != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied, got %v", err)
	}
	if handlerCalled.Load() {
		t.Error("handler must not run for a blocked user")
	}
	if g.count() != 0 {
		t.Errorf("entry leaked after reject, count=%d", g.count())
	}
}

func TestStreamGateStreamInterceptor_AlwaysAllowed_Passes(t *testing.T) {
	g := NewStreamGate()
	enforced := func(string) bool { return false } // the method is alwaysAllowed
	interceptor := StreamGateStreamInterceptor(g, refuseUser("alice@example.com"), func() bool { return true }, enforced, nil)
	if err := interceptor(nil, aliceStream(), &grpc.StreamServerInfo{FullMethod: "/scout.v1.MetaService/SyncDiagnostics"}, passHandler); err != nil {
		t.Errorf("alwaysAllowed method must pass, got %v", err)
	}
}

// TestStreamGateStreamInterceptor_Active_RegistersAndCancelAllTearsDown drives a
// blocking handler through the interceptor, then CancelAll must unblock it.
func TestStreamGateStreamInterceptor_Active_RegistersAndCancelAllTearsDown(t *testing.T) {
	g := NewStreamGate()
	interceptor := StreamGateStreamInterceptor(g, refuseNobody, func() bool { return false }, func(string) bool { return true }, nil)

	blocking := func(_ interface{}, stream grpc.ServerStream) error {
		<-stream.Context().Done() // handler respects ctx (the load-bearing assumption)
		return stream.Context().Err()
	}
	done := make(chan error, 1)
	go func() {
		done <- interceptor(nil, aliceStream(), &grpc.StreamServerInfo{FullMethod: gatedMethod}, blocking)
	}()

	// Wait until registered.
	if !eventually(t, func() bool { return g.count() == 1 }) {
		t.Fatal("stream never registered in gate")
	}
	if n := g.CancelAll(); n != 1 {
		t.Fatalf("CancelAll returned %d, want 1", n)
	}
	select {
	case err := <-done:
		if err == nil {
			t.Error("handler should return the ctx cancellation error")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("handler did not unblock after CancelAll")
	}
	if !eventually(t, func() bool { return g.count() == 0 }) {
		t.Error("entry not removed after handler returned")
	}
}

// TestStreamGateStreamInterceptor_TOCTOU_SelfReject: block flips true after the
// first check; the post-Add re-check must reject and not leak the entry.
func TestStreamGateStreamInterceptor_TOCTOU_SelfReject(t *testing.T) {
	g := NewStreamGate()
	freed := status.Error(codes.ResourceExhausted, "no available seats: an administrator freed yours; try again in 5 min")
	asked := 0
	for name, tc := range map[string]struct {
		refuse  func(context.Context) error
		blocked bool
		code    codes.Code
	}{
		"the deployment is blocked": {refuseNobody, true, codes.PermissionDenied},
		"the seat is freed": {func(context.Context) error {
			if asked++; asked == 1 {
				return nil
			}
			return freed
		}, false, codes.ResourceExhausted},
	} {
		t.Run(name, func(t *testing.T) {
			interceptor := StreamGateStreamInterceptor(g, tc.refuse, func() bool { return tc.blocked }, func(string) bool { return true }, nil)

			var handlerCalled atomic.Bool
			h := func(interface{}, grpc.ServerStream) error { handlerCalled.Store(true); return nil }
			err := interceptor(nil, aliceStream(), &grpc.StreamServerInfo{FullMethod: gatedMethod}, h)

			if status.Code(err) != tc.code {
				t.Fatalf("TOCTOU re-check should reject with %s, got %v", tc.code, err)
			}
			if handlerCalled.Load() {
				t.Error("handler must not run when re-check rejects")
			}
			if g.count() != 0 {
				t.Errorf("entry leaked after TOCTOU reject, count=%d", g.count())
			}
		})
	}
}

func TestStreamGateUnaryInterceptor(t *testing.T) {
	blocked := refuseUser("alice@example.com")
	enforced := func(string) bool { return true }
	interceptor := StreamGateUnaryInterceptor(blocked, enforced, nil)
	ctx := withUser(context.Background(), "alice@example.com")
	okHandler := func(context.Context, interface{}) (interface{}, error) { return "ok", nil }

	// Blocked user on gated method → PermissionDenied.
	_, err := interceptor(ctx, nil, &grpc.UnaryServerInfo{FullMethod: gatedMethod}, okHandler)
	if st, _ := status.FromError(err); err == nil || st.Code() != codes.PermissionDenied {
		t.Fatalf("blocked unary should be denied, got %v", err)
	}

	// alwaysAllowed method → passes even for a blocked user.
	allow := StreamGateUnaryInterceptor(blocked, func(string) bool { return false }, nil)
	if _, err := allow(ctx, nil, &grpc.UnaryServerInfo{FullMethod: "/scout.v1.MetaService/SyncDiagnostics"}, okHandler); err != nil {
		t.Errorf("alwaysAllowed unary must pass, got %v", err)
	}

	// Non-blocked user → passes.
	bobCtx := withUser(context.Background(), "bob@example.com")
	if _, err := interceptor(bobCtx, nil, &grpc.UnaryServerInfo{FullMethod: gatedMethod}, okHandler); err != nil {
		t.Errorf("non-blocked user must pass, got %v", err)
	}
}

// eventually polls cond up to 2s. Returns true if cond became true.
func eventually(t *testing.T, cond func() bool) bool {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return true
		}
		time.Sleep(5 * time.Millisecond)
	}
	return cond()
}
