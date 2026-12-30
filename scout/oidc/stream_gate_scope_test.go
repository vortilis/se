// stream_gate_scope_test.go covers the cluster-scoped teardown of StreamGate:
// ScopeStreamCluster through the real interceptor, CancelWhere
// closing only the matching scoped streams with the handler's refusal status,
// unscoped / identity-less streams never matched, the admin decision captured
// from the stream context, and nil-safety.
package oidc

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// scopedRun drives one stream through the gate interceptor. The handler scopes
// the stream to clusterID (unless empty) and blocks until its context ends.
type scopedRun struct {
	done   chan error
	scoped chan bool
}

func startScopedStream(t *testing.T, g *StreamGate, ctx context.Context, clusterID string, refusal func() error) *scopedRun {
	t.Helper()
	interceptor := StreamGateStreamInterceptor(g, refuseNobody, func() bool { return false }, func(string) bool { return true }, nil)
	run := &scopedRun{done: make(chan error, 1), scoped: make(chan bool, 1)}
	handler := func(_ interface{}, stream grpc.ServerStream) error {
		ok := false
		if clusterID != "" {
			ok = ScopeStreamCluster(stream.Context(), clusterID, refusal)
		}
		run.scoped <- ok
		<-stream.Context().Done()
		return status.Error(codes.Canceled, "client disconnected")
	}
	go func() {
		run.done <- interceptor(nil, &fakeServerStream{ctx: ctx}, &grpc.StreamServerInfo{FullMethod: gatedMethod}, handler)
	}()
	select {
	case <-run.scoped:
	case <-time.After(2 * time.Second):
		t.Fatal("handler never started")
	}
	return run
}

func (r *scopedRun) wait(t *testing.T) error {
	t.Helper()
	select {
	case err := <-r.done:
		return err
	case <-time.After(2 * time.Second):
		t.Fatal("stream did not end")
		return nil
	}
}

func (r *scopedRun) running() bool {
	select {
	case err := <-r.done:
		r.done <- err
		return false
	case <-time.After(20 * time.Millisecond):
		return true
	}
}

func identityCtx(user string, groups ...string) context.Context {
	return ContextWithIdentity(context.Background(), user, groups)
}

func notFoundRefusal(cluster string) func() error {
	return func() error {
		return status.Errorf(codes.NotFound, "context %q not found: cluster context not found", cluster)
	}
}

func TestCancelWhere_ClosesOnlyMatchingClusterAndIdentityWithRefusal(t *testing.T) {
	g := NewStreamGate()
	aliceProd := startScopedStream(t, g, identityCtx("alice@example.com", "dev"), "prod", notFoundRefusal("prod"))
	aliceStaging := startScopedStream(t, g, identityCtx("alice@example.com", "dev"), "staging", notFoundRefusal("staging"))
	bobProd := startScopedStream(t, g, identityCtx("bob@example.com", "ops"), "prod", notFoundRefusal("prod"))

	n := g.CancelWhere(func(s StreamScope) bool {
		return s.ClusterID == "prod" && len(s.Groups) == 1 && s.Groups[0] == "dev"
	})
	if n != 1 {
		t.Fatalf("CancelWhere closed %d streams, want 1", n)
	}
	err := aliceProd.wait(t)
	if status.Code(err) != codes.NotFound || status.Convert(err).Message() != `context "prod" not found: cluster context not found` {
		t.Fatalf("closed stream status = %v, want the handler's NotFound refusal", err)
	}
	if !aliceStaging.running() || !bobProd.running() {
		t.Fatal("streams of another cluster or identity must stay open")
	}
	if g.CancelWhere(func(StreamScope) bool { return false }) != 0 {
		t.Fatal("a predicate that matches nothing closes nothing")
	}
	g.CancelAll()
	// CancelAll keeps its old semantics: the handler's own status, no refusal.
	if err := aliceStaging.wait(t); status.Code(err) != codes.Canceled {
		t.Fatalf("CancelAll status = %v, want the handler's Canceled", err)
	}
	_ = bobProd.wait(t)
}

func TestCancelWhere_NeverMatchesUnscopedOrIdentityLessStreams(t *testing.T) {
	g := NewStreamGate()
	unscoped := startScopedStream(t, g, identityCtx("alice@example.com", "dev"), "", nil)
	system := startScopedStream(t, g, context.Background(), "prod", notFoundRefusal("prod"))

	if n := g.CancelWhere(func(StreamScope) bool { return true }); n != 0 {
		t.Fatalf("CancelWhere closed %d streams, want 0", n)
	}
	if !unscoped.running() || !system.running() {
		t.Fatal("unscoped and identity-less streams must stay open")
	}
	g.CancelAll()
	_ = unscoped.wait(t)
	_ = system.wait(t)
}

func TestCancelWhere_ScopeCarriesIdentityAndAdmin(t *testing.T) {
	g := NewStreamGate()
	g.SetAdminResolver(func(ctx context.Context) bool {
		for _, group := range GroupsFromContext(ctx) {
			if group == "admins" {
				return true
			}
		}
		return false
	})
	admin := startScopedStream(t, g, identityCtx("root@example.com", "admins"), "prod", notFoundRefusal("prod"))
	user := startScopedStream(t, g, identityCtx("alice@example.com", "dev"), "prod", notFoundRefusal("prod"))

	var mu sync.Mutex
	seen := map[string]StreamScope{}
	n := g.CancelWhere(func(s StreamScope) bool {
		mu.Lock()
		seen[s.User] = s
		mu.Unlock()
		return !s.Admin
	})
	if n != 1 {
		t.Fatalf("CancelWhere closed %d streams, want 1 (non-admin only)", n)
	}
	if !seen["root@example.com"].Admin || seen["alice@example.com"].Admin {
		t.Fatalf("admin flags = %+v", seen)
	}
	if s := seen["alice@example.com"]; s.ClusterID != "prod" || len(s.Groups) != 1 || s.Groups[0] != "dev" {
		t.Fatalf("scope = %+v", s)
	}
	if status.Code(user.wait(t)) != codes.NotFound {
		t.Fatal("non-admin stream must end NotFound")
	}
	if !admin.running() {
		t.Fatal("the admin's stream must stay open")
	}
	g.CancelAll()
	_ = admin.wait(t)
}

func TestCancelWhere_WithoutAdminResolverNobodyIsAdmin(t *testing.T) {
	g := NewStreamGate()
	run := startScopedStream(t, g, identityCtx("root@example.com", "admins"), "prod", nil)
	var admin bool
	g.CancelWhere(func(s StreamScope) bool { admin = s.Admin; return true })
	if admin {
		t.Fatal("without a resolver no stream may be scoped as admin")
	}
	// A nil refusal still ends the stream as not found, never as Canceled.
	if err := run.wait(t); status.Code(err) != codes.NotFound {
		t.Fatalf("nil refusal status = %v, want NotFound", err)
	}
}

func TestCancelWhere_ClosesOnceAndRescopeFollowsTheLastCluster(t *testing.T) {
	g := NewStreamGate()
	interceptor := StreamGateStreamInterceptor(g, refuseNobody, func() bool { return false }, func(string) bool { return true }, nil)
	ready := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- interceptor(nil, &fakeServerStream{ctx: identityCtx("alice@example.com", "dev")}, &grpc.StreamServerInfo{FullMethod: gatedMethod},
			func(_ interface{}, stream grpc.ServerStream) error {
				ScopeStreamCluster(stream.Context(), "prod", notFoundRefusal("prod"))
				ScopeStreamCluster(stream.Context(), "staging", notFoundRefusal("staging"))
				close(ready)
				<-stream.Context().Done()
				return nil // a handler that treats cancellation as a clean end
			})
	}()
	<-ready
	if n := g.CancelWhere(func(s StreamScope) bool { return s.ClusterID == "prod" }); n != 0 {
		t.Fatalf("re-scoped stream matched its old cluster: %d", n)
	}
	match := func(s StreamScope) bool { return s.ClusterID == "staging" }
	if n := g.CancelWhere(match); n != 1 {
		t.Fatalf("CancelWhere = %d, want 1", n)
	}
	if n := g.CancelWhere(match); n != 0 {
		t.Fatalf("an already closed stream was closed again: %d", n)
	}
	select {
	case err := <-done:
		if status.Convert(err).Message() != `context "staging" not found: cluster context not found` {
			t.Fatalf("status = %v: the refusal must replace the handler's nil", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("stream did not end")
	}
	if !eventually(t, func() bool { return g.count() == 0 }) {
		t.Fatal("entry leaked")
	}
}

func TestScopeStreamCluster_NothingToScope(t *testing.T) {
	if ScopeStreamCluster(identityCtx("alice@example.com"), "prod", nil) {
		t.Error("a context the gate never saw cannot be scoped")
	}
	// Nil gate: the interceptor passes the context through untouched.
	interceptor := StreamGateStreamInterceptor(nil, nil, nil, nil, nil)
	err := interceptor(nil, &fakeServerStream{ctx: identityCtx("alice@example.com")}, &grpc.StreamServerInfo{FullMethod: gatedMethod},
		func(_ interface{}, stream grpc.ServerStream) error {
			if ScopeStreamCluster(stream.Context(), "prod", nil) {
				return errors.New("scoped without a gate")
			}
			return nil
		})
	if err != nil {
		t.Error(err)
	}
	g := NewStreamGate()
	run := startScopedStream(t, g, identityCtx("alice@example.com"), "", nil)
	g.CancelAll()
	_ = run.wait(t)

	var nilGate *StreamGate
	nilGate.SetAdminResolver(func(context.Context) bool { return true })
	if nilGate.CancelWhere(func(StreamScope) bool { return true }) != 0 || g.CancelWhere(nil) != 0 {
		t.Error("nil gate / nil predicate must close nothing")
	}
}
