// session_test.go tests HandleGetSession: identity extraction, admin check, introspection,
// and seat enforcement.
package oidc

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sort"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"vortilis.com/vorpilot/internal/enterprise/oidcconfig"
)

func testSessionConfig(adminGroups ...string) *oidcconfig.Config {
	return oidcconfig.ForAdminGroups(adminGroups...)
}

// Without the guard's settings there is no session: Internal, never all-admin
// (whatever the seat limit).
func TestHandleGetSession_NilConfig_FailsClosed(t *testing.T) {
	for _, seats := range []int{0, 10} {
		resp, err := HandleGetSession(context.Background(), nil, nil, seats)
		if status.Code(err) != codes.Internal || resp != nil {
			t.Fatalf("seats %d: HandleGetSession(nil cfg) = %v, %v; want nil, Internal", seats, resp, err)
		}
	}
}

func TestHandleGetSession_WithUser_NotAdmin(t *testing.T) {
	cfg := testSessionConfig("cluster-admins", "admins")
	ctx := withUser(context.Background(), "alice@example.com")
	ctx = withGroups(ctx, []string{"developers", "viewers"})

	resp, err := HandleGetSession(ctx, cfg, nil, 0)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.User != "alice@example.com" {
		t.Errorf("expected user alice@example.com, got %q", resp.User)
	}
	if resp.IsAdmin {
		t.Error("user should not be admin")
	}
	if len(resp.Groups) != 2 {
		t.Errorf("expected 2 groups, got %d", len(resp.Groups))
	}
	if resp.GroupsHash == "" {
		t.Error("groups_hash should be populated")
	}
}

// The session says when the groups came from the user's
// UserGroups object, for the user menu's note.
func TestHandleGetSession_SaysWhetherTheGroupsComeFromAnObject(t *testing.T) {
	cfg := testSessionConfig("admins")
	ctx := withGroups(withUser(context.Background(), "alice@example.com"), []string{"sre"})
	resp, err := HandleGetSession(ctx, cfg, nil, 0)
	if err != nil || resp.GroupsFromObject {
		t.Fatalf("the token's groups: %+v, %v", resp, err)
	}
	if resp, err = HandleGetSession(withGroupsFromObject(ctx), cfg, nil, 0); err != nil || !resp.GroupsFromObject {
		t.Fatalf("an object's groups: %+v, %v", resp, err)
	}
}

func TestHandleGetSession_WithUser_IsAdmin(t *testing.T) {
	cfg := testSessionConfig("cluster-admins", "admins", "admin")
	ctx := withUser(context.Background(), "bob@example.com")
	ctx = withGroups(ctx, []string{"developers", "admins"})

	resp, err := HandleGetSession(ctx, cfg, nil, 0)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !resp.IsAdmin {
		t.Error("user with 'admins' group should be admin")
	}
}

func TestHandleGetSession_AdminGroupsCaseSensitive(t *testing.T) {
	cfg := testSessionConfig("admin")
	ctx := withUser(context.Background(), "carol@example.com")
	ctx = withGroups(ctx, []string{"Admin"})

	resp, err := HandleGetSession(ctx, cfg, nil, 0)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.IsAdmin {
		t.Error("admin check should be case-sensitive: 'Admin' != 'admin'")
	}
}

func TestHandleGetSession_GroupsHash_Populated(t *testing.T) {
	cfg := testSessionConfig("admins")
	groups := []string{"developers", "users"}
	ctx := withUser(context.Background(), "dave@example.com")
	ctx = withGroups(ctx, groups)

	resp, err := HandleGetSession(ctx, cfg, nil, 0)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// The value clients compare and kubectl grants record: pinned, not recomputed.
	const expected = "b967630249757db2e9aef69b04a087157391c1a7dcf61530fb65049185f4862f"
	if resp.GroupsHash != expected {
		t.Errorf("groups_hash mismatch: got %q, want %q", resp.GroupsHash, expected)
	}
}

func TestHandleGetSession_NoGroupsInContext(t *testing.T) {
	cfg := testSessionConfig("admins")
	ctx := withUser(context.Background(), "eve@example.com")

	resp, err := HandleGetSession(ctx, cfg, nil, 0)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.IsAdmin {
		t.Error("user with no groups should not be admin")
	}
	const expected = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" // sha256 of ""
	if resp.GroupsHash != expected {
		t.Errorf("groups_hash for no groups should be hash of empty input: got %q, want %q", resp.GroupsHash, expected)
	}
}

func TestHandleGetSession_IntrospectionInactive_Unauthenticated(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"active": false}`))
	}))
	defer srv.Close()

	cfg := testSessionConfig("admins")
	cfg.IntrospectionURL = srv.URL
	cfg.IntrospectionTimeout = 2 * time.Second
	client := NewIntrospectionClient(srv.URL, 2*time.Second, testRegistryLogger())
	registry := NewSessionRegistry(cfg, client, testRegistryLogger())
	defer registry.Stop()

	signedIn(t, registry, 0, "banned@example.com")

	reqCtx := withUser(context.Background(), "banned@example.com")
	reqCtx = withAccessToken(reqCtx, "revoked-token")
	_, err := HandleGetSession(reqCtx, cfg, registry, 0)
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("an inactive token: %v, want Unauthenticated", err)
	}
	if registry.Len() != 0 {
		t.Errorf("the session stayed: Len()=%d", registry.Len())
	}
}

func TestHandleGetSession_IntrospectionActive_OK(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"active": true}`))
	}))
	defer srv.Close()

	cfg := testSessionConfig("admins")
	cfg.IntrospectionURL = srv.URL
	cfg.IntrospectionTimeout = 2 * time.Second
	client := NewIntrospectionClient(srv.URL, 2*time.Second, testRegistryLogger())
	registry := NewSessionRegistry(cfg, client, testRegistryLogger())
	defer registry.Stop()

	ctx := withUser(context.Background(), "alice@example.com")
	ctx = withAccessToken(ctx, "valid-token")
	ctx = withGroups(ctx, []string{"developers"})

	resp, err := HandleGetSession(ctx, cfg, registry, 0)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.User != "alice@example.com" {
		t.Errorf("expected user alice@example.com, got %q", resp.User)
	}
}

func TestHandleGetSession_IntrospectionError_FailOpen(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	cfg := testSessionConfig("admins")
	cfg.IntrospectionURL = srv.URL
	cfg.IntrospectionTimeout = 2 * time.Second
	client := NewIntrospectionClient(srv.URL, 2*time.Second, testRegistryLogger())
	registry := NewSessionRegistry(cfg, client, testRegistryLogger())
	defer registry.Stop()

	ctx := withUser(context.Background(), "alice@example.com")
	ctx = withAccessToken(ctx, "some-token")

	resp, err := HandleGetSession(ctx, cfg, registry, 0)
	if err != nil {
		t.Fatalf("expected fail-open (no error), got: %v", err)
	}
	if resp.User != "alice@example.com" {
		t.Errorf("expected user alice@example.com, got %q", resp.User)
	}
}

// --- Seat enforcement tests ---

func TestGetSession_SeatEnforcement_KnownUser(t *testing.T) {
	cfg := testSessionConfig("admins")
	r := NewSessionRegistry(cfg, nil, testRegistryLogger())
	defer r.Stop()

	aliceCtx := withUser(context.Background(), "alice@example.com")
	signedIn(t, r, 0, "alice@example.com")

	// Known user should always pass, even at seat limit
	resp, err := HandleGetSession(aliceCtx, cfg, r, 1)
	if err != nil {
		t.Fatalf("known user should not be rejected: %v", err)
	}
	if resp.User != "alice@example.com" {
		t.Errorf("expected user alice@example.com, got %q", resp.User)
	}
}

func TestGetSession_SeatEnforcement_NewUserBelowLimit(t *testing.T) {
	cfg := testSessionConfig("admins")
	r := NewSessionRegistry(cfg, nil, testRegistryLogger())
	defer r.Stop()

	signedIn(t, r, 0, "alice@example.com")

	// Bob is new user, limit is 20 -- should pass and take a seat.
	bobCtx := withUser(context.Background(), "bob@example.com")
	resp, err := HandleGetSession(bobCtx, cfg, r, 20)
	if err != nil {
		t.Fatalf("new user below limit should not be rejected: %v", err)
	}
	if resp.CurrentSeats != 2 {
		t.Errorf("current_seats = %d, want 2 (alice + bob)", resp.CurrentSeats)
	}
	if resp.MaxSeats != 20 {
		t.Errorf("max_seats = %d, want 20", resp.MaxSeats)
	}
}

func TestGetSession_SeatEnforcement_NewUserAtLimit(t *testing.T) {
	cfg := testSessionConfig("admins")
	r := NewSessionRegistry(cfg, nil, testRegistryLogger())
	defer r.Stop()

	signedIn(t, r, 0, "alice@example.com")

	// Bob is new user, limit is 1 -- should be rejected
	bobCtx := withUser(context.Background(), "bob@example.com")
	_, err := HandleGetSession(bobCtx, cfg, r, 1)
	if err == nil {
		t.Fatal("new user at seat limit should be rejected")
	}
	st, ok := status.FromError(err)
	if !ok || st.Code() != codes.ResourceExhausted {
		t.Errorf("expected ResourceExhausted, got %v", err)
	}
}

func TestGetSession_SeatEnforcement_Unlimited(t *testing.T) {
	cfg := testSessionConfig("admins")
	r := NewSessionRegistry(cfg, nil, testRegistryLogger())
	defer r.Stop()

	// maxSeats = 0 means unlimited
	ctx := withUser(context.Background(), "alice@example.com")
	resp, err := HandleGetSession(ctx, cfg, r, 0)
	if err != nil {
		t.Fatalf("unlimited mode should not reject: %v", err)
	}
	if resp.MaxSeats != 0 {
		t.Errorf("max_seats = %d, want 0 (unlimited)", resp.MaxSeats)
	}
}

func TestGetSession_SeatEnforcement_NilRegistry(t *testing.T) {
	cfg := testSessionConfig("admins")
	ctx := withUser(context.Background(), "alice@example.com")
	resp, err := HandleGetSession(ctx, cfg, nil, 10)
	if err != nil {
		t.Fatalf("nil registry should not enforce seats: %v", err)
	}
	if resp.CurrentSeats != 0 {
		t.Errorf("current_seats = %d, want 0 (nil registry)", resp.CurrentSeats)
	}
}

func TestGetSession_ActiveUsers_AdminOnly(t *testing.T) {
	cfg := testSessionConfig("admins")
	r := NewSessionRegistry(cfg, nil, testRegistryLogger())
	defer r.Stop()

	signedIn(t, r, 0, "alice@example.com")

	// Non-admin user should NOT see active_users
	bobCtx := withUser(context.Background(), "bob@example.com")
	bobCtx = withGroups(bobCtx, []string{"developers"})
	resp, err := HandleGetSession(bobCtx, cfg, r, 0)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(resp.ActiveUsers) != 0 {
		t.Errorf("non-admin should not see active_users, got %v", resp.ActiveUsers)
	}

	// Admin user SHOULD see active_users: alice, bob (the call above) and themselves.
	adminCtx := withUser(context.Background(), "admin@example.com")
	adminCtx = withGroups(adminCtx, []string{"admins"})
	resp2, err := HandleGetSession(adminCtx, cfg, r, 0)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	sort.Strings(resp2.ActiveUsers)
	if len(resp2.ActiveUsers) != 3 {
		t.Errorf("admin should see 3 active_users, got %v", resp2.ActiveUsers)
	}
}

// --- Blocked users ---

func TestGetSession_BlockedUser_PermissionDenied(t *testing.T) {
	cfg := testSessionConfig("admins")
	r, access := NewSessionRegistry(cfg, nil, testRegistryLogger()), newFakeAccess()
	defer r.Stop()
	r.SetAccessSource(access)
	access.block("alice@example.com")

	ctx := withUser(context.Background(), "alice@example.com")
	_, err := HandleGetSession(ctx, cfg, r, 0)
	if err == nil {
		t.Fatal("expected PermissionDenied for blocked user")
	}
	st, ok := status.FromError(err)
	if !ok || st.Code() != codes.PermissionDenied {
		t.Errorf("expected PermissionDenied, got %v", err)
	}
	if st.Message() != "blocked by admin" {
		t.Errorf("expected message 'blocked by admin', got %q", st.Message())
	}
}

func TestGetSession_WithoutAPolicyNobodyIsBlocked(t *testing.T) {
	cfg := testSessionConfig("admins")
	r := NewSessionRegistry(cfg, nil, testRegistryLogger())
	defer r.Stop()

	ctx := withUser(context.Background(), "alice@example.com")
	resp, err := HandleGetSession(ctx, cfg, r, 0)
	if err != nil {
		t.Fatalf("a registry without a policy should not block: %v", err)
	}
	if resp.User != "alice@example.com" {
		t.Errorf("expected user alice@example.com, got %q", resp.User)
	}
}

func TestGetSession_BlockedUser_NilRegistry(t *testing.T) {
	cfg := testSessionConfig("admins")
	ctx := withUser(context.Background(), "alice@example.com")
	resp, err := HandleGetSession(ctx, cfg, nil, 0) // nil registry
	if err != nil {
		t.Fatalf("nil registry should not block: %v", err)
	}
	if resp.User != "alice@example.com" {
		t.Errorf("expected user alice@example.com, got %q", resp.User)
	}
}

func TestGetSession_BlockedBeforeSeatCheck(t *testing.T) {
	cfg := testSessionConfig("admins")
	r, access := NewSessionRegistry(cfg, nil, testRegistryLogger()), newFakeAccess()
	defer r.Stop()
	r.SetAccessSource(access)

	// Block user -- should be rejected even if seats are available
	access.block("alice@example.com")

	ctx := withUser(context.Background(), "alice@example.com")
	_, err := HandleGetSession(ctx, cfg, r, 100) // plenty of seats
	if err == nil {
		t.Fatal("blocked user should be rejected even with available seats")
	}
	st, ok := status.FromError(err)
	if !ok || st.Code() != codes.PermissionDenied {
		t.Errorf("expected PermissionDenied (not ResourceExhausted), got %v", err)
	}
}

func TestGetSession_NotBlockedUser_NormalFlow(t *testing.T) {
	cfg := testSessionConfig("admins")
	r, access := NewSessionRegistry(cfg, nil, testRegistryLogger()), newFakeAccess()
	defer r.Stop()
	r.SetAccessSource(access)

	// Block bob, but alice is not blocked
	access.block("bob@example.com")

	ctx := withUser(context.Background(), "alice@example.com")
	resp, err := HandleGetSession(ctx, cfg, r, 0)
	if err != nil {
		t.Fatalf("non-blocked user should pass: %v", err)
	}
	if resp.User != "alice@example.com" {
		t.Errorf("expected user alice@example.com, got %q", resp.User)
	}
}

func TestGetSession_SeatFields_InResponse(t *testing.T) {
	cfg := testSessionConfig("admins")
	r := NewSessionRegistry(cfg, nil, testRegistryLogger())
	defer r.Stop()

	signedIn(t, r, 0, "alice@example.com", "bob@example.com")

	// Query as alice (known user, admin)
	queryCtx := withUser(context.Background(), "alice@example.com")
	queryCtx = withGroups(queryCtx, []string{"admins"})
	resp, err := HandleGetSession(queryCtx, cfg, r, 10)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.CurrentSeats != 2 {
		t.Errorf("current_seats = %d, want 2", resp.CurrentSeats)
	}
	if resp.MaxSeats != 10 {
		t.Errorf("max_seats = %d, want 10", resp.MaxSeats)
	}
	if len(resp.ActiveUsers) != 2 {
		t.Errorf("active_users count = %d, want 2", len(resp.ActiveUsers))
	}
}
