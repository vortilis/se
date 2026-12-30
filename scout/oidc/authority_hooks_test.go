// authority_hooks_test.go verifies what the port-forward authority's observers
// hear: blocks and freed seats as the hub notifies them, a revoked token before
// the local teardown, and nothing when a session merely ages out.
package oidc

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"vortilis.com/vorpilot/internal/enterprise/oidcconfig"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

func TestSessionRegistry_BlocksAndFreedSeatsReachTheirObservers(t *testing.T) {
	registry := NewSessionRegistry(oidcconfig.Default(), nil, nil)
	t.Cleanup(registry.Stop)
	var heard []string
	registry.OnBlockChange(func(owner string, blocked bool) { heard = append(heard, fmt.Sprint(owner, " ", blocked)) })
	registry.OnSeatRelease(func(owner string) { heard = append(heard, owner+" freed") })
	registry.OnOwnerRevoke(func(owner string) { t.Errorf("%s: a block or a freed seat is not a revoked token", owner) })
	registry.NotifyBlockChange(" Alice@Example.com ", true)
	registry.NotifyBlockChange("alice@example.com", false)
	registry.NotifySeatRelease(" Bob@Example.com")
	if want := []string{"alice@example.com true", "alice@example.com false", "bob@example.com freed"}; !slices.Equal(heard, want) {
		t.Fatalf("heard %v, want %v", heard, want)
	}
	var none *SessionRegistry
	none.NotifyBlockChange("alice@example.com", true)
	none.NotifySeatRelease("alice@example.com")
	none.OnSeatRelease(func(string) {})
}

func TestSessionRegistry_InactiveTokenNotifiesRevokeBeforeCancellation(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"active":false}`))
	}))
	t.Cleanup(server.Close)
	log, err := logpkg.New(&logpkg.Config{Level: logpkg.LevelWarn, Format: "text", Output: "stdout", Component: "test"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	cfg := oidcconfig.Default()
	cfg.IntrospectionTimeout = time.Second
	registry := NewSessionRegistry(cfg, NewIntrospectionClient(server.URL, time.Second, log), log)
	t.Cleanup(registry.Stop)
	var cancelled atomic.Bool
	gate := NewStreamGate()
	registry.SetStreamGate(gate)
	gate.add(func() { cancelled.Store(true) }, StreamIdentity{User: "Alice@Example.com"})
	ctx := ContextWithIdentity(context.Background(), "Alice@Example.com", nil)
	ctx = withAccessToken(ctx, "inactive")
	var observed string
	registry.OnOwnerRevoke(func(owner string) {
		if cancelled.Load() {
			t.Fatal("authority revocation callback ran after local cancellation")
		}
		observed = owner
	})
	if !registry.CheckAndCancel(ctx) {
		t.Fatal("inactive token was not revoked")
	}
	if observed != "alice@example.com" || !cancelled.Load() {
		t.Fatalf("observed=%q cancelled=%v", observed, cancelled.Load())
	}
}

func TestSessionRegistry_TTLExpiryDoesNotPublishRevoke(t *testing.T) {
	cfg := oidcconfig.Default()
	registry := NewSessionRegistry(cfg, nil, nil)
	t.Cleanup(registry.Stop)
	signedIn(t, registry, 2*cfg.SessionTTL, "alice@example.com")
	var revokes atomic.Int32
	registry.OnOwnerRevoke(func(string) { revokes.Add(1) })
	registry.cleanupExpired()
	if revokes.Load() != 0 {
		t.Fatalf("ordinary TTL expiry published %d revocations", revokes.Load())
	}
}
