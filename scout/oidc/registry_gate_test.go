// registry_gate_test.go covers the SessionRegistry↔StreamGate integration:
// CheckAndCancel additionally tears down the user's in-flight streams via the
// gate, on top of the existing seat-freeing behavior. Nil-safe when no gate is
// wired. What a user kept out by an administrator loses is hub/access_test.go.
package oidc

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestCheckAndCancel_CancelsViaGate(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"active": false}`)) // token revoked
	}))
	defer srv.Close()

	cfg := testRegistryConfig()
	cfg.IntrospectionURL = srv.URL
	client := NewIntrospectionClient(srv.URL, 2*time.Second, testRegistryLogger())
	r := NewSessionRegistry(cfg, client, testRegistryLogger())
	defer r.Stop()

	gate := NewStreamGate()
	r.SetStreamGate(gate)
	var gateCancelled atomic.Bool
	gate.Add(func() { gateCancelled.Store(true) }, "alice@example.com")

	checkCtx := withUser(context.Background(), "alice@example.com")
	checkCtx = withAccessToken(checkCtx, "revoked-token")
	if !r.CheckAndCancel(checkCtx) {
		t.Fatal("CheckAndCancel should return true for inactive token")
	}
	if !gateCancelled.Load() {
		t.Error("CheckAndCancel should cancel the user's gate stream on revoke")
	}
}

func TestSetStreamGate_NilSafe(t *testing.T) {
	var nilReg *SessionRegistry
	nilReg.SetStreamGate(NewStreamGate()) // nil receiver: must not panic
}
