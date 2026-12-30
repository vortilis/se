// registry_test.go tests who counts as signed in, and what the identity
// provider's answer about a token does to a session. The seat rule itself is
// seats_test.go.
package oidc

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"vortilis.com/vorpilot/internal/enterprise/oidcconfig"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

func testRegistryConfig() *oidcconfig.Config {
	cfg := oidcconfig.Default()
	cfg.IntrospectionURL = "http://localhost/introspect" // non-empty to enable
	cfg.IntrospectionTimeout = 2 * time.Second
	return cfg
}

func testRegistryLogger() *logpkg.Logger {
	log, _ := logpkg.New(&logpkg.Config{
		Level:  logpkg.LevelDebug,
		Format: "text",
		Output: "stdout",
	})
	return log
}

// signedIn puts users into the registry as GetSession does, last seen ago.
func signedIn(t *testing.T, r *SessionRegistry, ago time.Duration, users ...string) {
	t.Helper()
	for _, user := range users {
		if _, _, err := r.TouchOrRegisterWithSeatLimit(user, r.oidcCfg.SessionTTL, 0); err != nil {
			t.Fatal(err)
		}
		r.mu.Lock()
		r.sessions[normalizeUser(user)] = time.Now().Add(-ago)
		r.mu.Unlock()
	}
}

func TestSessionRegistryNilReceiver(t *testing.T) {
	var r *SessionRegistry
	if r.Len() != 0 || r.CountDistinctUsers(time.Minute) != 0 || r.ListActiveUsers(time.Minute) != nil {
		t.Error("a nil registry counts somebody")
	}
	if r.CheckAndCancel(context.Background()) {
		t.Error("CheckAndCancel on a nil registry should return false")
	}
	if known, occupants, err := r.TouchOrRegisterWithSeatLimit("alice@example.com", time.Minute, 1); known || occupants != 0 || err != nil {
		t.Errorf("a sign-in on a nil registry: %v, %d, %v", known, occupants, err)
	}
	r.SetStreamGate(NewStreamGate())
	r.Stop() // should not panic
}

func TestNewSessionRegistryNilConfig(t *testing.T) {
	if NewSessionRegistry(nil, nil, testRegistryLogger()) != nil {
		t.Fatal("expected nil registry for nil config")
	}
}

// Only an answer "inactive" ends the session and the user's streams, and only
// theirs. No answer, no token and no introspection leave everything as it is.
func TestCheckAndCancel(t *testing.T) {
	for name, tc := range map[string]struct {
		status  int
		body    string
		token   string
		without bool // introspection is not configured
		asked   int
		ended   bool
	}{
		"inactive":                {status: http.StatusOK, body: `{"active": false}`, token: "revoked", asked: 1, ended: true},
		"active":                  {status: http.StatusOK, body: `{"active": true}`, token: "valid", asked: 1},
		"the provider is down":    {status: http.StatusInternalServerError, token: "some", asked: 1},
		"a request without token": {status: http.StatusOK, body: `{"active": false}`},
		"no introspection":        {status: http.StatusOK, body: `{"active": false}`, token: "some", without: true},
	} {
		t.Run(name, func(t *testing.T) {
			asked := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				asked++
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			cfg := testRegistryConfig()
			cfg.IntrospectionURL = srv.URL
			client := NewIntrospectionClient(srv.URL, 2*time.Second, testRegistryLogger())
			if tc.without {
				client = nil
			}
			r, gate := NewSessionRegistry(cfg, client, testRegistryLogger()), NewStreamGate()
			defer r.Stop()
			r.SetStreamGate(gate)
			signedIn(t, r, 0, "alice@example.com", "bob@example.com")
			alices, cancelAlices := context.WithCancel(context.Background())
			bobs, cancelBobs := context.WithCancel(context.Background())
			defer cancelAlices()
			defer cancelBobs()
			gate.add(cancelAlices, StreamIdentity{User: "Alice@example.com"})
			gate.add(cancelBobs, StreamIdentity{User: "bob@example.com"})

			ctx := withUser(context.Background(), "ALICE@example.com")
			if tc.token != "" {
				ctx = withAccessToken(ctx, tc.token)
			}
			if got := r.CheckAndCancel(ctx); got != tc.ended {
				t.Errorf("CheckAndCancel = %v, want %v", got, tc.ended)
			}
			want := []string{"alice@example.com", "bob@example.com"}
			if tc.ended {
				want = want[1:]
			}
			if got := r.ListActiveUsers(cfg.SessionTTL); !slices.Equal(got, want) {
				t.Errorf("signed in: %v, want %v", got, want)
			}
			if (alices.Err() != nil) != tc.ended || bobs.Err() != nil {
				t.Errorf("alice's stream: %v, bob's: %v", alices.Err(), bobs.Err())
			}
			if asked != tc.asked {
				t.Errorf("the provider was asked %d times, want %d", asked, tc.asked)
			}
		})
	}
}

func TestSessions_CountUntilTheTTL(t *testing.T) {
	cfg := testRegistryConfig()
	cfg.SessionTTL = time.Minute
	r := NewSessionRegistry(cfg, nil, testRegistryLogger())
	defer r.Stop()
	signedIn(t, r, 0, "charlie@example.com", "Bob@Example.com ", "bob@example.com")
	signedIn(t, r, 2*time.Minute, "alice@example.com")

	want := []string{"bob@example.com", "charlie@example.com"}
	if got := r.ListActiveUsers(time.Minute); !slices.Equal(got, want) {
		t.Errorf("ListActiveUsers = %v, want %v", got, want)
	}
	if got := r.CountDistinctUsers(time.Minute); got != 2 {
		t.Errorf("CountDistinctUsers = %d, want 2", got)
	}
	if r.Len() != 3 {
		t.Errorf("Len before the cleanup = %d, want 3", r.Len())
	}
	r.cleanupExpired()
	if r.Len() != 2 {
		t.Errorf("Len after the cleanup = %d, want 2", r.Len())
	}
}

func TestTouchOrRegisterWithSeatLimit_KeepsTheSessionAlive(t *testing.T) {
	r := NewSessionRegistry(testRegistryConfig(), nil, testRegistryLogger())
	defer r.Stop()
	ttl := r.oidcCfg.SessionTTL
	signedIn(t, r, ttl/2, "alice@example.com")
	known, occupants, err := r.TouchOrRegisterWithSeatLimit(" Alice@Example.com", ttl, 1)
	if !known || occupants != 1 || err != nil {
		t.Fatalf("a running session: known = %v, occupants = %d, %v", known, occupants, err)
	}
	r.mu.RLock()
	seen := r.sessions["alice@example.com"]
	r.mu.RUnlock()
	if time.Since(seen) > ttl/4 {
		t.Errorf("last seen %s ago, want just now", time.Since(seen))
	}
	// One that ran out is a new sign-in, by the seat rule.
	signedIn(t, r, 2*ttl, "alice@example.com")
	if known, _, err := r.TouchOrRegisterWithSeatLimit("alice@example.com", ttl, 1); known || err != nil {
		t.Errorf("a session that ran out: known = %v, %v", known, err)
	}
}

func TestRegistryStop(t *testing.T) {
	r := NewSessionRegistry(testRegistryConfig(), nil, testRegistryLogger())
	r.Stop()
	select {
	case <-r.stopCleanup:
	default:
		t.Error("stopCleanup channel should be closed after Stop()")
	}
	r.Stop() // twice should not panic
}
