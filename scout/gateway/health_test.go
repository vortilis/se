// health_test.go verifies the gateway's probes and start checks: liveness from
// the start, readiness only once the checks passed, the reason while not, and
// a wait that ends on SIGTERM.
package gateway

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/enterprise/agentconfig"
	"vortilis.com/vorpilot/internal/enterprise/agenttunnel/agenttunneltest"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

func testHealthLogger(t *testing.T) *logpkg.Logger {
	t.Helper()
	logger, err := logpkg.New(&logpkg.Config{Level: logpkg.LevelError, Format: "json", Output: "stdout"})
	if err != nil {
		t.Fatal(err)
	}
	return logger
}

func probe(t *testing.T, handler http.Handler, path string) (int, string) {
	t.Helper()
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, path, nil))
	body, _ := io.ReadAll(recorder.Result().Body)
	return recorder.Code, string(body)
}

func TestHealthHandler_LiveFromStartReadyOnlyWhenSet(t *testing.T) {
	state := newReadiness()
	handler := healthHandler(state)
	if code, _ := probe(t, handler, "/healthz"); code != http.StatusOK {
		t.Fatalf("/healthz while starting = %d", code)
	}
	if code, _ := probe(t, handler, "/readyz"); code != http.StatusServiceUnavailable {
		t.Fatalf("/readyz while starting = %d", code)
	}
	state.setNotReady("registry namespace: belongs to another hub")
	if code, body := probe(t, handler, "/readyz"); code != http.StatusServiceUnavailable || !strings.Contains(body, "another hub") {
		t.Fatalf("/readyz not ready = %d %q", code, body)
	}
	state.setReady()
	if code, _ := probe(t, handler, "/readyz"); code != http.StatusOK {
		t.Fatalf("/readyz ready = %d", code)
	}
	state.setNotReady("stopping")
	if code, _ := probe(t, handler, "/readyz"); code != http.StatusServiceUnavailable {
		t.Fatalf("/readyz stopping = %d", code)
	}
	if code, _ := probe(t, handler, "/healthz"); code != http.StatusOK {
		t.Fatalf("/healthz stopping = %d", code)
	}
}

func TestWaitForStartChecks_RetriesUntilAllPass(t *testing.T) {
	state := newReadiness()
	calls := 0
	checks := []startCheck{
		{name: "first", check: func(context.Context) error { return nil }},
		{name: "second", check: func(context.Context) error {
			calls++
			if calls < 3 {
				return errors.New("not yet")
			}
			return nil
		}},
	}
	if err := waitForStartChecks(context.Background(), checks, state, time.Millisecond, testHealthLogger(t)); err != nil {
		t.Fatalf("wait: %v", err)
	}
	if calls != 3 {
		t.Fatalf("second check ran %d times", calls)
	}
	// Passing the checks alone does not make the replica ready: the
	// listeners come first.
	if ready, _ := state.state(); ready {
		t.Fatal("ready before the listeners opened")
	}
}

func TestWaitForStartChecks_RecordsReasonAndStopsOnSignal(t *testing.T) {
	state := newReadiness()
	ctx, cancel := context.WithCancel(context.Background())
	checks := []startCheck{{name: "registry namespace", check: func(context.Context) error {
		return errors.New("belongs to the hub in namespace hub-b")
	}}}
	done := make(chan error, 1)
	go func() { done <- waitForStartChecks(ctx, checks, state, time.Hour, testHealthLogger(t)) }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, reason := state.state(); strings.Contains(reason, "registry namespace: belongs to the hub in namespace hub-b") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the reason was never recorded")
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("wait after SIGTERM = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the wait ignored the cancellation")
	}
}

func TestStartHealthServer_ServesUntilStopped(t *testing.T) {
	state := newReadiness()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	address := agenttunneltest.FreeAddress(t)
	done, err := startHealthServer(ctx, address, state, testHealthLogger(t))
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	get := func(path string) int {
		t.Helper()
		response, err := http.Get("http://" + address + path)
		if err != nil {
			t.Fatal(err)
		}
		_ = response.Body.Close()
		return response.StatusCode
	}
	if live, ready := get("/healthz"), get("/readyz"); live != http.StatusOK || ready != http.StatusServiceUnavailable {
		t.Fatalf("while starting: /healthz = %d, /readyz = %d", live, ready)
	}
	state.setReady()
	if ready := get("/readyz"); ready != http.StatusOK {
		t.Fatalf("/readyz once ready = %d", ready)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("health server did not stop")
	}
	if response, err := http.Get("http://" + address + "/healthz"); err == nil {
		_ = response.Body.Close()
		t.Fatal("the stopped server still answers")
	}
}

func TestValidateHealthPort_RejectsClashes(t *testing.T) {
	base := func() (*config.Config, *agentconfig.Settings) {
		cfg := &config.Config{}
		agents := &agentconfig.Settings{Gateway: *agentconfig.DefaultGatewayConfig(), Enrollment: *agentconfig.DefaultAgentEnrollmentConfig()}
		return cfg, agents
	}
	cfg, agents := base()
	if err := validateHealthPort(cfg, agents); err != nil {
		t.Fatalf("defaults rejected: %v", err)
	}
	cfg, agents = base()
	agents.Gateway.HealthAddress = agents.Gateway.ListenAddress
	if err := validateHealthPort(cfg, agents); err == nil || !strings.Contains(err.Error(), "SCOUT_GATEWAY_LISTEN_ADDRESS") {
		t.Fatalf("clash with the registry listener: %v", err)
	}
	cfg, agents = base()
	cfg.Metrics.Port = 8081
	if err := validateHealthPort(cfg, agents); err == nil || !strings.Contains(err.Error(), "SCOUT_METRICS_PORT") {
		t.Fatalf("clash with metrics: %v", err)
	}
}
