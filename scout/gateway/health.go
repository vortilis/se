// health.go serves the gateway's probes on a port of their own, up from the
// process start until it exits: /healthz while the process runs (liveness),
// /readyz once the start checks passed and every listener is open
// (readiness). Ready means "announce me": every replica counts the ready
// replicas behind the headless Service and tells the agents, and the rollout's
// minReadySeconds then drains an old replica — so a replica that cannot serve
// yet must never be ready. A start check that keeps failing leaves the Pod
// running and not ready, with the reason on /readyz and in the log, instead
// of a crash loop: the rollout stops at the new Pod, the old ones go on.
package gateway

import (
	"context"
	"errors"
	"net"
	"net/http"
	"sync"
	"time"

	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// readiness is the replica's ready state and, while not ready, why.
type readiness struct {
	mu     sync.Mutex
	ready  bool
	reason string
}

func newReadiness() *readiness {
	return &readiness{reason: "starting"}
}

func (r *readiness) setReady() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ready, r.reason = true, ""
}

func (r *readiness) setNotReady(reason string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ready, r.reason = false, reason
}

func (r *readiness) state() (bool, string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.ready, r.reason
}

// healthHandler answers the two probe paths.
func healthHandler(state *readiness) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		if ready, reason := state.state(); !ready {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(reason))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	return mux
}

// startHealthServer listens on address now (a busy port fails the start) and
// serves until ctx ends; the returned channel closes when it has stopped.
func startHealthServer(ctx context.Context, address string, state *readiness, logger *logpkg.Logger) (<-chan struct{}, error) {
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return nil, err
	}
	server := &http.Server{Handler: healthHandler(state), ReadHeaderTimeout: 5 * time.Second}
	done := make(chan struct{})
	go func() {
		defer close(done)
		served := make(chan error, 1)
		go func() { served <- server.Serve(listener) }()
		var failure error
		select {
		case failure = <-served:
		case <-ctx.Done():
			shutdownCtx, cancel := context.WithTimeout(context.Background(), time.Second)
			failure = server.Shutdown(shutdownCtx)
			cancel()
			// http.ErrServerClosed once Shutdown began; anything else counts.
			if serveErr := <-served; failure == nil && !errors.Is(serveErr, http.ErrServerClosed) {
				failure = serveErr
			}
		}
		if failure != nil && !errors.Is(failure, http.ErrServerClosed) {
			logger.TypedWithFields(logpkg.LogTypeSystem, map[string]any{"error": failure.Error()}).Error("Tunnel-gateway health endpoint failed")
		}
	}()
	logger.TypedWithFields(logpkg.LogTypeSystem, map[string]any{"address": address}).Info("Tunnel-gateway health endpoint started")
	return done, nil
}

// startCheck is one condition the gateway needs before it serves. A non-nil
// error is the reason it does not serve yet.
type startCheck struct {
	name  string
	check func(context.Context) error
}

// startCheckRetry is how often failing start checks run again: rare enough
// for the log, soon enough that fixing the cause shows within a probe or two.
const startCheckRetry = 30 * time.Second

// waitForStartChecks runs the checks in order until all pass in one round,
// then returns nil; it returns ctx's error once ctx ends (SIGTERM while
// waiting). Each failing round is logged and becomes the readiness reason.
func waitForStartChecks(ctx context.Context, checks []startCheck, state *readiness, retry time.Duration, logger *logpkg.Logger) error {
	for {
		failed := ""
		for _, check := range checks {
			if err := check.check(ctx); err != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				failed = check.name + ": " + err.Error()
				break
			}
		}
		if failed == "" {
			return nil
		}
		state.setNotReady(failed)
		logger.TypedWithFields(logpkg.LogTypeSystem, map[string]any{"reason": failed, "retry": retry.String()}).
			Error("Tunnel gateway does not serve yet")
		timer := time.NewTimer(retry)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}
