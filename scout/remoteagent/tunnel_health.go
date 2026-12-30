// tunnel_health.go serves the agent's probes on the health port: /healthz
// while the process runs, /readyz while the tunnel holds connections to all
// ready gateway replicas but one (tunnel_client.go). The chart's readiness
// probe reads /readyz, so a rolling update of the agent waits until the new
// Pod has taken the dials over.
package remoteagent

import (
	"context"
	"errors"
	"net"
	"net/http"
	"time"

	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// runHealthServer serves until ctx ends; ready nil means always ready.
func runHealthServer(ctx context.Context, address string, ready func() bool, logger *logpkg.Logger) error {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		if ready != nil && !ready() {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("the tunnel does not cover the gateway replicas yet"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	server := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return err
	}
	logger.TypedWithFields(logpkg.LogTypeSystem, map[string]any{"address": address}).Info("Remote-agent health endpoint started")
	served := make(chan error, 1)
	go func() { served <- server.Serve(listener) }()
	select {
	case err = <-served:
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), time.Second)
		err = server.Shutdown(shutdownCtx)
		cancel()
		<-served
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
