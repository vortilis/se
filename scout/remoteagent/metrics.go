// metrics.go serves the remote agent's /metrics on SCOUT_METRICS_PORT:
// Go runtime and process metrics and the agent's calls to
// its own Kubernetes API (scout_kube_api_*), all labeled role="agent". The
// agent watches one cluster, so its Kubernetes API series carry an empty
// target_cluster; the scrape target names the cluster.
package remoteagent

import (
	"context"

	"k8s.io/client-go/rest"

	"vortilis.com/vorpilot/internal/observability/metrics"
	"vortilis.com/vorpilot/internal/observability/metricsserver"
	"vortilis.com/vorpilot/internal/observability/ops"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// agentRoleLabel is the role label of the agent's metrics.
const agentRoleLabel = "agent"

// observeKubeAPI counts every call the agent makes to its Kubernetes API.
// Wrap keeps any transport wrapper already set on the config.
func observeKubeAPI(restConfig *rest.Config) {
	restConfig.Wrap(ops.KubeAPITransport(""))
}

// startMetricsServer serves the agent's metrics until ctx ends; port 0 keeps
// it off. Failures are logged, not fatal: metrics never stop the agent.
func startMetricsServer(ctx context.Context, port int, logger *logpkg.Logger) {
	if port <= 0 {
		return
	}
	registry, err := metrics.NewRegistry(nil, nil)
	if err != nil {
		logger.TypedWithFields(logpkg.LogTypeMetrics, map[string]any{"error": err.Error()}).Error("Metrics registry failed")
		return
	}
	server := metricsserver.New(port, metrics.WithRole(registry, agentRoleLabel), logger)
	if server == nil {
		return
	}
	go func() {
		if err := server.Start(ctx); err != nil {
			logger.TypedWithFields(logpkg.LogTypeMetrics, map[string]any{"error": err.Error()}).Error("Metrics server failed")
		}
	}()
}
