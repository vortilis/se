// helm_guard.go refuses Helm operations on an agent's own release: rolling
// back or uninstalling the agent chart from the hub would cut the agent
// cluster off in the middle of the operation, which then runs through that
// very agent. The core refuses the hub's own release itself; it does not know
// agents, so the hub registers this guard with HelmService in Wire.
package hub

import (
	"context"

	"vortilis.com/vorpilot/internal/enterprise/agentconfig"
	"vortilis.com/vorpilot/internal/service"
)

// agentChartNames are the agent chart's names: the current one and the one
// published before the charts were renamed.
var agentChartNames = map[string]bool{"vorpilot-agent": true, "vorp-agent": true}

// agentReleaseReason is shown in the operation dialog.
const agentReleaseReason = "The VorPilot agent of this cluster runs from this release: changing it from the hub " +
	"would cut the cluster off mid-operation. Change it with Helm on the cluster itself."

// agentReleaseGuard refuses the agent chart's releases on agent clusters.
func agentReleaseGuard(_ context.Context, clusterID string, release service.GuardedRelease) string {
	if agentconfig.IsAgentClusterKey(clusterID) && agentChartNames[release.Chart] {
		return agentReleaseReason
	}
	return ""
}
