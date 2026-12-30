// roles.go runs the process roles of VorPilot Server that never build an App:
// the kube-proxy (kubeproxy_process.go), the agent in a
// spoke cluster (remote-agent), the hub's tunnel gateway and the internal
// Envoy's CA bundle init (ca-bundle, runs and exits). scoutmain asks
// Extension.RunRole before anything else, so the role list stays in one place;
// the free core runs none of them.
package hub

import (
	"log"

	"vortilis.com/vorpilot/internal/app"
	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/enterprise/agentconfig"
	"vortilis.com/vorpilot/internal/enterprise/cabundle"
	"vortilis.com/vorpilot/internal/enterprise/gateway"
	"vortilis.com/vorpilot/internal/enterprise/kubeaccessconfig"
	"vortilis.com/vorpilot/internal/enterprise/remoteagent"
)

var _ app.RoleRunner = Extension{}

// RunRole implements app.RoleRunner.
func (Extension) RunRole(role config.ProcessRole) (bool, int) {
	switch role {
	case kubeaccessconfig.Role:
		return true, runKubeProxy()
	case agentconfig.ProcessRoleRemoteAgent:
		return true, remoteagent.RunProcessFromEnv()
	case agentconfig.ProcessRoleTunnelGateway:
		return true, runTunnelGateway()
	case cabundle.Role:
		return true, cabundle.RunFromEnv()
	}
	return false, 0
}

// runTunnelGateway loads the configuration — the core's and the agents' — and
// runs the gateway until it stops; the exit code is 1 on failure.
func runTunnelGateway() int {
	cfg, err := config.Load()
	var agents *agentconfig.Settings
	if err == nil {
		agents, err = agentconfig.LoadSettings(cfg, config.ProcessEnv())
	}
	if err != nil {
		log.Printf("Failed to load tunnel-gateway configuration: %v", err)
		return 1
	}
	if err := gateway.Run(cfg, agents); err != nil {
		log.Printf("Tunnel-gateway failed: %v", err)
		return 1
	}
	return 0
}
