// role.go names the process roles of the agents: the agent in a spoke cluster
// and the hub's tunnel gateway. Both are VorPilot Server's: the open core knows
// them only as roles this extension runs itself (app.RoleRunner,
// hub/roles.go), without an App.
package agentconfig

import "vortilis.com/vorpilot/internal/config"

const (
	// ProcessRoleTunnelGateway is SCOUT_PROCESS_ROLE of the hub's tunnel
	// gateway: the agent registry, enrollment and the agent tunnels.
	ProcessRoleTunnelGateway config.ProcessRole = "tunnel-gateway"
	// ProcessRoleRemoteAgent is SCOUT_PROCESS_ROLE of the agent in a spoke
	// cluster.
	ProcessRoleRemoteAgent config.ProcessRole = "remote-agent"
)

// IsTunnelGatewayRole reports whether cfg runs the tunnel gateway.
func IsTunnelGatewayRole(cfg *config.Config) bool {
	return cfg != nil && cfg.ProcessRole == ProcessRoleTunnelGateway
}
