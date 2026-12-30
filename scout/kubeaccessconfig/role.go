// role.go names the kube-proxy process role. It is VorPilot Server's: the open
// core knows it only as a role this extension runs itself (app.RoleRunner,
// hub/roles.go), without an App.
package kubeaccessconfig

import "vortilis.com/vorpilot/internal/config"

// Role is SCOUT_PROCESS_ROLE of the kube-proxy process, kubectl access through
// the hub.
const Role config.ProcessRole = "kube-proxy"

// IsRole reports whether cfg runs the kube-proxy process.
func IsRole(cfg *config.Config) bool {
	return cfg != nil && cfg.ProcessRole == Role
}
