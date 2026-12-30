// role.go names scout-pf's process role. It is VorPilot Server's: the open core
// knows it only as a role name this extension claims (app.AppRoleProvider,
// hub/extension.go), and builds an App for it like for the main Scout.
package pfconfig

import "vortilis.com/vorpilot/internal/config"

// Role is SCOUT_PROCESS_ROLE of scout-pf, the dedicated remote port-forward
// process.
const Role config.ProcessRole = "port-forward"

// IsRole reports whether cfg runs scout-pf.
func IsRole(cfg *config.Config) bool {
	return cfg != nil && cfg.ProcessRole == Role
}
