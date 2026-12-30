// admin_vars.go is the check's switch in the Admins area "Global variables",
// in a group of its own. The hub merges it under the registry's rules
// (adminvars).
package updatecheck

import (
	"strconv"

	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/enterprise/adminvars"
)

// AdminGroup is the setting's group in the Admins area.
const AdminGroup = "Updates"

var enabledVar = adminvars.Var{
	Name: "SCOUT_UPDATE_CHECK", Group: AdminGroup, Kind: adminvars.Bool,
	Description: "Whether the hub asks Vortilis once a day if a newer version exists. It sends its version and whether it has a license key in force. " +
		"Administrators see the answer in a line at the top.",
}

// AdminVariables is the setting's Admins area row, resolved against env.
func (c Config) AdminVariables(env config.EnvSource) []adminvars.Row {
	return []adminvars.Row{adminvars.NewRow(enabledVar, env, strconv.FormatBool(c.Enabled), "true")}
}
