// admin_vars.go is the chart sources' part of the Admins area "Global
// variables": the setting that lets admins mark the hub's own sources
// allowInternal (config.go). The hub merges it into the "Clusters" group under
// the registry's rules (adminvars).
package helmsources

import (
	"strconv"

	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/enterprise/adminvars"
)

var allowInternalVar = adminvars.Var{
	Name: "SCOUT_HELM_ADMIN_ALLOW_INTERNAL", Group: adminvars.GroupClusters, Kind: adminvars.Bool,
	Description: "Whether admins may let a chart source added in the Admins area reach internal addresses (a repository inside the cluster or the network).",
}

// AdminVariables is the setting's Admins area row, resolved against env.
func (c Config) AdminVariables(env config.EnvSource) []adminvars.Row {
	return []adminvars.Row{adminvars.NewRow(allowInternalVar, env, strconv.FormatBool(c.AllowInternal), "false")}
}
