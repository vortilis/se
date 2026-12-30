// admin_vars.go is the UserGroups settings' rows in the Admins area "Global
// variables", in the core's "Access and sign-in" group; the hub
// merges them after the rest of that group under the registry's rules
// (adminvars). Every variable Load reads is shown.
package usergroupsconfig

import (
	"strconv"

	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/enterprise/adminvars"
)

var (
	enabledVar = adminvars.Var{
		Name: "SCOUT_USER_GROUPS_ENABLED", Group: adminvars.GroupAccess, Kind: adminvars.Bool,
		Description: "Whether UserGroups objects in the hub namespace set users' groups. A job of yours writes them; " +
			"while a user has one, its groups replace the identity provider's everywhere — the UI, cluster visibility, admin permissions, the permissions on clusters and kubectl — " +
			"and it can turn kubectl off for the user. Set by the chart's scout.userGroups.enabled.",
	}
	syncTimeoutVar = adminvars.Var{
		Name: "SCOUT_USER_GROUPS_SYNC_TIMEOUT", Group: adminvars.GroupAccess, Kind: adminvars.Duration,
		Description: "How long a hub replica waits to read the UserGroups objects before it starts serving; " +
			"past it, requests are answered \"VorPilot is starting\" until it has read them.",
	}
	statusResyncVar = adminvars.Var{
		Name: "SCOUT_USER_GROUPS_STATUS_RESYNC", Group: adminvars.GroupAccess, Kind: adminvars.Duration,
		Description: "With kubectl access off, how often the hub checks the status of every UserGroups object; a change is written at once.",
	}
	writeTimeoutVar = adminvars.Var{
		Name: "SCOUT_USER_GROUPS_WRITE_TIMEOUT", Group: adminvars.GroupAccess, Kind: adminvars.Duration,
		Description: "How long one write of the hub's leader may take: a UserGroups object's status, or an object applied to a kubectl grant.",
	}
)

// AdminVariables resolves the shown rows for these settings against env, the
// environment they were loaded from.
func (c *Config) AdminVariables(env config.EnvSource) []adminvars.Row {
	defaults := Default()
	return []adminvars.Row{
		adminvars.NewRow(enabledVar, env, strconv.FormatBool(c.Enabled), strconv.FormatBool(defaults.Enabled)),
		adminvars.NewRow(syncTimeoutVar, env, c.SyncTimeout.String(), defaults.SyncTimeout.String()),
		adminvars.NewRow(statusResyncVar, env, c.StatusResync.String(), defaults.StatusResync.String()),
		adminvars.NewRow(writeTimeoutVar, env, c.WriteTimeout.String(), defaults.WriteTimeout.String()),
	}
}
