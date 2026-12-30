// admin_vars.go is hub port-forward's part of the Admins area "Global
// variables": the three limits an admin may want to tune. The hub merges them
// after the rest of their group under the registry's rules (adminvars). Every
// other SCOUT_PF_* is hidden, each with its reason in
// admin_vars_hidden_test.go.
package pfconfig

import (
	"strconv"

	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/enterprise/adminvars"
)

var adminVars = []struct {
	v     adminvars.Var
	value func(*Config) int
}{
	{
		v: adminvars.Var{
			Name: "SCOUT_PF_MAX_SESSIONS_PER_OWNER", Group: adminvars.GroupSessions, Kind: adminvars.Int,
			Description: "How many port-forwards one user may keep open through the hub.",
		},
		value: func(c *Config) int { return c.DataPlane.MaxSessionsPerOwner },
	},
	{
		v: adminvars.Var{
			Name: "SCOUT_PF_MAX_REMOTE_SESSIONS", Group: adminvars.GroupSessions, Kind: adminvars.Int,
			Description: "How many port-forwards all users together may keep open through the hub.",
		},
		value: func(c *Config) int { return c.DataPlane.MaxRemoteSessions },
	},
	{
		v: adminvars.Var{
			Name: "SCOUT_PF_MAX_CONNECTIONS_PER_SESSION", Group: adminvars.GroupSessions, Kind: adminvars.Int,
			Description: "How many connections one port-forward may carry at once.",
		},
		value: func(c *Config) int { return c.DataPlane.MaxConnectionsPerSession },
	},
}

// AdminVariables resolves the shown rows for this config against env, the
// environment it was loaded from.
func (c *Config) AdminVariables(env config.EnvSource) []adminvars.Row {
	defaults := Default()
	rows := make([]adminvars.Row, 0, len(adminVars))
	for _, row := range adminVars {
		rows = append(rows, adminvars.NewRow(row.v, env, strconv.Itoa(row.value(c)), strconv.Itoa(row.value(defaults))))
	}
	return rows
}
