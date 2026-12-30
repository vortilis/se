// admin_vars.go is the OIDC guard's part of the Admins area "Global variables":
// the admin and viewer groups, the two claims and the seat TTL,
// in the core's "Access and sign-in" group. The hub merges
// them after the rest of that group under the registry's rules (adminvars).
// Every other variable Load reads is hidden, each with its reason in
// admin_vars_hidden_test.go.
package oidcconfig

import (
	"strings"

	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/enterprise/adminvars"
)

var adminVars = []struct {
	v     adminvars.Var
	value func(*Config) string
}{
	{
		v: adminvars.Var{
			Name: "SCOUT_ADMIN_GROUPS", Group: adminvars.GroupAccess, Kind: adminvars.GroupList,
			Description: "Groups from the sign-in token whose members are VorPilot admins. They see the Admins area and manage agents and cluster visibility. " +
				"A cluster connected through an agent with \"Bind the hub's groups on this cluster\" chosen also binds these groups to cluster-admin.",
		},
		value: func(c *Config) string { return strings.Join(c.AdminGroups, ",") },
	},
	{
		v: adminvars.Var{
			Name: "SCOUT_VIEWER_GROUPS", Group: adminvars.GroupAccess, Kind: adminvars.GroupList, SetWhenEmpty: true,
			Description: "Groups that a cluster connected through an agent with \"Bind the hub's groups on this cluster\" chosen binds to the read-only view role. " +
				"The hub grants them nothing itself: the list only goes into the agent install parameters. Empty means none.",
		},
		value: func(c *Config) string { return strings.Join(c.ViewerGroups, ",") },
	},
	{
		v: adminvars.Var{
			Name: "SCOUT_OIDC_GROUPS_CLAIM", Group: adminvars.GroupAccess, Kind: adminvars.Identifier,
			Description: "The claim of the sign-in token that holds the user's groups.",
		},
		value: func(c *Config) string { return c.GroupsClaim },
	},
	{
		v: adminvars.Var{
			Name: "SCOUT_OIDC_EMAIL_CLAIM", Group: adminvars.GroupAccess, Kind: adminvars.Identifier,
			Description: "The claim of the sign-in token that holds the user's name as clusters see it.",
		},
		value: func(c *Config) string { return c.EmailClaim },
	},
	{
		v: adminvars.Var{
			Name: "SCOUT_SESSION_TTL", Group: adminvars.GroupAccess, Kind: adminvars.Duration,
			Description: "How long a user still holds a seat after they last used the UI or kubectl. The hub keeps it between 1 and 30 minutes.",
		},
		value: func(c *Config) string { return c.SessionTTL.String() },
	},
}

// AdminVariables resolves the shown rows for these settings against env, the
// environment they were loaded from.
func (c *Config) AdminVariables(env config.EnvSource) []adminvars.Row {
	defaults := Default()
	rows := make([]adminvars.Row, 0, len(adminVars))
	for _, row := range adminVars {
		rows = append(rows, adminvars.NewRow(row.v, env, row.value(c), row.value(defaults)))
	}
	return rows
}
