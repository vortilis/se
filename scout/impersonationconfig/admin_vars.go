// admin_vars.go is impersonation's part of the Admins area "Global variables":
// the group prefix and the informer identity, in the core's
// "Access and sign-in" group. The hub merges them after the rest of that
// group under the registry's rules (adminvars). Both variables Load reads are
// shown.
package impersonationconfig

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
			Name: "SCOUT_INFORMER_IDENTITY", Group: adminvars.GroupAccess, Important: true, Kind: adminvars.Enum,
			Allowed: []string{"relevant", "token"},
			Description: "Who the hub reads lists as. \"relevant\" shares one watch between users whose groups have the same bindings. " +
				"\"token\" reads as each user separately: use it when permissions also come from outside RBAC, such as an authorization webhook. " +
				"It costs one watch per user.",
			Normalize: func(raw string) string { return strings.ToLower(strings.TrimSpace(raw)) },
		},
		value: func(c *Config) string {
			if c.TokenIdentity {
				return "token"
			}
			return "relevant"
		},
	},
	{
		v: adminvars.Var{
			Name: "SCOUT_IMPERSONATE_GROUP_PREFIX", Group: adminvars.GroupAccess, Kind: adminvars.Identifier, SetWhenEmpty: true,
			Description: "The prefix added to every group the hub passes to a cluster. Bindings on the cluster name groups with this prefix. Empty means no prefix.",
			Normalize:   strings.TrimSpace,
		},
		value: func(c *Config) string { return c.GroupPrefix },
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
