// admin_vars.go is the catalog's part of the Admins area "Global variables":
// the health settings an admin may want to tune. The hub merges them after the
// rest of the core's "Clusters" group under the registry's rules (adminvars).
// Every other variable Load reads is hidden, each with its reason in
// admin_vars_hidden_test.go.
package catalogconfig

import (
	"time"

	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/enterprise/adminvars"
)

var adminVars = []struct {
	v     adminvars.Var
	value func(*Config) time.Duration
}{
	{
		v: adminvars.Var{
			Name: "SCOUT_CATALOG_HEALTH_INTERVAL", Group: adminvars.GroupClusters, Kind: adminvars.Duration,
			Description: "How often the hub checks a healthy agent cluster through its tunnel when the hub cannot see its agent connected; also the longest wait between checks of a failing one.",
		},
		value: func(c *Config) time.Duration { return c.HealthInterval },
	},
	{
		v: adminvars.Var{
			Name: "SCOUT_CATALOG_HEALTH_CONNECTED_INTERVAL", Group: adminvars.GroupClusters, Kind: adminvars.Duration,
			Description: "How often the hub checks a healthy agent cluster through its tunnel while the hub sees its agent connected. A cluster whose agent disconnects is checked at once.",
		},
		value: func(c *Config) time.Duration { return c.HealthConnectedInterval },
	},
	{
		v: adminvars.Var{
			Name: "SCOUT_CATALOG_HEALTH_UNHEALTHY_AFTER", Group: adminvars.GroupClusters, Kind: adminvars.Duration,
			Description: "How long the checks of an agent cluster must keep failing before it shows as unhealthy.",
		},
		value: func(c *Config) time.Duration { return c.HealthUnhealthyAfter },
	},
}

// AdminVariables resolves the shown rows for this config against env, the
// environment it was loaded from.
func (c *Config) AdminVariables(env config.EnvSource) []adminvars.Row {
	defaults := Default()
	rows := make([]adminvars.Row, 0, len(adminVars))
	for _, row := range adminVars {
		rows = append(rows, adminvars.NewRow(row.v, env, row.value(c).String(), row.value(defaults).String()))
	}
	return rows
}
