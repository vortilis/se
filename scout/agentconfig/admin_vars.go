// admin_vars.go is the agents' part of the Admins area "Global variables":
// whether agents are on and the two timings an admin may want to tune, in a
// group of their own. The hub merges them under the registry's rules
// (adminvars). Every other SCOUT_AGENT_* and SCOUT_GATEWAY_* is hidden, each
// with its reason in admin_vars_hidden_test.go.
package agentconfig

import (
	"strconv"

	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/enterprise/adminvars"
)

// AdminGroup is the Admins area group of the agents; the merge places it
// before the core's last group.
const AdminGroup = "Agents"

var adminVars = []struct {
	v     adminvars.Var
	value func(*AgentEnrollmentConfig) string
}{
	{
		v: adminvars.Var{
			Name: "SCOUT_AGENT_ENROLLMENT_ENABLED", Group: AdminGroup, Kind: adminvars.Bool,
			Description: "Whether clusters can be connected through an agent. The Cluster agents tab needs it.",
		},
		value: func(c *AgentEnrollmentConfig) string { return strconv.FormatBool(c.Enabled) },
	},
	{
		v: adminvars.Var{
			Name: "SCOUT_AGENT_ACCESS_WATCH_GRACE", Group: AdminGroup, Kind: adminvars.Duration,
			Description: "How long open sessions of an agent cluster survive a short break of its connection to the hub.",
		},
		value: func(c *AgentEnrollmentConfig) string { return c.AccessWatchGrace.String() },
	},
	{
		v: adminvars.Var{
			Name: "SCOUT_AGENT_TUNNEL_CONNECT_TIMEOUT", Group: AdminGroup, Kind: adminvars.Duration,
			Description: "How long the hub waits to reach an agent cluster through the tunnel.",
		},
		value: func(c *AgentEnrollmentConfig) string { return c.TunnelConnectTimeout.String() },
	},
}

// AdminVariables resolves the shown rows for these settings against env, the
// environment they were loaded from.
func (s *Settings) AdminVariables(env config.EnvSource) []adminvars.Row {
	defaults := DefaultAgentEnrollmentConfig()
	rows := make([]adminvars.Row, 0, len(adminVars))
	for _, row := range adminVars {
		rows = append(rows, adminvars.NewRow(row.v, env, row.value(&s.Enrollment), row.value(defaults)))
	}
	return rows
}
