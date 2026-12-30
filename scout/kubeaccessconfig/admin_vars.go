// admin_vars.go is kubectl access's part of the Admins area "Global variables":
// the three limits a user runs into, in a group of their own. They
// are read by the kube-proxy process; the hub shows them because it loads
// them from the same ConfigMap the kube-proxy reads, so the value the hub shows
// is the value the kube-proxy runs with. The hub merges them under
// the registry's rules (adminvars). Every other SCOUT_KUBE_ACCESS_* is hidden,
// each with its reason in admin_vars_hidden_test.go.
package kubeaccessconfig

import (
	"strconv"

	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/enterprise/adminvars"
)

// AdminGroup is the Admins area group of kubectl access; the merge places it
// before the core's last group.
const AdminGroup = "kubectl access"

var adminVars = []struct {
	v     adminvars.Var
	value func(*Config) int
}{
	{
		v: adminvars.Var{
			Name: "SCOUT_KUBE_ACCESS_MAX_REQUESTS_PER_USER", Group: AdminGroup, Important: true, Kind: adminvars.Int,
			Description: "How many kubectl requests one user may have in flight on one scout-kube-proxy replica, open watches and sessions included. " +
				"Requests are spread over the replicas, so a user gets about this many times the number of replicas, unevenly: one replica may refuse while another has room. " +
				"Beyond it kubectl gets \"too many concurrent kubectl requests\".",
		},
		value: func(c *Config) int { return c.MaxRequestsPerUser },
	},
	{
		v: adminvars.Var{
			Name: "SCOUT_KUBE_ACCESS_MAX_STREAMS_PER_USER", Group: AdminGroup, Important: true, Kind: adminvars.Int,
			Description: "How many long-lived kubectl streams (watch, logs -f, exec, attach, port-forward) one user may keep open on one replica. " +
				"Lens, Headlamp and k9s keep tens of watches for every open cluster; kubectl itself needs a few. " +
				"Must not exceed the requests per user.",
		},
		value: func(c *Config) int { return c.MaxStreamsPerUser },
	},
	{
		v: adminvars.Var{
			Name: "SCOUT_KUBE_ACCESS_MAX_STREAMS", Group: AdminGroup, Important: true, Kind: adminvars.Int,
			Description: "How many long-lived kubectl streams one scout-kube-proxy replica keeps for all users together, about 125 KiB of memory each. " +
				"The chart's scout.kubeAccess.maxConnections must cover the replicas' streams plus room for short requests; the chart refuses to render otherwise.",
		},
		value: func(c *Config) int { return c.MaxStreams },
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
