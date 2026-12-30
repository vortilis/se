// admin_vars_hidden_test.go lists every SCOUT_LEADER_* the Admins area does not
// show — all of them — one reason per block, the same rule the registry
// follows (adminvars): the completeness test fails on a new
// variable until somebody decides whether it is shown.
package leaderconfig

var adminVarsHidden = []struct {
	reason string
	names  []string
}{
	{"internal timing or buffer, rarely worth changing", []string{
		"SCOUT_LEADER_LABEL_RECONCILE_INTERVAL", "SCOUT_LEADER_LEASE_DURATION", "SCOUT_LEADER_POD_LABEL_TIMEOUT",
		"SCOUT_LEADER_RENEW_DEADLINE", "SCOUT_LEADER_RETRY_PERIOD",
	}},
}
