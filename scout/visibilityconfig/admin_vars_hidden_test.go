// admin_vars_hidden_test.go lists every SCOUT_CLUSTER_VISIBILITY_* the Admins
// area does not show — all of them — one reason per block, the same rule the
// registry follows (adminvars): the completeness test fails on a new
// variable until somebody decides whether it is shown.
package visibilityconfig

var adminVarsHidden = []struct {
	reason string
	names  []string
}{
	{"internal timing or buffer, rarely worth changing", []string{
		"SCOUT_CLUSTER_VISIBILITY_WATCH_RETRY_MAX", "SCOUT_CLUSTER_VISIBILITY_WATCH_RETRY_MIN",
		"SCOUT_CLUSTER_VISIBILITY_WRITE_TIMEOUT",
	}},
}
