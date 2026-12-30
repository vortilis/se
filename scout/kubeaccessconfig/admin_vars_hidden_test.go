// admin_vars_hidden_test.go lists every SCOUT_KUBE_ACCESS_* the Admins area
// does not show, one reason per block — the same rule the registry follows
// (adminvars): a variable Load reads is shown (admin_vars.go) or
// hidden here, and the completeness test fails on a new one until somebody
// decides which.
package kubeaccessconfig

var adminVarsHidden = []struct {
	reason string
	names  []string
}{
	{"secret, key material or a file path", []string{
		"SCOUT_KUBE_ACCESS_CA_FILE",
	}},
	{"deployment wiring the chart sets, not a setting to tune", []string{
		"SCOUT_KUBE_ACCESS_ENABLED", "SCOUT_KUBE_ACCESS_LISTEN_ADDRESS",
	}},
	{"read by the kube-proxy process, rarely worth changing", []string{
		"SCOUT_KUBE_ACCESS_READ_HEADER_TIMEOUT",
		"SCOUT_KUBE_ACCESS_TRANSPORT_CACHE_SIZE", "SCOUT_KUBE_ACCESS_TRUSTED_HOPS",
		"SCOUT_KUBE_ACCESS_LAST_USED_WRITE_INTERVAL", "SCOUT_KUBE_ACCESS_MISS_LOOKUP_QPS",
	}},
	{"how often repeated diagnostics are logged, rarely worth changing", []string{
		"SCOUT_KUBE_ACCESS_DIAGNOSTIC_LOG_INTERVAL",
	}},
	{"hub-side kubectl access tunables, set by the chart", []string{
		"SCOUT_KUBE_ACCESS_MAX_TOKENS_PER_USER", "SCOUT_KUBE_ACCESS_ID_TOKEN_MAX_AGE",
		"SCOUT_KUBE_ACCESS_GC_INTERVAL", "SCOUT_KUBE_ACCESS_EMPTY_GRANT_GRACE",
	}},
}
