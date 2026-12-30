// admin_vars_hidden_test.go lists every variable catalogconfig reads that the
// Admins area does not show, one reason per block — the same rule the core's
// registry follows: a variable Load reads is shown (admin_vars.go)
// or hidden here, and the completeness test fails on a new one until somebody
// decides which.
package catalogconfig

var adminVarsHidden = []struct {
	reason string
	names  []string
}{
	{"internal timing or buffer, rarely worth changing", []string{
		"SCOUT_AGENT_REGISTRY_KEEPALIVE_TIME", "SCOUT_AGENT_REGISTRY_KEEPALIVE_TIMEOUT",
		"SCOUT_AGENT_REGISTRY_MAX_RECEIVE_MESSAGE_BYTES",
		"SCOUT_CATALOG_DELTA_BUFFER_SIZE", "SCOUT_CATALOG_DISCOVERY_PARALLELISM",
		"SCOUT_CATALOG_DISCOVERY_RETRY_MAX", "SCOUT_CATALOG_DISCOVERY_RETRY_MIN",
		"SCOUT_CATALOG_HEALTH_DEGRADED_AFTER", "SCOUT_CATALOG_HEALTH_FRESHNESS",
		"SCOUT_CATALOG_HEALTH_MANUAL_MIN_INTERVAL", "SCOUT_CATALOG_HEALTH_PARALLELISM",
		"SCOUT_CATALOG_HEALTH_PROBE_TIMEOUT", "SCOUT_CATALOG_HEALTH_RETRY_INTERVAL",
		"SCOUT_CATALOG_HEALTH_REVIEW_INTERVAL",
		"SCOUT_CATALOG_READY_TIMEOUT", "SCOUT_CATALOG_REGISTRY_BACKOFF_JITTER_PERCENT",
		"SCOUT_CATALOG_REGISTRY_BACKOFF_MAX", "SCOUT_CATALOG_REGISTRY_BACKOFF_MIN",
	}},
}
