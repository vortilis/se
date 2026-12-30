// admin_vars_hidden_test.go lists every SCOUT_PF_* the Admins area does not
// show, one reason per block — the same rule the registry follows
// (adminvars): a variable Load reads is shown (admin_vars.go) or
// hidden here, and the completeness test fails on a new one until somebody
// decides which.
package pfconfig

var adminVarsHidden = []struct {
	reason string
	names  []string
}{
	{"secret, key material or a file path", []string{
		"SCOUT_PF_AUTHORITY_CA_FILE", "SCOUT_PF_AUTHORITY_TLS_CERT_FILE", "SCOUT_PF_AUTHORITY_TLS_KEY_FILE",
		"SCOUT_PF_AUTHORITY_TOKEN_FILE",
	}},
	{"endpoint, host or identity of a peer", []string{
		"SCOUT_PF_AUTHORITY_ADDRESS", "SCOUT_PF_AUTHORITY_LISTEN_ADDRESS", "SCOUT_PF_AUTHORITY_TLS_SERVER_NAME",
		"SCOUT_PF_AUTHORITY_AUDIENCE", "SCOUT_PF_AUTHORITY_ALLOWED_NAMESPACE", "SCOUT_PF_AUTHORITY_ALLOWED_SERVICE_ACCOUNT",
		"SCOUT_PF_PUBLIC_SERVER_ADDRESS",
	}},
	{"deployment wiring the chart sets, not a setting to tune", []string{
		"SCOUT_PF_AUTHORITY_ENABLED",
	}},
	{"port-forward data plane, read by scout-pf", []string{
		"SCOUT_PF_CLOSE_TIMEOUT", "SCOUT_PF_CONNECTION_WINDOW_BYTES", "SCOUT_PF_HANDSHAKE_TIMEOUT",
		"SCOUT_PF_JOIN_TIMEOUT", "SCOUT_PF_MAX_FRAME_BYTES",
		"SCOUT_PF_PENDING_ATTACH_TIMEOUT", "SCOUT_PF_TERMINAL_NOTIFY_TIMEOUT",
		"SCOUT_PF_WRITER_QUEUE_CAPACITY", "SCOUT_PF_WRITER_STALL_TIMEOUT",
	}},
	{"internal timing or buffer, rarely worth changing", []string{
		"SCOUT_PF_AUTHORITY_DISCONNECT_GRACE", "SCOUT_PF_AUTHORITY_FRESHNESS_TIMEOUT",
		"SCOUT_PF_AUTHORITY_HEARTBEAT_INTERVAL", "SCOUT_PF_AUTHORITY_LEASE_DURATION",
		"SCOUT_PF_AUTHORITY_MAX_CONNECTION_AGE", "SCOUT_PF_AUTHORITY_MAX_MESSAGE_BYTES", "SCOUT_PF_AUTHORITY_POLICY_QUEUE_CAPACITY",
		"SCOUT_PF_AUTHORITY_RPC_TIMEOUT", "SCOUT_PF_AUTHORITY_TOKEN_REVIEW_TIMEOUT",
		"SCOUT_PF_AUTHORITY_TOUCH_INTERVAL",
	}},
}
