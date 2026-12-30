// admin_vars_hidden_test.go lists every variable oidcconfig reads that the
// Admins area does not show, one reason per block — the same rule the
// registry follows (adminvars): a variable Load reads is shown
// (admin_vars.go) or hidden here, and the completeness test fails on a new
// one until somebody decides which.
package oidcconfig

// adminVarsHidden groups the hidden variables by the reason they are hidden.
var adminVarsHidden = []struct {
	reason string
	names  []string
}{
	{"endpoint, host or identity of a peer", []string{
		"SCOUT_INTROSPECTION_URL",
		"SCOUT_OIDC_ACCESS_TOKEN_HEADER", "SCOUT_OIDC_AUDIENCE", "SCOUT_OIDC_ISSUER", "SCOUT_OIDC_JWKS_URL",
	}},
	{"deployment wiring the chart sets, not a setting to tune", []string{
		"SCOUT_OIDC_ENABLED",
	}},
	{"internal timing or bound, rarely worth changing", []string{
		"SCOUT_INTROSPECTION_TIMEOUT",
		"SCOUT_OIDC_HTTP_TIMEOUT", "SCOUT_OIDC_MAX_RESPONSE_BYTES", "SCOUT_OIDC_MAX_TOKEN_BYTES",
		"SCOUT_OIDC_TOKEN_CACHE_SIZE", "SCOUT_OIDC_TOKEN_CACHE_TTL",
	}},
}
