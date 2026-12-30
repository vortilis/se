// config_test.go tests the OIDC guard's settings:
// defaults, lenient loading with the verifier's malformed bounds
// left invalid, the clamps of Validate, the strict ValidateVerifier (which
// never echoes a configured URL), the admin check, and the Admins area rows —
// every variable Load reads is shown or hidden on purpose, the shown rows pass
// the registry's rules and merge at the end of "Access and sign-in".
package oidcconfig

import (
	"context"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/enterprise/adminvars"
	"vortilis.com/vorpilot/internal/identity"
)

func mapEnv(values map[string]string) config.EnvSource {
	return func(key string) (string, bool) {
		v, ok := values[key]
		return v, ok
	}
}

func TestDefault(t *testing.T) {
	cfg := Default()
	if cfg.Issuer != "" || cfg.Audience != "" || cfg.JWKSURL != "" {
		t.Fatalf("optional/required deployment values must default empty: %+v", cfg)
	}
	if cfg.EmailClaim != "email" || cfg.GroupsClaim != "groups" {
		t.Fatalf("claim defaults = %q/%q, want email/groups", cfg.EmailClaim, cfg.GroupsClaim)
	}
	if cfg.TokenCacheTTL != 2*time.Minute || cfg.TokenCacheSize != 10000 ||
		cfg.HTTPTimeout != 5*time.Second || cfg.MaxResponseBytes != 1048576 || cfg.MaxTokenBytes != 65536 {
		t.Fatalf("verifier defaults = %+v", cfg)
	}
	if cfg.IntrospectionURL != "" || cfg.IntrospectionTimeout != 5*time.Second || cfg.AccessTokenHeader != "x-auth-request-access-token" {
		t.Fatalf("introspection defaults = %+v", cfg)
	}
	if cfg.SessionTTL != 5*time.Minute || cfg.Enabled {
		t.Fatalf("session defaults = %+v", cfg)
	}
	if len(cfg.AdminGroups) != 0 || !reflect.DeepEqual(cfg.ViewerGroups, []string{"viewers"}) {
		t.Fatalf("group defaults = %q / %q", cfg.AdminGroups, cfg.ViewerGroups)
	}
}

func TestLoad_ExplicitValues(t *testing.T) {
	cfg := Load(mapEnv(map[string]string{
		"SCOUT_OIDC_ISSUER":              "https://issuer.example.com/tenant",
		"SCOUT_OIDC_AUDIENCE":            "desktop,server",
		"SCOUT_OIDC_JWKS_URL":            "https://keys.example.com/jwks",
		"SCOUT_OIDC_EMAIL_CLAIM":         "preferred_username",
		"SCOUT_OIDC_GROUPS_CLAIM":        "roles",
		"SCOUT_OIDC_TOKEN_CACHE_TTL":     "3m",
		"SCOUT_OIDC_TOKEN_CACHE_SIZE":    "250",
		"SCOUT_OIDC_HTTP_TIMEOUT":        "7s",
		"SCOUT_OIDC_MAX_RESPONSE_BYTES":  "2097152",
		"SCOUT_OIDC_MAX_TOKEN_BYTES":     "32768",
		"SCOUT_INTROSPECTION_URL":        "https://idp.example.com/introspect",
		"SCOUT_INTROSPECTION_TIMEOUT":    "10s",
		"SCOUT_OIDC_ACCESS_TOKEN_HEADER": "x-custom-token",
		"SCOUT_SESSION_TTL":              "10m",
		"SCOUT_OIDC_ENABLED":             "true",
	}))
	if err := cfg.ValidateVerifier(); err != nil {
		t.Fatalf("ValidateVerifier: %v", err)
	}
	if cfg.Issuer != "https://issuer.example.com/tenant" || cfg.Audience != "desktop,server" || cfg.JWKSURL != "https://keys.example.com/jwks" ||
		cfg.EmailClaim != "preferred_username" || cfg.GroupsClaim != "roles" {
		t.Fatalf("identity overrides = %+v", cfg)
	}
	if cfg.TokenCacheTTL != 3*time.Minute || cfg.TokenCacheSize != 250 || cfg.HTTPTimeout != 7*time.Second ||
		cfg.MaxResponseBytes != 2097152 || cfg.MaxTokenBytes != 32768 {
		t.Fatalf("bounded overrides = %+v", cfg)
	}
	if cfg.IntrospectionURL != "https://idp.example.com/introspect" || cfg.IntrospectionTimeout != 10*time.Second ||
		cfg.AccessTokenHeader != "x-custom-token" || cfg.SessionTTL != 10*time.Minute || !cfg.Enabled {
		t.Fatalf("session overrides = %+v", cfg)
	}
}

func TestLoad_BlankKeepsDefaults(t *testing.T) {
	values := map[string]string{}
	for _, key := range []string{
		"SCOUT_OIDC_EMAIL_CLAIM", "SCOUT_OIDC_GROUPS_CLAIM", "SCOUT_OIDC_TOKEN_CACHE_TTL", "SCOUT_OIDC_TOKEN_CACHE_SIZE",
		"SCOUT_OIDC_HTTP_TIMEOUT", "SCOUT_OIDC_MAX_RESPONSE_BYTES", "SCOUT_OIDC_MAX_TOKEN_BYTES", "SCOUT_OIDC_ACCESS_TOKEN_HEADER",
	} {
		values[key] = ""
	}
	cfg, defaults := Load(mapEnv(values)), Default()
	if cfg.EmailClaim != defaults.EmailClaim || cfg.GroupsClaim != defaults.GroupsClaim ||
		cfg.TokenCacheTTL != defaults.TokenCacheTTL || cfg.TokenCacheSize != defaults.TokenCacheSize ||
		cfg.HTTPTimeout != defaults.HTTPTimeout || cfg.MaxResponseBytes != defaults.MaxResponseBytes ||
		cfg.MaxTokenBytes != defaults.MaxTokenBytes || cfg.AccessTokenHeader != defaults.AccessTokenHeader {
		t.Fatalf("blank values did not keep the defaults: %+v", cfg)
	}
}

// No name is guessed: whoever holds it in the identity provider would be an
// admin of the hub.
func TestLoad_AdminGroupsHaveNoDefault(t *testing.T) {
	guesses := []string{"cluster-admins", "admins", "admin", ""}
	for name, values := range map[string]map[string]string{
		"unset": nil, "empty": {"SCOUT_ADMIN_GROUPS": ""}, "commas only": {"SCOUT_ADMIN_GROUPS": " , ,"},
	} {
		cfg := Load(mapEnv(values))
		if len(cfg.AdminGroups) != 0 || cfg.IsAdminGroups(guesses) {
			t.Errorf("%s: admin groups %q", name, cfg.AdminGroups)
		}
		if err := cfg.RequireAdminGroups(); err == nil || !strings.Contains(err.Error(), "SCOUT_ADMIN_GROUPS") {
			t.Errorf("%s: %v, want the refusal to name the variable", name, err)
		}
	}
	named := Load(mapEnv(map[string]string{"SCOUT_ADMIN_GROUPS": " ops, ,sre"}))
	if err := named.RequireAdminGroups(); err != nil || !reflect.DeepEqual(named.AdminGroups, []string{"ops", "sre"}) {
		t.Errorf("admin groups = %q, %v", named.AdminGroups, err)
	}
}

func TestLoad_ViewerGroups(t *testing.T) {
	cases := map[string]struct {
		env  map[string]string
		want []string
	}{
		"unset keeps the default": {nil, []string{"viewers"}},
		"empty means none":        {map[string]string{"SCOUT_VIEWER_GROUPS": ""}, []string{}},
		"own values, trimmed":     {map[string]string{"SCOUT_VIEWER_GROUPS": " readonly , ,auditors"}, []string{"readonly", "auditors"}},
	}
	for name, tc := range cases {
		if got := Load(mapEnv(tc.env)).ViewerGroups; !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: viewer groups = %q, want %q", name, got, tc.want)
		}
	}
}

// The lenient settings keep their defaults on a malformed value, as the core's
// loader did.
func TestLoad_MalformedLenientValuesKeepDefaults(t *testing.T) {
	cfg, defaults := Load(mapEnv(map[string]string{
		"SCOUT_SESSION_TTL":           "abc",
		"SCOUT_INTROSPECTION_TIMEOUT": "x",
		"SCOUT_OIDC_ENABLED":          "yes",
	})), Default()
	if cfg.SessionTTL != defaults.SessionTTL || cfg.IntrospectionTimeout != defaults.IntrospectionTimeout || cfg.Enabled {
		t.Fatalf("malformed values: ttl %s, introspection %s, enabled %v; want the defaults",
			cfg.SessionTTL, cfg.IntrospectionTimeout, cfg.Enabled)
	}
}

func TestLoad_MalformedVerifierBoundsStayInvalid(t *testing.T) {
	for _, key := range []string{
		"SCOUT_OIDC_TOKEN_CACHE_TTL", "SCOUT_OIDC_TOKEN_CACHE_SIZE", "SCOUT_OIDC_HTTP_TIMEOUT",
		"SCOUT_OIDC_MAX_RESPONSE_BYTES", "SCOUT_OIDC_MAX_TOKEN_BYTES",
	} {
		cfg := Load(mapEnv(map[string]string{
			"SCOUT_OIDC_ISSUER": "https://issuer.example.com", "SCOUT_OIDC_AUDIENCE": "client", key: "malformed",
		}))
		if err := cfg.ValidateVerifier(); err == nil {
			t.Errorf("ValidateVerifier accepted malformed %s", key)
		}
	}
}

func TestValidate_Clamps(t *testing.T) {
	cfg := Default()
	cfg.IntrospectionTimeout = 100 * time.Millisecond
	cfg.AccessTokenHeader = ""
	cfg.SessionTTL = 10 * time.Second
	cfg.Validate()
	if cfg.IntrospectionTimeout != time.Second || cfg.AccessTokenHeader != "x-auth-request-access-token" ||
		cfg.SessionTTL != time.Minute || len(cfg.AdminGroups) != 0 {
		t.Fatalf("floors = %+v", cfg)
	}
	cfg.SessionTTL = 45 * time.Minute
	cfg.Validate()
	if cfg.SessionTTL != 30*time.Minute {
		t.Fatalf("cap = %v", cfg.SessionTTL)
	}
	cfg.SessionTTL = 10 * time.Minute
	cfg.Validate()
	if cfg.SessionTTL != 10*time.Minute {
		t.Fatalf("a valid session TTL changed: %v", cfg.SessionTTL)
	}
	if Load(mapEnv(map[string]string{"SCOUT_SESSION_TTL": "5s"})).SessionTTL != time.Minute {
		t.Fatal("Load does not clamp")
	}
}

func TestValidate_DoesNotRepairVerifierValues(t *testing.T) {
	cfg := Default()
	cfg.TokenCacheTTL, cfg.TokenCacheSize, cfg.HTTPTimeout, cfg.MaxResponseBytes, cfg.MaxTokenBytes = 0, 0, 0, 0, 0
	cfg.Validate()
	if err := cfg.ValidateVerifier(); err == nil {
		t.Fatal("Validate silently repaired invalid verifier settings")
	}
}

func TestValidateVerifier(t *testing.T) {
	valid := func() *Config {
		cfg := Default()
		cfg.Issuer = "https://issuer.example.com/tenant"
		cfg.Audience = "desktop, server"
		return cfg
	}
	tests := map[string]func(*Config){
		"missing issuer":            func(c *Config) { c.Issuer = "" },
		"relative issuer":           func(c *Config) { c.Issuer = "/tenant" },
		"issuer without hostname":   func(c *Config) { c.Issuer = "http://:80" },
		"issuer credentials":        func(c *Config) { c.Issuer = "https://user:secret@issuer.example.com" },
		"issuer query":              func(c *Config) { c.Issuer = "https://issuer.example.com?token=secret" },
		"missing audience":          func(c *Config) { c.Audience = "" },
		"empty audience element":    func(c *Config) { c.Audience = "desktop, ,server" },
		"invalid JWKS URL":          func(c *Config) { c.JWKSURL = "keys.example.com/jwks" },
		"JWKS URL without hostname": func(c *Config) { c.JWKSURL = "http://:80" },
		"empty email claim":         func(c *Config) { c.EmailClaim = " " },
		"empty groups claim":        func(c *Config) { c.GroupsClaim = " " },
		"zero cache TTL":            func(c *Config) { c.TokenCacheTTL = 0 },
		"negative cache size":       func(c *Config) { c.TokenCacheSize = -1 },
		"zero HTTP timeout":         func(c *Config) { c.HTTPTimeout = 0 },
		"zero response size":        func(c *Config) { c.MaxResponseBytes = 0 },
		"zero token size":           func(c *Config) { c.MaxTokenBytes = 0 },
	}
	if err := valid().ValidateVerifier(); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	var none *Config
	if err := none.ValidateVerifier(); err == nil {
		t.Fatal("nil config accepted")
	}
	for name, mutate := range tests {
		cfg := valid()
		mutate(cfg)
		if err := cfg.ValidateVerifier(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestValidateVerifier_DoesNotExposeConfiguredURL(t *testing.T) {
	cfg := Default()
	cfg.Issuer = "https://user:secret@issuer.example.com?token=sensitive"
	cfg.Audience = "client"
	err := cfg.ValidateVerifier()
	if err == nil {
		t.Fatal("ValidateVerifier returned nil error")
	}
	for _, secret := range []string{"user", "secret", "sensitive", cfg.Issuer} {
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("validation error exposed configured URL data: %q", err)
		}
	}
}

func TestIsAdmin(t *testing.T) {
	cfg := ForAdminGroups("cluster-admins", "admins")
	admin := identity.ContextWithIdentity(context.Background(), "a@example.com", []string{"developers", "admins"})
	user := identity.ContextWithIdentity(context.Background(), "u@example.com", []string{"developers", "viewers"})
	var none *Config
	switch {
	case !cfg.IsAdmin(admin):
		t.Error("a member of an admin group is not an admin")
	case cfg.IsAdmin(user):
		t.Error("a non-admin is an admin")
	case cfg.IsAdmin(context.Background()):
		t.Error("a caller without groups is an admin")
	case none.IsAdmin(admin) || none.IsAdminGroups([]string{"admins"}):
		t.Error("a nil config grants admin")
	case Default().IsAdmin(admin) || ForAdminGroups().IsAdmin(admin):
		t.Error("settings without an admin group grant admin")
	}
	custom := Load(mapEnv(map[string]string{"SCOUT_ADMIN_GROUPS": "ops"}))
	if !custom.IsAdminGroups([]string{"ops"}) || custom.IsAdminGroups([]string{"admins"}) {
		t.Error("the loaded admin groups are not the ones checked")
	}
}

func TestAdminVars_EveryReadVariableIsShownOrHidden(t *testing.T) {
	seen := map[string]bool{}
	Load(func(key string) (string, bool) {
		seen[key] = true
		return "", false
	})
	where := map[string]string{}
	place := func(name, list string) {
		if prev, dup := where[name]; dup {
			t.Errorf("%s is in %s and in %s", name, prev, list)
		}
		where[name] = list
	}
	for _, row := range adminVars {
		place(row.v.Name, "shown")
	}
	for _, block := range adminVarsHidden {
		for _, name := range block.names {
			place(name, "hidden ("+block.reason+")")
		}
	}
	for name := range seen {
		if _, ok := where[name]; !ok {
			t.Errorf("%s is read but neither shown nor hidden: add it to admin_vars.go or admin_vars_hidden_test.go", name)
		}
	}
	for name := range where {
		if !seen[name] {
			t.Errorf("%s is listed but Load does not read it", name)
		}
	}
}

func TestAdminVars_PassTheRegistryRulesAndMergeAtTheEndOfAccess(t *testing.T) {
	rows := Default().AdminVariables(mapEnv(nil))
	if err := adminvars.Check(rows); err != nil {
		t.Fatal(err)
	}
	defaults, err := config.Defaults()
	if err != nil {
		t.Fatal(err)
	}
	merged, err := adminvars.Merge(adminvars.Core(mapEnv(nil), defaults, defaults), rows)
	if err != nil {
		t.Fatalf("the registry refuses the rows: %v", err)
	}
	var names []string
	for _, v := range merged {
		names = append(names, v.Var.Name)
	}
	at := slices.Index(names, "SCOUT_ADMIN_GROUPS")
	if at < 1 || merged[at-1].Var.Group != adminvars.GroupAccess || merged[at+len(rows)].Var.Group == adminvars.GroupAccess {
		t.Errorf("the OIDC rows are not the last of %q: %v", adminvars.GroupAccess, names)
	}
}

func TestAdminVars_ValueDefaultAndAdjusted(t *testing.T) {
	cases := []struct {
		name, raw     string
		value         string
		inEnvironment bool
		adjusted      bool
	}{
		{"SCOUT_SESSION_TTL", "45m", "30m0s", true, true},
		{"SCOUT_ADMIN_GROUPS", " admins , devops ", "admins,devops", true, false},
		{"SCOUT_VIEWER_GROUPS", "", "", true, false},
		{"SCOUT_OIDC_GROUPS_CLAIM", "https://user:pw@idp/x", adminvars.Hidden, true, false},
	}
	for _, tc := range cases {
		env := mapEnv(map[string]string{tc.name: tc.raw})
		var got *adminvars.Row
		for _, v := range Load(env).AdminVariables(env) {
			if v.Var.Name == tc.name {
				got = &v
				break
			}
		}
		if got == nil {
			t.Fatalf("%s is not shown", tc.name)
		}
		if got.Value != tc.value || got.InEnvironment != tc.inEnvironment || got.Adjusted != tc.adjusted {
			t.Errorf("%s=%q: value %q in env %v adjusted %v, want %q %v %v",
				tc.name, tc.raw, got.Value, got.InEnvironment, got.Adjusted, tc.value, tc.inEnvironment, tc.adjusted)
		}
	}
	defaults := map[string]string{}
	for _, v := range Default().AdminVariables(mapEnv(nil)) {
		defaults[v.Var.Name] = v.DefaultValue
	}
	if defaults["SCOUT_SESSION_TTL"] != (5*time.Minute).String() || defaults["SCOUT_ADMIN_GROUPS"] != "" {
		t.Errorf("defaults = %v", defaults)
	}
}
