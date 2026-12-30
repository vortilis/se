// config_test.go verifies kubectl access's settings: defaults, strict env
// parsing, the validation bounds, and that the kube-proxy process is refused
// in VorPilot Server CE, in embedded Scout and with kubectl access off.
package kubeaccessconfig

import (
	"strings"
	"testing"
	"time"

	"vortilis.com/vorpilot/internal/config"
)

func mapEnv(values map[string]string) config.EnvSource {
	return func(key string) (string, bool) {
		v, ok := values[key]
		return v, ok
	}
}

func TestDefault_IsValidAndOff(t *testing.T) {
	cfg := Default()
	if cfg.Enabled {
		t.Fatal("kubectl access must be off by default")
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("defaults rejected: %v", err)
	}
	// "Last used" in Settings lags kubectl by at most this.
	if cfg.LastUsedWriteInterval != 5*time.Minute {
		t.Fatalf("last-use write interval = %v, want 5m", cfg.LastUsedWriteInterval)
	}
}

func TestLoad_ParsesExplicitValues(t *testing.T) {
	cfg, err := Load(mapEnv(map[string]string{
		"SCOUT_KUBE_ACCESS_ENABLED":               "true",
		"SCOUT_KUBE_ACCESS_LISTEN_ADDRESS":        "0.0.0.0:9443",
		"SCOUT_KUBE_ACCESS_MAX_REQUESTS_PER_USER": "64",
		"SCOUT_KUBE_ACCESS_MAX_STREAMS_PER_USER":  "8",
		"SCOUT_KUBE_ACCESS_ID_TOKEN_MAX_AGE":      "30m",
		"SCOUT_KUBE_ACCESS_TRUSTED_HOPS":          "2",
		"SCOUT_KUBE_ACCESS_CA_FILE":               "/etc/ca.pem",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Enabled || cfg.ListenAddress != "0.0.0.0:9443" || cfg.MaxRequestsPerUser != 64 ||
		cfg.MaxStreamsPerUser != 8 || cfg.IDTokenMaxAge != 30*time.Minute || cfg.TrustedProxyHops != 2 ||
		cfg.CAFile != "/etc/ca.pem" {
		t.Fatalf("config = %+v", *cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("explicit valid values rejected: %v", err)
	}
}

func TestLoad_RejectsMalformedValues(t *testing.T) {
	for key, value := range map[string]string{
		"SCOUT_KUBE_ACCESS_ENABLED":               "maybe",
		"SCOUT_KUBE_ACCESS_READ_HEADER_TIMEOUT":   "soon",
		"SCOUT_KUBE_ACCESS_MAX_REQUESTS_PER_USER": "many",
		"SCOUT_KUBE_ACCESS_GC_INTERVAL":           "often",
	} {
		t.Run(key, func(t *testing.T) {
			if _, err := Load(mapEnv(map[string]string{key: value})); err == nil || !strings.Contains(err.Error(), key) {
				t.Fatalf("malformed %s error = %v", key, err)
			}
		})
	}
}

func TestValidate_Bounds(t *testing.T) {
	tests := map[string]struct {
		mutate  func(*Config)
		wantErr string
	}{
		"listen address is a URL":           {func(c *Config) { c.ListenAddress = "http://0.0.0.0:8080" }, "SCOUT_KUBE_ACCESS_LISTEN_ADDRESS"},
		"header timeout too short":          {func(c *Config) { c.ReadHeaderTimeout = 100 * time.Millisecond }, "SCOUT_KUBE_ACCESS_READ_HEADER_TIMEOUT"},
		"no requests per user":              {func(c *Config) { c.MaxRequestsPerUser = 0 }, "SCOUT_KUBE_ACCESS_MAX_REQUESTS_PER_USER"},
		"streams above requests":            {func(c *Config) { c.MaxStreamsPerUser = c.MaxRequestsPerUser + 1 }, "SCOUT_KUBE_ACCESS_MAX_STREAMS_PER_USER"},
		"no streams per replica":            {func(c *Config) { c.MaxStreams = 0 }, "SCOUT_KUBE_ACCESS_MAX_STREAMS"},
		"transport cache too large":         {func(c *Config) { c.TransportCacheSize = 5000 }, "SCOUT_KUBE_ACCESS_TRANSPORT_CACHE_SIZE"},
		"no trusted hop":                    {func(c *Config) { c.TrustedProxyHops = 0 }, "SCOUT_KUBE_ACCESS_TRUSTED_HOPS"},
		"last-used writes too often":        {func(c *Config) { c.LastUsedWriteInterval = time.Second }, "SCOUT_KUBE_ACCESS_LAST_USED_WRITE_INTERVAL"},
		"miss lookups unbounded":            {func(c *Config) { c.MissLookupQPS = 1000 }, "SCOUT_KUBE_ACCESS_MISS_LOOKUP_QPS"},
		"no tokens per user":                {func(c *Config) { c.MaxTokensPerUser = 0 }, "SCOUT_KUBE_ACCESS_MAX_TOKENS_PER_USER"},
		"ID token age below cookie refresh": {func(c *Config) { c.IDTokenMaxAge = time.Minute }, "SCOUT_KUBE_ACCESS_ID_TOKEN_MAX_AGE"},
		"GC too often":                      {func(c *Config) { c.GCInterval = time.Second }, "SCOUT_KUBE_ACCESS_GC_INTERVAL"},
		"empty grant grace too short":       {func(c *Config) { c.EmptyGrantGrace = time.Second }, "SCOUT_KUBE_ACCESS_EMPTY_GRANT_GRACE"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			cfg := Default()
			tc.mutate(cfg)
			if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("Validate() = %v, want error naming %s", err, tc.wantErr)
			}
		})
	}
	var nilConfig *Config
	if err := nilConfig.Validate(); err == nil {
		t.Fatal("nil config accepted")
	}
}

func TestValidateProxy_RefusedWhereItWouldNotImpersonate(t *testing.T) {
	server := func() *config.Config {
		return &config.Config{ProcessRole: Role, LicensingRequired: true}
	}
	enabled := Default()
	enabled.Enabled = true
	if err := enabled.ValidateProxy(server()); err != nil {
		t.Fatalf("VorPilot Server's process rejected: %v", err)
	}
	ce := server()
	ce.LicensingRequired = false
	if err := enabled.ValidateProxy(ce); err == nil || !strings.Contains(err.Error(), "Server CE") {
		t.Fatalf("Server CE error = %v", err)
	}
	embedded := server()
	embedded.Embedded = true
	if err := enabled.ValidateProxy(embedded); err == nil || !strings.Contains(err.Error(), "embedded") {
		t.Fatalf("embedded error = %v", err)
	}
	if err := Default().ValidateProxy(server()); err == nil || !strings.Contains(err.Error(), "SCOUT_KUBE_ACCESS_ENABLED") {
		t.Fatalf("disabled error = %v", err)
	}
	broken := *enabled
	broken.MaxStreams = 0
	if err := broken.ValidateProxy(server()); err == nil || !strings.Contains(err.Error(), "SCOUT_KUBE_ACCESS_MAX_STREAMS") {
		t.Fatalf("out-of-bounds error = %v", err)
	}
	if err := enabled.ValidateProxy(nil); err == nil {
		t.Fatal("no Scout configuration accepted")
	}
}

func TestApplies_OnlyTheStandaloneScoutOfServer(t *testing.T) {
	for name, tc := range map[string]struct {
		cfg  config.Config
		want bool
	}{
		"Server":    {config.Config{LicensingRequired: true}, true},
		"Server CE": {config.Config{}, false},
		"embedded":  {config.Config{Embedded: true, LicensingRequired: true}, false},
	} {
		if got := Applies(&tc.cfg); got != tc.want {
			t.Errorf("%s: Applies = %v, want %v", name, got, tc.want)
		}
	}
}

func TestIsRole(t *testing.T) {
	if !IsRole(&config.Config{ProcessRole: Role}) || IsRole(&config.Config{ProcessRole: config.ProcessRoleDefault}) || IsRole(nil) {
		t.Fatal("IsRole answers for another role")
	}
}
