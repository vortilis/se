// config_test.go verifies the catalog settings: safe defaults,
// strict env parsing, every validation bound and the processes they apply to.
package catalogconfig

import (
	"strings"
	"testing"
	"time"

	"vortilis.com/vorpilot/internal/config"
)

// mapEnv is an environment holding exactly values.
func mapEnv(values map[string]string) config.EnvSource {
	return func(key string) (string, bool) {
		value, ok := values[key]
		return value, ok
	}
}

func TestDefault_IsValid(t *testing.T) {
	cfg := Default()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("defaults rejected: %v", err)
	}
	if cfg.ReadyTimeout >= readyTimeoutCeiling {
		t.Fatalf("default ready timeout %s must stay below %s", cfg.ReadyTimeout, readyTimeoutCeiling)
	}
	if cfg.RegistryClientMaxReceiveMessageBytes != 16*1024*1024 {
		t.Fatalf("default receive limit = %d, want 16 MiB", cfg.RegistryClientMaxReceiveMessageBytes)
	}
	if cfg.RegistryClientKeepaliveEnabled() {
		t.Fatal("registry client keepalive must be disabled by default")
	}
	if got := cfg.RegistryBackoffJitter(); got != 0.2 {
		t.Fatalf("default jitter fraction = %v, want 0.2", got)
	}
}

func TestLoad_ParsesExplicitValues(t *testing.T) {
	cfg, err := Load(mapEnv(map[string]string{
		"SCOUT_CATALOG_READY_TIMEOUT":                    "3s",
		"SCOUT_CATALOG_DELTA_BUFFER_SIZE":                "2048",
		"SCOUT_CATALOG_REGISTRY_BACKOFF_MIN":             "500ms",
		"SCOUT_CATALOG_REGISTRY_BACKOFF_MAX":             "2m",
		"SCOUT_CATALOG_REGISTRY_BACKOFF_JITTER_PERCENT":  "35",
		"SCOUT_AGENT_REGISTRY_MAX_RECEIVE_MESSAGE_BYTES": "8388608",
		"SCOUT_AGENT_REGISTRY_KEEPALIVE_TIME":            "6m",
		"SCOUT_AGENT_REGISTRY_KEEPALIVE_TIMEOUT":         "15s",
		"SCOUT_CATALOG_DISCOVERY_PARALLELISM":            "8",
		"SCOUT_CATALOG_DISCOVERY_RETRY_MIN":              "250ms",
		"SCOUT_CATALOG_DISCOVERY_RETRY_MAX":              "5m",
	}))
	if err != nil {
		t.Fatal(err)
	}
	want := *Default() // health settings keep their defaults here
	want.ReadyTimeout = 3 * time.Second
	want.DeltaBufferSize = 2048
	want.RegistryBackoffMin = 500 * time.Millisecond
	want.RegistryBackoffMax = 2 * time.Minute
	want.RegistryBackoffJitterPercent = 35
	want.RegistryClientMaxReceiveMessageBytes = 8 * 1024 * 1024
	want.RegistryClientKeepaliveTime = 6 * time.Minute
	want.RegistryClientKeepaliveTimeout = 15 * time.Second
	want.DiscoveryParallelism = 8
	want.DiscoveryRetryMin = 250 * time.Millisecond
	want.DiscoveryRetryMax = 5 * time.Minute
	if *cfg != want {
		t.Fatalf("config = %+v, want %+v", *cfg, want)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("explicit valid values rejected: %v", err)
	}
}

func TestLoad_RejectsMalformedValues(t *testing.T) {
	for key, raw := range map[string]string{
		"SCOUT_CATALOG_READY_TIMEOUT":                    "soon",
		"SCOUT_CATALOG_DELTA_BUFFER_SIZE":                "big",
		"SCOUT_CATALOG_REGISTRY_BACKOFF_JITTER_PERCENT":  "0.2",
		"SCOUT_AGENT_REGISTRY_MAX_RECEIVE_MESSAGE_BYTES": "16MiB",
		"SCOUT_AGENT_REGISTRY_KEEPALIVE_TIME":            "often",
		"SCOUT_CATALOG_DISCOVERY_PARALLELISM":            "many",
		"SCOUT_CATALOG_DISCOVERY_RETRY_MIN":              "fast",
		"SCOUT_CATALOG_DISCOVERY_RETRY_MAX":              "later",
		"SCOUT_CATALOG_HEALTH_DEGRADED_AFTER":            "two",
	} {
		t.Run(key, func(t *testing.T) {
			if _, err := Load(mapEnv(map[string]string{key: raw})); err == nil || !strings.Contains(err.Error(), key) {
				t.Fatalf("malformed %s error = %v", key, err)
			}
		})
	}
}

func TestValidateBounds(t *testing.T) {
	tests := map[string]struct {
		mutate  func(*Config)
		wantErr string // empty = valid
	}{
		"ready timeout zero":          {func(c *Config) { c.ReadyTimeout = 0 }, "SCOUT_CATALOG_READY_TIMEOUT"},
		"ready timeout at ceiling":    {func(c *Config) { c.ReadyTimeout = 10 * time.Second }, "SCOUT_CATALOG_READY_TIMEOUT"},
		"ready timeout below ceiling": {func(c *Config) { c.ReadyTimeout = 10*time.Second - time.Millisecond }, ""},
		"delta buffer zero":           {func(c *Config) { c.DeltaBufferSize = 0 }, "SCOUT_CATALOG_DELTA_BUFFER_SIZE"},
		"delta buffer above max":      {func(c *Config) { c.DeltaBufferSize = maxDeltaBufferSize + 1 }, "SCOUT_CATALOG_DELTA_BUFFER_SIZE"},
		"backoff min below floor":     {func(c *Config) { c.RegistryBackoffMin = 99 * time.Millisecond }, "SCOUT_CATALOG_REGISTRY_BACKOFF_MIN"},
		"backoff min above ceiling": {func(c *Config) {
			c.RegistryBackoffMin = 2 * time.Minute
			c.RegistryBackoffMax = 3 * time.Minute
		}, "SCOUT_CATALOG_REGISTRY_BACKOFF_MIN"},
		"backoff max below min":      {func(c *Config) { c.RegistryBackoffMax = c.RegistryBackoffMin - time.Millisecond }, "SCOUT_CATALOG_REGISTRY_BACKOFF_MAX"},
		"backoff max above ceiling":  {func(c *Config) { c.RegistryBackoffMax = 11 * time.Minute }, "SCOUT_CATALOG_REGISTRY_BACKOFF_MAX"},
		"backoff max equals min":     {func(c *Config) { c.RegistryBackoffMax = c.RegistryBackoffMin }, ""},
		"jitter negative":            {func(c *Config) { c.RegistryBackoffJitterPercent = -1 }, "JITTER_PERCENT"},
		"jitter 100":                 {func(c *Config) { c.RegistryBackoffJitterPercent = 100 }, "JITTER_PERCENT"},
		"jitter 0":                   {func(c *Config) { c.RegistryBackoffJitterPercent = 0 }, ""},
		"receive limit below 4 MiB":  {func(c *Config) { c.RegistryClientMaxReceiveMessageBytes = 4*1024*1024 - 1 }, "MAX_RECEIVE_MESSAGE_BYTES"},
		"receive limit above 16 MiB": {func(c *Config) { c.RegistryClientMaxReceiveMessageBytes = 16*1024*1024 + 1 }, "MAX_RECEIVE_MESSAGE_BYTES"},
		"receive limit 4 MiB":        {func(c *Config) { c.RegistryClientMaxReceiveMessageBytes = 4 * 1024 * 1024 }, ""},
		"keepalive negative":         {func(c *Config) { c.RegistryClientKeepaliveTime = -time.Second }, "KEEPALIVE_TIME"},
		"keepalive below server min": {func(c *Config) { c.RegistryClientKeepaliveTime = 5*time.Minute - time.Second }, "KEEPALIVE_TIME"},
		"keepalive at server min":    {func(c *Config) { c.RegistryClientKeepaliveTime = 5 * time.Minute }, ""},
		"keepalive timeout zero": {func(c *Config) {
			c.RegistryClientKeepaliveTime = 5 * time.Minute
			c.RegistryClientKeepaliveTimeout = 0
		}, "KEEPALIVE_TIMEOUT"},
		"keepalive timeout above max": {func(c *Config) {
			c.RegistryClientKeepaliveTime = 5 * time.Minute
			c.RegistryClientKeepaliveTimeout = 2 * time.Minute
		}, "KEEPALIVE_TIMEOUT"},
		"disabled keepalive ignores timeout": {func(c *Config) { c.RegistryClientKeepaliveTimeout = 0 }, ""},
		"discovery parallelism zero":         {func(c *Config) { c.DiscoveryParallelism = 0 }, "SCOUT_CATALOG_DISCOVERY_PARALLELISM"},
		"discovery parallelism above max": {func(c *Config) {
			c.DiscoveryParallelism = maxDiscoveryParallelism + 1
		}, "SCOUT_CATALOG_DISCOVERY_PARALLELISM"},
		"discovery parallelism at max": {func(c *Config) { c.DiscoveryParallelism = maxDiscoveryParallelism }, ""},
		"discovery retry min below floor": {func(c *Config) {
			c.DiscoveryRetryMin = minDiscoveryRetry - time.Millisecond
		}, "SCOUT_CATALOG_DISCOVERY_RETRY_MIN"},
		"discovery retry min above ceiling": {func(c *Config) {
			c.DiscoveryRetryMin = 2 * time.Minute
			c.DiscoveryRetryMax = 3 * time.Minute
		}, "SCOUT_CATALOG_DISCOVERY_RETRY_MIN"},
		"discovery retry max below min": {func(c *Config) {
			c.DiscoveryRetryMax = c.DiscoveryRetryMin - time.Millisecond
		}, "SCOUT_CATALOG_DISCOVERY_RETRY_MAX"},
		"discovery retry max above ceiling": {func(c *Config) { c.DiscoveryRetryMax = 11 * time.Minute }, "SCOUT_CATALOG_DISCOVERY_RETRY_MAX"},
		"discovery retry max equals min":    {func(c *Config) { c.DiscoveryRetryMax = c.DiscoveryRetryMin }, ""},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			cfg := Default()
			tc.mutate(cfg)
			err := cfg.Validate()
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("valid config rejected: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %v, want mention of %s", err, tc.wantErr)
			}
		})
	}
	var nilCfg *Config
	if err := nilCfg.Validate(); err == nil {
		t.Fatal("nil catalog config accepted")
	}
}

// TestApplies: VorPilot Server's Scout validates the settings; Desktop
// (embedded) and VorPilot Server CE never run the catalog.
func TestApplies(t *testing.T) {
	for _, tc := range []struct {
		name     string
		core     *config.Config
		expected bool
	}{
		{"nil", nil, false},
		{"Server", &config.Config{LicensingRequired: true}, true},
		{"Server CE", &config.Config{}, false},
		{"embedded", &config.Config{Embedded: true, LicensingRequired: true}, false},
	} {
		if got := Applies(tc.core); got != tc.expected {
			t.Errorf("%s: Applies = %v, want %v", tc.name, got, tc.expected)
		}
	}
}
