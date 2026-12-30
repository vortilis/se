// config_test.go verifies the visibility policy store settings: defaults,
// strict env parsing, every validation bound (retry floor / ceilings,
// MAX >= MIN, WRITE_TIMEOUT <= 5s) and that every variable Load reads
// is hidden from the Admins area on purpose.
package visibilityconfig

import (
	"strings"
	"testing"
	"time"

	"vortilis.com/vorpilot/internal/config"
)

func mapEnv(values map[string]string) config.EnvSource {
	return func(key string) (string, bool) {
		value, ok := values[key]
		return value, ok
	}
}

func TestDefault_IsValid(t *testing.T) {
	cfg := Default()
	want := Config{WatchRetryMin: time.Second, WatchRetryMax: 30 * time.Second, WriteTimeout: 2 * time.Second}
	if *cfg != want {
		t.Fatalf("defaults = %+v, want %+v", *cfg, want)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("defaults rejected: %v", err)
	}
}

func TestLoad_ParsesExplicitValues(t *testing.T) {
	cfg, err := Load(mapEnv(map[string]string{
		"SCOUT_CLUSTER_VISIBILITY_WATCH_RETRY_MIN": "250ms",
		"SCOUT_CLUSTER_VISIBILITY_WATCH_RETRY_MAX": "2m",
		"SCOUT_CLUSTER_VISIBILITY_WRITE_TIMEOUT":   "5s",
	}))
	if err != nil {
		t.Fatal(err)
	}
	want := Config{WatchRetryMin: 250 * time.Millisecond, WatchRetryMax: 2 * time.Minute, WriteTimeout: 5 * time.Second}
	if *cfg != want {
		t.Fatalf("config = %+v, want %+v", *cfg, want)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("explicit valid values rejected: %v", err)
	}
}

func TestLoad_RejectsMalformedValues(t *testing.T) {
	for _, key := range []string{
		"SCOUT_CLUSTER_VISIBILITY_WATCH_RETRY_MIN",
		"SCOUT_CLUSTER_VISIBILITY_WATCH_RETRY_MAX",
		"SCOUT_CLUSTER_VISIBILITY_WRITE_TIMEOUT",
	} {
		t.Run(key, func(t *testing.T) {
			if _, err := Load(mapEnv(map[string]string{key: "soon"})); err == nil || !strings.Contains(err.Error(), key) {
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
		"retry min zero":        {func(c *Config) { c.WatchRetryMin = 0 }, "SCOUT_CLUSTER_VISIBILITY_WATCH_RETRY_MIN"},
		"retry min below floor": {func(c *Config) { c.WatchRetryMin = 99 * time.Millisecond }, "SCOUT_CLUSTER_VISIBILITY_WATCH_RETRY_MIN"},
		"retry min at floor":    {func(c *Config) { c.WatchRetryMin = 100 * time.Millisecond }, ""},
		"retry min above ceiling": {func(c *Config) {
			c.WatchRetryMin = 2 * time.Minute
			c.WatchRetryMax = 3 * time.Minute
		}, "SCOUT_CLUSTER_VISIBILITY_WATCH_RETRY_MIN"},
		"retry max below min": {func(c *Config) {
			c.WatchRetryMax = c.WatchRetryMin - time.Millisecond
		}, "SCOUT_CLUSTER_VISIBILITY_WATCH_RETRY_MAX"},
		"retry max equals min":      {func(c *Config) { c.WatchRetryMax = c.WatchRetryMin }, ""},
		"retry max above ceiling":   {func(c *Config) { c.WatchRetryMax = 11 * time.Minute }, "SCOUT_CLUSTER_VISIBILITY_WATCH_RETRY_MAX"},
		"write timeout zero":        {func(c *Config) { c.WriteTimeout = 0 }, "SCOUT_CLUSTER_VISIBILITY_WRITE_TIMEOUT"},
		"write timeout negative":    {func(c *Config) { c.WriteTimeout = -time.Second }, "SCOUT_CLUSTER_VISIBILITY_WRITE_TIMEOUT"},
		"write timeout at 5s":       {func(c *Config) { c.WriteTimeout = 5 * time.Second }, ""},
		"write timeout above 5s":    {func(c *Config) { c.WriteTimeout = 5*time.Second + time.Millisecond }, "SCOUT_CLUSTER_VISIBILITY_WRITE_TIMEOUT"},
		"write timeout millisecond": {func(c *Config) { c.WriteTimeout = time.Millisecond }, ""},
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
		t.Fatal("nil cluster visibility config accepted")
	}
}

func TestAdminVars_EveryReadVariableIsHidden(t *testing.T) {
	seen := map[string]bool{}
	if _, err := Load(func(key string) (string, bool) {
		seen[key] = true
		return "", false
	}); err != nil {
		t.Fatalf("Load(empty): %v", err)
	}
	hidden := map[string]bool{}
	for _, block := range adminVarsHidden {
		for _, name := range block.names {
			hidden[name] = true
		}
	}
	for name := range seen {
		if !strings.HasPrefix(name, "SCOUT_CLUSTER_VISIBILITY_") {
			t.Errorf("%s: visibilityconfig reads only SCOUT_CLUSTER_VISIBILITY_*", name)
		}
		if !hidden[name] {
			t.Errorf("%s is read but not listed in admin_vars_hidden_test.go", name)
		}
	}
	for name := range hidden {
		if !seen[name] {
			t.Errorf("%s is listed but Load does not read it", name)
		}
	}
}
