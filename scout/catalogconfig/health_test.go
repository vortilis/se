// health_test.go verifies the agent-cluster health settings, the
// connected and review intervals among them: defaults, strict env
// parsing and every bound, including the relations between the timers.
package catalogconfig

import (
	"strings"
	"testing"
	"time"
)

func TestHealthDefaults(t *testing.T) {
	cfg := Default()
	if err := cfg.validateHealth(); err != nil {
		t.Fatalf("defaults rejected: %v", err)
	}
	got := []any{cfg.HealthInterval, cfg.HealthRetryInterval, cfg.HealthDegradedAfter, cfg.HealthUnhealthyAfter,
		cfg.HealthFreshness, cfg.HealthProbeTimeout, cfg.HealthParallelism, cfg.HealthManualMinInterval,
		cfg.HealthConnectedInterval, cfg.HealthReviewInterval}
	want := []any{60 * time.Second, 10 * time.Second, 2, time.Minute, 7 * time.Minute, 5 * time.Second, 4, 5 * time.Second,
		5 * time.Minute, 15 * time.Minute}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("default %d = %v, want %v", i, got[i], want[i])
		}
	}
}

// The census follows the retry interval, but never below the interval floor.
func TestTunnelCensusInterval(t *testing.T) {
	cfg := Default()
	if got := cfg.TunnelCensusInterval(); got != 10*time.Second {
		t.Fatalf("default census interval = %s, want the retry interval", got)
	}
	cfg.HealthRetryInterval = time.Second
	if got := cfg.TunnelCensusInterval(); got != minHealthInterval {
		t.Fatalf("census interval at a 1s retry = %s, want %s", got, minHealthInterval)
	}
}

func TestHealthFromEnv(t *testing.T) {
	cfg, err := Load(mapEnv(map[string]string{
		"SCOUT_CATALOG_HEALTH_INTERVAL":            "2m",
		"SCOUT_CATALOG_HEALTH_RETRY_INTERVAL":      "15s",
		"SCOUT_CATALOG_HEALTH_DEGRADED_AFTER":      "3",
		"SCOUT_CATALOG_HEALTH_UNHEALTHY_AFTER":     "10m",
		"SCOUT_CATALOG_HEALTH_FRESHNESS":           "5m",
		"SCOUT_CATALOG_HEALTH_PROBE_TIMEOUT":       "8s",
		"SCOUT_CATALOG_HEALTH_PARALLELISM":         "8",
		"SCOUT_CATALOG_HEALTH_MANUAL_MIN_INTERVAL": "3s",
		"SCOUT_CATALOG_HEALTH_CONNECTED_INTERVAL":  "4m",
		"SCOUT_CATALOG_HEALTH_REVIEW_INTERVAL":     "30m",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.HealthInterval != 2*time.Minute || cfg.HealthRetryInterval != 15*time.Second || cfg.HealthDegradedAfter != 3 ||
		cfg.HealthUnhealthyAfter != 10*time.Minute || cfg.HealthFreshness != 5*time.Minute ||
		cfg.HealthProbeTimeout != 8*time.Second || cfg.HealthParallelism != 8 || cfg.HealthManualMinInterval != 3*time.Second ||
		cfg.HealthConnectedInterval != 4*time.Minute || cfg.HealthReviewInterval != 30*time.Minute {
		t.Fatalf("health settings = %+v", cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("explicit valid values rejected: %v", err)
	}
}

// A configuration valid before CONNECTED_INTERVAL and REVIEW_INTERVAL existed
// stays valid: the unset ones follow the set ones.
func TestHealthCadenceDerivedFromOlderSettings(t *testing.T) {
	for _, tt := range []struct {
		name                         string
		env                          map[string]string
		connected, review, freshness time.Duration
	}{
		{"nothing set", nil, 5 * time.Minute, 15 * time.Minute, 7 * time.Minute},
		{"interval raised", map[string]string{"SCOUT_CATALOG_HEALTH_INTERVAL": "10m", "SCOUT_CATALOG_HEALTH_FRESHNESS": "15m"},
			10 * time.Minute, 15 * time.Minute, 15 * time.Minute},
		{"interval above the review default", map[string]string{"SCOUT_CATALOG_HEALTH_INTERVAL": "20m"},
			20 * time.Minute, 20 * time.Minute, 22 * time.Minute},
		{"old freshness pinned", map[string]string{"SCOUT_CATALOG_HEALTH_FRESHNESS": "3m"},
			3*time.Minute - 11*time.Second, 15 * time.Minute, 3 * time.Minute},
		{"freshness pinned tight to interval", map[string]string{"SCOUT_CATALOG_HEALTH_FRESHNESS": "71s"},
			time.Minute, 15 * time.Minute, 71 * time.Second},
		{"connected set", map[string]string{"SCOUT_CATALOG_HEALTH_CONNECTED_INTERVAL": "10m"},
			10 * time.Minute, 15 * time.Minute, 12 * time.Minute},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := Load(mapEnv(tt.env))
			if err != nil {
				t.Fatal(err)
			}
			if cfg.HealthConnectedInterval != tt.connected || cfg.HealthReviewInterval != tt.review || cfg.HealthFreshness != tt.freshness {
				t.Fatalf("connected %s review %s freshness %s, want %s %s %s", cfg.HealthConnectedInterval, cfg.HealthReviewInterval,
					cfg.HealthFreshness, tt.connected, tt.review, tt.freshness)
			}
			if err := cfg.Validate(); err != nil {
				t.Fatalf("a configuration valid before is refused: %v", err)
			}
		})
	}
}

func TestHealthBounds(t *testing.T) {
	for _, tt := range []struct {
		name   string
		mutate func(*Config)
		key    string
	}{
		{"interval below floor", func(c *Config) { c.HealthInterval = time.Second }, "SCOUT_CATALOG_HEALTH_INTERVAL"},
		{"interval above ceiling", func(c *Config) { c.HealthInterval = 2 * time.Hour }, "SCOUT_CATALOG_HEALTH_INTERVAL"},
		{"retry above interval", func(c *Config) { c.HealthRetryInterval = 2 * time.Minute }, "SCOUT_CATALOG_HEALTH_RETRY_INTERVAL"},
		{"retry below floor", func(c *Config) { c.HealthRetryInterval = 100 * time.Millisecond }, "SCOUT_CATALOG_HEALTH_RETRY_INTERVAL"},
		{"degraded after zero", func(c *Config) { c.HealthDegradedAfter = 0 }, "SCOUT_CATALOG_HEALTH_DEGRADED_AFTER"},
		{"degraded after too many", func(c *Config) { c.HealthDegradedAfter = 11 }, "SCOUT_CATALOG_HEALTH_DEGRADED_AFTER"},
		{"unhealthy not above retry", func(c *Config) { c.HealthUnhealthyAfter = c.HealthRetryInterval }, "SCOUT_CATALOG_HEALTH_UNHEALTHY_AFTER"},
		{"freshness within the connected interval plus a build and a probe", func(c *Config) {
			c.HealthFreshness = c.HealthConnectedInterval + 2*c.HealthProbeTimeout
		}, "SCOUT_CATALOG_HEALTH_FRESHNESS"},
		{"connected interval below interval", func(c *Config) { c.HealthConnectedInterval = 30 * time.Second }, "SCOUT_CATALOG_HEALTH_CONNECTED_INTERVAL"},
		{"connected interval above ceiling", func(c *Config) { c.HealthConnectedInterval = 2 * time.Hour }, "SCOUT_CATALOG_HEALTH_CONNECTED_INTERVAL"},
		{"review interval below interval", func(c *Config) { c.HealthReviewInterval = 30 * time.Second }, "SCOUT_CATALOG_HEALTH_REVIEW_INTERVAL"},
		{"review interval above a day", func(c *Config) { c.HealthReviewInterval = 25 * time.Hour }, "SCOUT_CATALOG_HEALTH_REVIEW_INTERVAL"},
		{"probe timeout above Envoy room", func(c *Config) { c.HealthProbeTimeout = 15 * time.Second }, "SCOUT_CATALOG_HEALTH_PROBE_TIMEOUT"},
		{"parallelism zero", func(c *Config) { c.HealthParallelism = 0 }, "SCOUT_CATALOG_HEALTH_PARALLELISM"},
		{"manual interval above interval", func(c *Config) { c.HealthManualMinInterval = 2 * time.Minute }, "SCOUT_CATALOG_HEALTH_MANUAL_MIN_INTERVAL"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Default()
			tt.mutate(cfg)
			err := cfg.Validate()
			if err == nil || !strings.Contains(err.Error(), tt.key) {
				t.Fatalf("Validate() = %v, want an error naming %s", err, tt.key)
			}
		})
	}
}
