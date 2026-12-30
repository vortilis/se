// config_test.go verifies the leader election settings: defaults, lenient env
// reading (malformed and non-positive keep the default), the clamping of
// combinations client-go would refuse, and that every variable Load reads is
// hidden from the Admins area on purpose.
package leaderconfig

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

func TestDefault(t *testing.T) {
	want := Config{
		LeaseDuration: 15 * time.Second, RenewDeadline: 10 * time.Second, RetryPeriod: time.Second,
		PodLabelTimeout: 3 * time.Second, LabelReconcileInterval: 10 * time.Second,
	}
	if got := *Default(); got != want {
		t.Fatalf("defaults = %+v, want %+v", got, want)
	}
}

func TestLoad(t *testing.T) {
	defaults := *Default()
	for _, tt := range []struct {
		name string
		env  map[string]string
		want func(c *Config)
	}{
		{"defaults when env not set", nil, func(*Config) {}},
		{"custom values", map[string]string{
			"SCOUT_LEADER_LEASE_DURATION":           "30s",
			"SCOUT_LEADER_RENEW_DEADLINE":           "20s",
			"SCOUT_LEADER_RETRY_PERIOD":             "4s",
			"SCOUT_LEADER_POD_LABEL_TIMEOUT":        "5s",
			"SCOUT_LEADER_LABEL_RECONCILE_INTERVAL": "15s",
		}, func(c *Config) {
			*c = Config{
				LeaseDuration: 30 * time.Second, RenewDeadline: 20 * time.Second, RetryPeriod: 4 * time.Second,
				PodLabelTimeout: 5 * time.Second, LabelReconcileInterval: 15 * time.Second,
			}
		}},
		{"partial override", map[string]string{"SCOUT_LEADER_LEASE_DURATION": "20s"}, func(c *Config) {
			c.LeaseDuration = 20 * time.Second
		}},
		{"malformed keeps the defaults", map[string]string{
			"SCOUT_LEADER_LEASE_DURATION":           "not-a-duration",
			"SCOUT_LEADER_RENEW_DEADLINE":           "xyz",
			"SCOUT_LEADER_RETRY_PERIOD":             "abc",
			"SCOUT_LEADER_POD_LABEL_TIMEOUT":        "invalid",
			"SCOUT_LEADER_LABEL_RECONCILE_INTERVAL": "invalid",
		}, func(*Config) {}},
		{"non-positive keeps the defaults", map[string]string{
			"SCOUT_LEADER_POD_LABEL_TIMEOUT":        "0s",
			"SCOUT_LEADER_LABEL_RECONCILE_INTERVAL": "-5s",
		}, func(*Config) {}},
		{"lease not above renew is clamped", map[string]string{
			"SCOUT_LEADER_LEASE_DURATION": "10s",
			"SCOUT_LEADER_RENEW_DEADLINE": "10s",
		}, func(*Config) {}},
		{"renew not above 1.2 x retry clamps the retry", map[string]string{
			"SCOUT_LEADER_LEASE_DURATION": "20s",
			"SCOUT_LEADER_RENEW_DEADLINE": "5s",
			"SCOUT_LEADER_RETRY_PERIOD":   "5s",
		}, func(c *Config) {
			c.LeaseDuration = 20 * time.Second
			c.RenewDeadline = 5 * time.Second
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			want := defaults
			tt.want(&want)
			if got := *Load(mapEnv(tt.env)); got != want {
				t.Fatalf("Load = %+v, want %+v", got, want)
			}
		})
	}
}

func TestAdminVars_EveryReadVariableIsHidden(t *testing.T) {
	seen := map[string]bool{}
	Load(func(key string) (string, bool) {
		seen[key] = true
		return "", false
	})
	hidden := map[string]bool{}
	for _, block := range adminVarsHidden {
		for _, name := range block.names {
			hidden[name] = true
		}
	}
	for name := range seen {
		if !strings.HasPrefix(name, "SCOUT_LEADER_") {
			t.Errorf("%s: leaderconfig reads only SCOUT_LEADER_*", name)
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
