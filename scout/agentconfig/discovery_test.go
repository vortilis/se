// discovery_test.go pins the agent-cluster discovery timing: the core's
// defaults, explicit values, and lenient reading (malformed and non-positive
// keep the default).
package agentconfig

import (
	"testing"
	"time"

	"vortilis.com/vorpilot/internal/config"
)

func TestDiscoveryConfig_DefaultsAreTheCores(t *testing.T) {
	core := config.DefaultLifecycleConfig().ClusterManager
	want := DiscoveryConfig{
		MissRefreshInterval: core.RemoteDiscoveryMissRefreshInterval, MaxAge: core.RemoteDiscoveryMaxAge, IdleTTL: core.RemoteDiscoveryIdleTTL,
	}
	if got := DefaultDiscoveryConfig(); got != want || got.MissRefreshInterval <= 0 || got.MaxAge <= 0 || got.IdleTTL <= 0 {
		t.Fatalf("defaults = %+v, want the core's positive %+v", got, want)
	}
	if got := LoadDiscoveryConfig(settingsEnv(nil)); got != want {
		t.Fatalf("empty environment = %+v, want %+v", got, want)
	}
}

func TestDiscoveryConfig_LoadIsLenient(t *testing.T) {
	defaults := DefaultDiscoveryConfig()
	got := LoadDiscoveryConfig(settingsEnv(map[string]string{
		"SCOUT_AGENT_DISCOVERY_MISS_REFRESH_INTERVAL": "45s",
		"SCOUT_AGENT_DISCOVERY_MAX_AGE":               "soon",
		"SCOUT_AGENT_DISCOVERY_IDLE_TTL":              "-1m",
	}))
	want := DiscoveryConfig{MissRefreshInterval: 45 * time.Second, MaxAge: defaults.MaxAge, IdleTTL: defaults.IdleTTL}
	if got != want {
		t.Fatalf("Load = %+v, want %+v", got, want)
	}
}
