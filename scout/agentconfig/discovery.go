// discovery.go is the timing of a hub replica's own discovery of agent clusters
// (SCOUT_AGENT_DISCOVERY_*): the snapshot ClusterManager resolves resource
// types of an agent cluster with on the data path. The resolver is the core's
// (an agent cluster is a provider of the core's API); its timings are the
// extension's, and the hub hands them to ClusterManager
// (kubernetes.ClusterManager.ConfigureRemoteDiscovery) before it serves.
//
// The defaults are the core's own, so a process that sets nothing runs exactly
// as the core alone would. Reading is lenient, as in the core: an unset,
// malformed or non-positive value keeps the default.
package agentconfig

import (
	"time"

	"vortilis.com/vorpilot/internal/config"
)

// DiscoveryConfig is the timing of agent-cluster discovery on one replica.
type DiscoveryConfig struct {
	// MissRefreshInterval: a type missing from a snapshot at least this old
	// refetches it (a new CRD shows up within the interval; an unknown type
	// never storms the tunnel).
	// ENV: SCOUT_AGENT_DISCOVERY_MISS_REFRESH_INTERVAL (default 30s).
	MissRefreshInterval time.Duration `json:"miss_refresh_interval"`
	// MaxAge: a hit on an older snapshot refreshes it in the background and
	// answers from the current one. ENV: SCOUT_AGENT_DISCOVERY_MAX_AGE
	// (default 10m).
	MaxAge time.Duration `json:"max_age"`
	// IdleTTL: a snapshot nobody used for this long is dropped.
	// ENV: SCOUT_AGENT_DISCOVERY_IDLE_TTL (default 15m).
	IdleTTL time.Duration `json:"idle_ttl"`
}

// DefaultDiscoveryConfig returns the core's defaults.
func DefaultDiscoveryConfig() DiscoveryConfig {
	defaults := config.DefaultLifecycleConfig().ClusterManager
	return DiscoveryConfig{
		MissRefreshInterval: defaults.RemoteDiscoveryMissRefreshInterval,
		MaxAge:              defaults.RemoteDiscoveryMaxAge,
		IdleTTL:             defaults.RemoteDiscoveryIdleTTL,
	}
}

// LoadDiscoveryConfig reads SCOUT_AGENT_DISCOVERY_* over the defaults; an
// unset, malformed or non-positive value keeps the default.
func LoadDiscoveryConfig(env config.EnvSource) DiscoveryConfig {
	cfg := DefaultDiscoveryConfig()
	for _, d := range []struct {
		key    string
		target *time.Duration
	}{
		{"SCOUT_AGENT_DISCOVERY_MISS_REFRESH_INTERVAL", &cfg.MissRefreshInterval},
		{"SCOUT_AGENT_DISCOVERY_MAX_AGE", &cfg.MaxAge},
		{"SCOUT_AGENT_DISCOVERY_IDLE_TTL", &cfg.IdleTTL},
	} {
		if value, err := env.Duration(d.key, 0); err == nil && value > 0 {
			*d.target = value
		}
	}
	return cfg
}
