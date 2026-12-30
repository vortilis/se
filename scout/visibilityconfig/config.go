// Package visibilityconfig is the settings of the cluster visibility policy
// store: the per-pod reader of the Secret scout-cluster-visibility (Get + Watch
// with fieldSelector metadata.name through the Kubernetes API) and its writes
// (admin API, the RemoveAgentRegistration hook). The main Scout and scout-pf
// load it in Prepare and the kube-proxy process when it starts, from the
// process environment.
//
// The store runs in every VorPilot Server, with agent enrollment or
// without, in every Scout process of the hub: the settings are
// validated where the catalog's are (catalogconfig.Applies). The Admins area
// shows none of them (admin_vars_hidden_test.go).
//
// The exec / port-forward close timeout of a visibility change is not here: it
// is the bound the session manager applies to every non-blocking close
// (ConfigureCredentialSessionCloseTimeout).
package visibilityconfig

import (
	"errors"
	"fmt"
	"time"

	"vortilis.com/vorpilot/internal/config"
)

const (
	// The watch-retry floor keeps a permanently failing API server (missing
	// RBAC, Forbidden) from driving a hot loop; the ceilings keep recovery of
	// the policy prompt — until it loads, non-admins are refused (Unavailable).
	minWatchRetry    = 100 * time.Millisecond
	maxWatchRetryMin = time.Minute
	maxWatchRetryMax = 10 * time.Minute
	// maxWriteTimeout is half the Envoy route timeout of
	// RemoveAgentRegistration (10s): the Remove hook runs inside that request
	// after the registry call and must leave it room. One Set is bounded by the
	// same value.
	maxWriteTimeout = 5 * time.Second
)

// Config parameterizes the visibility policy store.
type Config struct {
	// WatchRetryMin is the first delay after a failed Get or Watch of the
	// policy Secret. ENV: SCOUT_CLUSTER_VISIBILITY_WATCH_RETRY_MIN (default 1s,
	// 100ms..1m).
	WatchRetryMin time.Duration `json:"watch_retry_min"`
	// WatchRetryMax caps the doubling retry delay.
	// ENV: SCOUT_CLUSTER_VISIBILITY_WATCH_RETRY_MAX (default 30s, RetryMin..10m).
	WatchRetryMax time.Duration `json:"watch_retry_max"`
	// WriteTimeout bounds one policy write (admin Set) and the whole
	// conflict-retry loop of the Remove hook's delete.
	// ENV: SCOUT_CLUSTER_VISIBILITY_WRITE_TIMEOUT (default 2s, (0, 5s]).
	WriteTimeout time.Duration `json:"write_timeout"`
}

// Default returns the safe defaults.
func Default() *Config {
	return &Config{
		WatchRetryMin: time.Second,
		WatchRetryMax: 30 * time.Second,
		WriteTimeout:  2 * time.Second,
	}
}

// Load strictly reads SCOUT_CLUSTER_VISIBILITY_* over the defaults: a malformed
// value is an error, never a silent fallback. It does not validate.
func Load(env config.EnvSource) (*Config, error) {
	cfg := Default()
	durations := []struct {
		key    string
		target *time.Duration
	}{
		{"SCOUT_CLUSTER_VISIBILITY_WATCH_RETRY_MIN", &cfg.WatchRetryMin},
		{"SCOUT_CLUSTER_VISIBILITY_WATCH_RETRY_MAX", &cfg.WatchRetryMax},
		{"SCOUT_CLUSTER_VISIBILITY_WRITE_TIMEOUT", &cfg.WriteTimeout},
	}
	var err error
	for _, d := range durations {
		if *d.target, err = env.Duration(d.key, *d.target); err != nil {
			return nil, err
		}
	}
	return cfg, nil
}

// Validate checks every bound; nil is rejected.
func (c *Config) Validate() error {
	if c == nil {
		return errors.New("cluster visibility config is required")
	}
	if c.WatchRetryMin < minWatchRetry || c.WatchRetryMin > maxWatchRetryMin {
		return fmt.Errorf("SCOUT_CLUSTER_VISIBILITY_WATCH_RETRY_MIN must be between %s and %s, got %s",
			minWatchRetry, maxWatchRetryMin, c.WatchRetryMin)
	}
	if c.WatchRetryMax < c.WatchRetryMin || c.WatchRetryMax > maxWatchRetryMax {
		return fmt.Errorf("SCOUT_CLUSTER_VISIBILITY_WATCH_RETRY_MAX must be between SCOUT_CLUSTER_VISIBILITY_WATCH_RETRY_MIN (%s) and %s, got %s",
			c.WatchRetryMin, maxWatchRetryMax, c.WatchRetryMax)
	}
	if c.WriteTimeout <= 0 || c.WriteTimeout > maxWriteTimeout {
		return fmt.Errorf("SCOUT_CLUSTER_VISIBILITY_WRITE_TIMEOUT must be positive and at most %s (half the RemoveAgentRegistration route timeout), got %s",
			maxWriteTimeout, c.WriteTimeout)
	}
	return nil
}
