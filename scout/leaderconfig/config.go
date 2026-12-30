// Package leaderconfig is the settings of the hub's Kubernetes Lease-based
// leader election (SCOUT_LEADER_*): the timings the LeaseManager coordinates
// the leader-only tasks across the main Scout replicas with, and the pod label
// Envoy routes leader calls by. The hub's processes load it with their other settings
// (hub_settings.go), the main Scout in Prepare before leader election is built.
//
// Unlike the other hub settings, reading is lenient: an unset, malformed or
// non-positive value keeps the default, and a combination client-go would
// refuse is clamped back to the defaults. Leader election never fails to start
// over these values. The Admins area shows none of them
// (admin_vars_hidden_test.go).
package leaderconfig

import (
	"time"

	"vortilis.com/vorpilot/internal/config"
)

// Config holds the leader election timings.
type Config struct {
	// LeaseDuration is how long a lease is held before it expires.
	// Default: 15s. ENV: SCOUT_LEADER_LEASE_DURATION
	LeaseDuration time.Duration `json:"lease_duration"`

	// RenewDeadline is how long the leader keeps retrying to refresh the lease.
	// Must be < LeaseDuration. Default: 10s. ENV: SCOUT_LEADER_RENEW_DEADLINE
	RenewDeadline time.Duration `json:"renew_deadline"`

	// RetryPeriod is the interval between leader election retries for
	// non-leaders (client-go waits RetryPeriod to 2.2 × RetryPeriod with its
	// jitter) and between the leader's renewals. Must satisfy: RenewDeadline >
	// RetryPeriod * 1.2 (JitterFactor). Default: 1s — half client-go's: a Lease
	// released by a stopping leader is taken within 1–2.2s, at the cost of
	// one Lease read a second per replica and a renewal a second.
	// ENV: SCOUT_LEADER_RETRY_PERIOD
	RetryPeriod time.Duration `json:"retry_period"`

	// PodLabelTimeout bounds the best-effort pod label PATCH on a leadership
	// change: the "scout-role=leader" label Envoy routes leader calls by.
	// Default: 3s. ENV: SCOUT_LEADER_POD_LABEL_TIMEOUT
	PodLabelTimeout time.Duration `json:"pod_label_timeout"`

	// LabelReconcileInterval is how often a background goroutine re-asserts
	// the pod's "scout-role=leader" label to match the current leadership. It
	// heals stale labels left by transient PATCH failures during leadership
	// transitions (a stale label breaks scout-leader-svc routing
	// after a rolling restart). Default: 10s.
	// ENV: SCOUT_LEADER_LABEL_RECONCILE_INTERVAL
	LabelReconcileInterval time.Duration `json:"label_reconcile_interval"`
}

// Default returns the defaults: client-go's standard leader election timings,
// except the shorter RetryPeriod.
func Default() *Config {
	return &Config{
		LeaseDuration:          15 * time.Second,
		RenewDeadline:          10 * time.Second,
		RetryPeriod:            time.Second,
		PodLabelTimeout:        3 * time.Second,
		LabelReconcileInterval: 10 * time.Second,
	}
}

// Load reads SCOUT_LEADER_* over the defaults, keeping the default for an
// unset, malformed or non-positive value, then clamps combinations client-go
// would refuse.
func Load(env config.EnvSource) *Config {
	cfg := Default()
	for _, d := range []struct {
		key    string
		target *time.Duration
	}{
		{"SCOUT_LEADER_LEASE_DURATION", &cfg.LeaseDuration},
		{"SCOUT_LEADER_RENEW_DEADLINE", &cfg.RenewDeadline},
		{"SCOUT_LEADER_RETRY_PERIOD", &cfg.RetryPeriod},
		{"SCOUT_LEADER_POD_LABEL_TIMEOUT", &cfg.PodLabelTimeout},
		{"SCOUT_LEADER_LABEL_RECONCILE_INTERVAL", &cfg.LabelReconcileInterval},
	} {
		if value, err := env.Duration(d.key, 0); err == nil && value > 0 {
			*d.target = value
		}
	}
	cfg.clamp()
	return cfg
}

// clamp enforces client-go's leader election constraints, putting the defaults
// back where they are broken (Load already keeps every value positive):
//   - LeaseDuration > RenewDeadline;
//   - RenewDeadline > RetryPeriod * 1.2 (JitterFactor).
func (c *Config) clamp() {
	defaults := Default()
	if c.LeaseDuration <= c.RenewDeadline {
		c.LeaseDuration = defaults.LeaseDuration
		c.RenewDeadline = defaults.RenewDeadline
	}
	jitteredRetry := time.Duration(1.2 * float64(c.RetryPeriod))
	if c.RenewDeadline <= jitteredRetry {
		c.RetryPeriod = defaults.RetryPeriod
	}
}
