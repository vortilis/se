// Package usergroupsconfig holds whether the hub reads UserGroups objects
// (identity.vortilis.com): a user's groups written by
// the admin's own reconciler, which replace the groups of the ID token for the
// whole hub (the OIDC guard, hub/usergroups.go) and for kubectl. Off, the hub
// ignores the objects and kubectl access's leader drops what they applied to
// kubectl grants.
package usergroupsconfig

import (
	"fmt"
	"time"

	"vortilis.com/vorpilot/internal/config"
)

// Bounds of the durations. Past MaxSyncTimeout a replica would sit out its
// liveness probe before it opens its port.
const (
	MinSyncTimeout  = time.Second
	MaxSyncTimeout  = 2 * time.Minute
	MinStatusResync = time.Minute
	MaxStatusResync = 24 * time.Hour
	MinWriteTimeout = time.Second
	MaxWriteTimeout = time.Minute
)

// Config is the UserGroups setting.
type Config struct {
	// Enabled lets UserGroups objects set users' groups.
	// ENV: SCOUT_USER_GROUPS_ENABLED (default false; the chart sets it from
	// scout.userGroups.enabled and grants the hub the read only then).
	Enabled bool
	// SyncTimeout is how long a replica waits for the first full list of the
	// objects before it opens its port; past it, requests are answered "not
	// ready" until the list arrives.
	// ENV: SCOUT_USER_GROUPS_SYNC_TIMEOUT (default 20s, 1s to 2m).
	SyncTimeout time.Duration
	// StatusResync is the period of the leader's full pass over the objects'
	// status where kubectl access is off (usergroups/status.go); events write
	// it at once.
	// ENV: SCOUT_USER_GROUPS_STATUS_RESYNC (default 10m, 1m to 24h).
	StatusResync time.Duration
	// WriteTimeout bounds one write of the leader: an object's status, or an
	// object applied to a kubectl grant.
	// ENV: SCOUT_USER_GROUPS_WRITE_TIMEOUT (default 5s, 1s to 1m).
	WriteTimeout time.Duration
}

// Default is off, with a 20 s wait for the first list.
func Default() *Config {
	return &Config{SyncTimeout: 20 * time.Second, StatusResync: 10 * time.Minute, WriteTimeout: 5 * time.Second}
}

// Load reads the setting from env strictly: a malformed value is an error,
// never a silent default.
func Load(env config.EnvSource) (*Config, error) {
	c := Default()
	enabled, err := env.Bool("SCOUT_USER_GROUPS_ENABLED", c.Enabled)
	if err != nil {
		return nil, err
	}
	c.Enabled = enabled
	for _, d := range []struct {
		key      string
		value    *time.Duration
		min, max time.Duration
	}{
		{"SCOUT_USER_GROUPS_SYNC_TIMEOUT", &c.SyncTimeout, MinSyncTimeout, MaxSyncTimeout},
		{"SCOUT_USER_GROUPS_STATUS_RESYNC", &c.StatusResync, MinStatusResync, MaxStatusResync},
		{"SCOUT_USER_GROUPS_WRITE_TIMEOUT", &c.WriteTimeout, MinWriteTimeout, MaxWriteTimeout},
	} {
		if *d.value, err = env.Duration(d.key, *d.value); err != nil {
			return nil, err
		}
		if *d.value < d.min || *d.value > d.max {
			return nil, fmt.Errorf("%s must be between %s and %s, got %s", d.key, d.min, d.max, *d.value)
		}
	}
	return c, nil
}
