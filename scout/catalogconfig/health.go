// health.go bounds the agent-cluster health check: the leader
// probes every ACTIVE agent cluster through its tunnel (GET /readyz, and two
// SelfSubjectAccessReviews when they are due, with the agent's access
// credential) and publishes HEALTHY / DEGRADED / UNHEALTHY / UNKNOWN in the
// catalog.
//
//	SCOUT_CATALOG_HEALTH_INTERVAL            60s  re-check of a healthy cluster whose agent
//	                                              the census does not see (or no census)
//	SCOUT_CATALOG_HEALTH_CONNECTED_INTERVAL  5m   re-check of a healthy cluster whose agent
//	                                              the census sees connected
//	SCOUT_CATALOG_HEALTH_REVIEW_INTERVAL     15m  the impersonation reviews of a healthy
//	                                              cluster; every other check is /readyz alone
//	SCOUT_CATALOG_HEALTH_RETRY_INTERVAL      10s  re-check while failing or unknown; once
//	                                              UNHEALTHY it doubles up to INTERVAL
//	SCOUT_CATALOG_HEALTH_DEGRADED_AFTER      2    consecutive failures before DEGRADED
//	SCOUT_CATALOG_HEALTH_UNHEALTHY_AFTER     1m   continuous failure before UNHEALTHY (an
//	                                              expired credential and no agent connected
//	                                              anywhere are UNHEALTHY sooner, see
//	                                              catalog/health_policy.go)
//	SCOUT_CATALOG_HEALTH_FRESHNESS           7m   a success older than this reads UNKNOWN
//	SCOUT_CATALOG_HEALTH_PROBE_TIMEOUT       5s   bounds the client build, then the
//	                                              requests together
//	SCOUT_CATALOG_HEALTH_PARALLELISM         4    checks running at once on the leader
//	SCOUT_CATALOG_HEALTH_MANUAL_MIN_INTERVAL 5s   ProbeCluster/ForceRevalidate rate per cluster
//
// The relations matter more than the values: a healthy cluster must be checked
// again before its success goes stale (FRESHNESS > CONNECTED_INTERVAL +
// 2×PROBE_TIMEOUT, a check being a build and a probe), and UNHEALTHY needs room
// for at least one retry after DEGRADED.
//
// LOAD. Every check dials a tunnel and asks the cluster's
// API. The census (below) already notices an agent that left within seconds
// and has its cluster checked at once, so a healthy cluster whose agent it sees
// waits CONNECTED_INTERVAL; what that leaves later is an API server that fails
// behind a connected agent — users' requests show it at once. The reviews
// confirm a permission that rarely changes, so they run on a new client (the
// first check, a new credential, after any failure), on request and every
// REVIEW_INTERVAL. With the defaults a healthy cluster gets about 0.3 requests a
// minute instead of 3.
//
// The leader's census of agent tunnels over the gateway replicas runs at
// RETRY_INTERVAL, but not more often than the INTERVAL floor
// (TunnelCensusInterval): it is how soon an agent that returned or left is
// noticed.
package catalogconfig

import (
	"fmt"
	"time"

	"vortilis.com/vorpilot/internal/config"
)

const (
	// Interval bounds: the floor keeps the leader and the tunnels from being
	// polled hard; the ceiling keeps a healthy status meaningful.
	minHealthInterval = 5 * time.Second
	maxHealthInterval = time.Hour
	minHealthRetry    = time.Second
	// maxHealthDegradedAfter: more consecutive failures than this would hide a
	// real outage for too long.
	maxHealthDegradedAfter = 10
	// maxHealthUnhealthyAfter / maxHealthFreshness: a day is far beyond any
	// recoverable outage.
	maxHealthUnhealthyAfter = 24 * time.Hour
	maxHealthFreshness      = 24 * time.Hour
	// maxHealthReviewInterval: a lost impersonation permission still shows
	// within a day.
	maxHealthReviewInterval = 24 * time.Hour
	// Probe timeout bounds: ProbeCluster waits for one check — a client build
	// and a probe, each up to the timeout — so 2 × 14s stays below the 30s
	// Envoy timeout of its leader route.
	minHealthProbeTimeout = time.Second
	maxHealthProbeTimeout = 14 * time.Second
	// maxHealthParallelism bounds concurrent checks (each holds up to three requests
	// through a gateway tunnel).
	maxHealthParallelism = 64
)

// freshnessMargin is what an unset FRESHNESS keeps above CONNECTED_INTERVAL:
// the 2 minutes the old default (3m) kept above the 60s INTERVAL.
const freshnessMargin = 2 * time.Minute

// deriveHealthCadence fits the intervals env leaves unset to the ones it sets,
// so every configuration valid before CONNECTED_INTERVAL and REVIEW_INTERVAL
// existed still validates: an INTERVAL raised above their
// defaults raises them, a FRESHNESS pinned below the new default lowers
// CONNECTED_INTERVAL — at worst to INTERVAL, the cadence it was valid for —
// and an unset FRESHNESS stays freshnessMargin above CONNECTED_INTERVAL.
func (c *Config) deriveHealthCadence(env config.EnvSource) {
	set := func(key string) bool { _, ok := env(key); return ok }
	if !set("SCOUT_CATALOG_HEALTH_REVIEW_INTERVAL") {
		c.HealthReviewInterval = max(c.HealthReviewInterval, c.HealthInterval)
	}
	if !set("SCOUT_CATALOG_HEALTH_CONNECTED_INTERVAL") {
		c.HealthConnectedInterval = max(c.HealthConnectedInterval, c.HealthInterval)
		if set("SCOUT_CATALOG_HEALTH_FRESHNESS") {
			room := c.HealthFreshness - 2*c.HealthProbeTimeout - time.Second
			c.HealthConnectedInterval = max(min(c.HealthConnectedInterval, room), c.HealthInterval)
		}
	}
	if !set("SCOUT_CATALOG_HEALTH_FRESHNESS") {
		c.HealthFreshness = max(c.HealthFreshness, c.HealthConnectedInterval+freshnessMargin)
	}
}

// TunnelCensusInterval is the period of the gateway replica census:
// HealthRetryInterval, at least minHealthInterval — every round asks every
// gateway replica on a connection of its own.
func (c *Config) TunnelCensusInterval() time.Duration {
	return max(c.HealthRetryInterval, minHealthInterval)
}

func (c *Config) validateHealth() error {
	if err := c.validateHealthCadence(); err != nil {
		return err
	}
	return c.validateHealthOutcome()
}

// validateHealthCadence bounds how often and how long a check runs.
func (c *Config) validateHealthCadence() error {
	if c.HealthInterval < minHealthInterval || c.HealthInterval > maxHealthInterval {
		return fmt.Errorf("SCOUT_CATALOG_HEALTH_INTERVAL must be between %s and %s, got %s",
			minHealthInterval, maxHealthInterval, c.HealthInterval)
	}
	if c.HealthRetryInterval < minHealthRetry || c.HealthRetryInterval > c.HealthInterval {
		return fmt.Errorf("SCOUT_CATALOG_HEALTH_RETRY_INTERVAL must be between %s and SCOUT_CATALOG_HEALTH_INTERVAL (%s), got %s",
			minHealthRetry, c.HealthInterval, c.HealthRetryInterval)
	}
	if c.HealthProbeTimeout < minHealthProbeTimeout || c.HealthProbeTimeout > maxHealthProbeTimeout {
		return fmt.Errorf("SCOUT_CATALOG_HEALTH_PROBE_TIMEOUT must be between %s and %s, got %s",
			minHealthProbeTimeout, maxHealthProbeTimeout, c.HealthProbeTimeout)
	}
	if c.HealthParallelism <= 0 || c.HealthParallelism > maxHealthParallelism {
		return fmt.Errorf("SCOUT_CATALOG_HEALTH_PARALLELISM must be between 1 and %d, got %d",
			maxHealthParallelism, c.HealthParallelism)
	}
	if c.HealthManualMinInterval <= 0 || c.HealthManualMinInterval > c.HealthInterval {
		return fmt.Errorf("SCOUT_CATALOG_HEALTH_MANUAL_MIN_INTERVAL must be positive and at most SCOUT_CATALOG_HEALTH_INTERVAL (%s), got %s",
			c.HealthInterval, c.HealthManualMinInterval)
	}
	if c.HealthConnectedInterval < c.HealthInterval || c.HealthConnectedInterval > maxHealthInterval {
		return fmt.Errorf("SCOUT_CATALOG_HEALTH_CONNECTED_INTERVAL must be between SCOUT_CATALOG_HEALTH_INTERVAL (%s) and %s, got %s",
			c.HealthInterval, maxHealthInterval, c.HealthConnectedInterval)
	}
	if c.HealthReviewInterval < c.HealthInterval || c.HealthReviewInterval > maxHealthReviewInterval {
		return fmt.Errorf("SCOUT_CATALOG_HEALTH_REVIEW_INTERVAL must be between SCOUT_CATALOG_HEALTH_INTERVAL (%s) and %s, got %s",
			c.HealthInterval, maxHealthReviewInterval, c.HealthReviewInterval)
	}
	return nil
}

// validateHealthOutcome bounds when results change the published status; it
// relies on the cadence already being valid.
func (c *Config) validateHealthOutcome() error {
	if c.HealthDegradedAfter < 1 || c.HealthDegradedAfter > maxHealthDegradedAfter {
		return fmt.Errorf("SCOUT_CATALOG_HEALTH_DEGRADED_AFTER must be between 1 and %d, got %d",
			maxHealthDegradedAfter, c.HealthDegradedAfter)
	}
	if c.HealthUnhealthyAfter <= c.HealthRetryInterval || c.HealthUnhealthyAfter > maxHealthUnhealthyAfter {
		return fmt.Errorf("SCOUT_CATALOG_HEALTH_UNHEALTHY_AFTER must be above SCOUT_CATALOG_HEALTH_RETRY_INTERVAL (%s) and at most %s, got %s",
			c.HealthRetryInterval, maxHealthUnhealthyAfter, c.HealthUnhealthyAfter)
	}
	// CONNECTED_INTERVAL is never below INTERVAL (cadence), so it is the longest
	// wait between two checks of a healthy cluster.
	if floor := c.HealthConnectedInterval + 2*c.HealthProbeTimeout; c.HealthFreshness <= floor || c.HealthFreshness > maxHealthFreshness {
		return fmt.Errorf("SCOUT_CATALOG_HEALTH_FRESHNESS must be above SCOUT_CATALOG_HEALTH_CONNECTED_INTERVAL + 2×SCOUT_CATALOG_HEALTH_PROBE_TIMEOUT (%s) and at most %s, got %s",
			floor, maxHealthFreshness, c.HealthFreshness)
	}
	return nil
}
