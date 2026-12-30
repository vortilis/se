// Package catalogconfig is the settings of the leader-owned unified cluster
// catalog: its agent-cluster discovery populator (parallelism, fill retry), the
// agent-cluster health check (health.go) and the transport limits of the
// registry client it consumes. The main Scout and scout-pf load it in Prepare
// and the kube-proxy process when it starts, from the process environment.
//
// The catalog runs in every VorPilot Server (leader election), with agent
// enrollment or without, with a license key or without. The settings are
// therefore validated in every standalone Scout of VorPilot Server (Applies);
// the visibility policy and kubectl
// access run in the same processes and use the same predicate. Load still reads
// the section in every process that loads it, so a malformed value is refused
// everywhere and an out-of-range one only where it would be used.
//
// The registry-client limits live here because the catalog is what needs them
// (large chunked snapshots, a long-lived quiet watch), but they apply to the
// whole registry connection — the access-credential watch shares it — so their
// variables carry the prefix of the other registry-client settings
// (SCOUT_AGENT_REGISTRY_*). The protocol bounds mirror registry/client.go;
// registry.NewClient re-checks them on the way in.
package catalogconfig

import (
	"errors"
	"fmt"
	"time"

	"vortilis.com/vorpilot/internal/config"
)

const (
	// readyTimeoutCeiling is the smallest Envoy route timeout of a
	// catalog-backed leader RPC (GetCluster, 10s). An admin read waits for the
	// registry snapshot at most until the per-epoch readiness deadline, so the
	// deadline must stay strictly below it or Envoy would cut the read first.
	readyTimeoutCeiling = 10 * time.Second
	// maxDeltaBufferSize bounds one subscriber's delta buffer (memory: one
	// pointer per slot per open WatchClusters stream).
	maxDeltaBufferSize = 65536
	// Registry reconnect backoff bounds: the floor keeps a permanently failing
	// gateway from driving a hot loop, the ceilings keep recovery prompt.
	minRegistryBackoff    = 100 * time.Millisecond
	maxRegistryBackoffMin = time.Minute
	maxRegistryBackoffMax = 10 * time.Minute
	// Registry client receive-limit bounds mirror registry/client.go: the
	// registry's send limit range. A smaller client limit could reject a legal
	// page or snapshot chunk.
	minRegistryClientMaxReceiveMessageBytes = 4 * 1024 * 1024
	maxRegistryClientMaxReceiveMessageBytes = 16 * 1024 * 1024
	// minRegistryClientKeepaliveTime mirrors the registry server's (grpc-go
	// default) EnforcementPolicy.MinTime. Pinging more often earns a GOAWAY
	// too_many_pings that tears down every watch on the connection.
	minRegistryClientKeepaliveTime = 5 * time.Minute
	// maxRegistryClientKeepaliveTimeout bounds how long a ping ack may take
	// before the connection is declared dead.
	maxRegistryClientKeepaliveTimeout = time.Minute
	// maxDiscoveryParallelism bounds concurrent discovery fetches of the
	// agent-cluster populator: each one is a full ServerPreferredResources over
	// a gateway tunnel, so the ceiling protects the gateway and the leader.
	maxDiscoveryParallelism = 64
	// Discovery-fill retry bounds: the floor keeps a tunnel that is down from
	// driving a hot loop, the ceilings keep recovery prompt for a watcher.
	minDiscoveryRetry    = 100 * time.Millisecond
	maxDiscoveryRetryMin = time.Minute
	maxDiscoveryRetryMax = 10 * time.Minute
)

// Config parameterizes the cluster catalog and its registry source.
type Config struct {
	// ReadyTimeout is the per-epoch readiness deadline: admin List/Watch/Get
	// wait for the first registry snapshot at most until epoch start + this.
	// ENV: SCOUT_CATALOG_READY_TIMEOUT (default 5s, strictly below 10s).
	ReadyTimeout time.Duration `json:"ready_timeout"`
	// DeltaBufferSize bounds each WatchClusters subscriber's cluster-delta
	// buffer; overflowing it ends the stream with ResourceExhausted. It must
	// exceed the expected catalog size so a full resync fits.
	// ENV: SCOUT_CATALOG_DELTA_BUFFER_SIZE (default 1024, 1..65536).
	DeltaBufferSize int `json:"delta_buffer_size"`
	// RegistryBackoffMin is the first reconnect delay after a registry stream
	// failure (and again after every published snapshot).
	// ENV: SCOUT_CATALOG_REGISTRY_BACKOFF_MIN (default 1s, 100ms..1m).
	RegistryBackoffMin time.Duration `json:"registry_backoff_min"`
	// RegistryBackoffMax caps the doubling reconnect delay.
	// ENV: SCOUT_CATALOG_REGISTRY_BACKOFF_MAX (default 30s, BackoffMin..10m).
	RegistryBackoffMax time.Duration `json:"registry_backoff_max"`
	// RegistryBackoffJitterPercent randomly shortens each delay by up to this
	// percentage so replicas reconnecting together spread out. An integer
	// percentage keeps parsing on the shared strict integer reader.
	// ENV: SCOUT_CATALOG_REGISTRY_BACKOFF_JITTER_PERCENT (default 20, 0..99).
	RegistryBackoffJitterPercent int `json:"registry_backoff_jitter_percent"`
	// RegistryClientMaxReceiveMessageBytes is the registry client's per-message
	// receive limit. ENV: SCOUT_AGENT_REGISTRY_MAX_RECEIVE_MESSAGE_BYTES
	// (default 16 MiB = the gateway maximum, 4 MiB..16 MiB).
	RegistryClientMaxReceiveMessageBytes int `json:"registry_client_max_receive_message_bytes"`
	// RegistryClientKeepaliveTime enables HTTP/2 client pings on the registry
	// connection while an RPC is active. 0 disables them (the default: the
	// connection is shared with the access-credential watch, which never
	// pinged, and the dialer's TCP keepalive already detects a dead peer).
	// ENV: SCOUT_AGENT_REGISTRY_KEEPALIVE_TIME (default 0; otherwise >= 5m).
	RegistryClientKeepaliveTime time.Duration `json:"registry_client_keepalive_time"`
	// RegistryClientKeepaliveTimeout is how long a ping ack may take; used only
	// when keepalive is enabled.
	// ENV: SCOUT_AGENT_REGISTRY_KEEPALIVE_TIMEOUT (default 20s, (0, 1m]).
	RegistryClientKeepaliveTimeout time.Duration `json:"registry_client_keepalive_timeout"`
	// DiscoveryParallelism bounds how many agent-cluster discovery fetches the
	// leader-side populator runs at once (each goes through the gateway tunnel;
	// the per-fetch timeout is SCOUT_DISCOVERY_TIMEOUT).
	// ENV: SCOUT_CATALOG_DISCOVERY_PARALLELISM (default 4, 1..64).
	DiscoveryParallelism int `json:"discovery_parallelism"`
	// DiscoveryRetryMin is the first delay before a failed discovery fill of an
	// ACTIVE agent cluster is retried. Retries happen only while the cluster
	// has WatchKubernetesApiDiscovery subscribers.
	// ENV: SCOUT_CATALOG_DISCOVERY_RETRY_MIN (default 1s, 100ms..1m).
	DiscoveryRetryMin time.Duration `json:"discovery_retry_min"`
	// DiscoveryRetryMax caps the doubling retry delay.
	// ENV: SCOUT_CATALOG_DISCOVERY_RETRY_MAX (default 30s, RetryMin..10m).
	DiscoveryRetryMax time.Duration `json:"discovery_retry_max"`

	// Health of agent clusters — the leader's active check through
	// the tunnel. Meaning and bounds: health.go.
	HealthInterval          time.Duration `json:"health_interval"`
	HealthRetryInterval     time.Duration `json:"health_retry_interval"`
	HealthDegradedAfter     int           `json:"health_degraded_after"`
	HealthUnhealthyAfter    time.Duration `json:"health_unhealthy_after"`
	HealthFreshness         time.Duration `json:"health_freshness"`
	HealthProbeTimeout      time.Duration `json:"health_probe_timeout"`
	HealthParallelism       int           `json:"health_parallelism"`
	HealthManualMinInterval time.Duration `json:"health_manual_min_interval"`
	// The checks' load on the agent clusters' APIs: a
	// longer interval while the census sees the agent, impersonation reviews
	// less often than every check. Meaning and bounds: health.go.
	HealthConnectedInterval time.Duration `json:"health_connected_interval"`
	HealthReviewInterval    time.Duration `json:"health_review_interval"`
}

// Default returns the safe defaults.
func Default() *Config {
	return &Config{
		ReadyTimeout:                         5 * time.Second,
		DeltaBufferSize:                      1024,
		RegistryBackoffMin:                   time.Second,
		RegistryBackoffMax:                   30 * time.Second,
		RegistryBackoffJitterPercent:         20,
		RegistryClientMaxReceiveMessageBytes: maxRegistryClientMaxReceiveMessageBytes,
		RegistryClientKeepaliveTime:          0,
		RegistryClientKeepaliveTimeout:       20 * time.Second,
		DiscoveryParallelism:                 4,
		DiscoveryRetryMin:                    time.Second,
		DiscoveryRetryMax:                    30 * time.Second,
		HealthInterval:                       60 * time.Second,
		HealthRetryInterval:                  10 * time.Second,
		HealthDegradedAfter:                  2,
		HealthUnhealthyAfter:                 time.Minute,
		HealthFreshness:                      7 * time.Minute,
		HealthProbeTimeout:                   5 * time.Second,
		HealthParallelism:                    4,
		HealthManualMinInterval:              5 * time.Second,
		HealthConnectedInterval:              5 * time.Minute,
		HealthReviewInterval:                 15 * time.Minute,
	}
}

// Load strictly reads SCOUT_CATALOG_* and SCOUT_AGENT_REGISTRY_*'s transport
// limits over the defaults: a malformed value is an error, never a silent
// fallback. It does not validate (Validate, where Applies).
func Load(env config.EnvSource) (*Config, error) {
	cfg := Default()
	durations := []struct {
		key    string
		target *time.Duration
	}{
		{"SCOUT_CATALOG_READY_TIMEOUT", &cfg.ReadyTimeout},
		{"SCOUT_CATALOG_REGISTRY_BACKOFF_MIN", &cfg.RegistryBackoffMin},
		{"SCOUT_CATALOG_REGISTRY_BACKOFF_MAX", &cfg.RegistryBackoffMax},
		{"SCOUT_AGENT_REGISTRY_KEEPALIVE_TIME", &cfg.RegistryClientKeepaliveTime},
		{"SCOUT_AGENT_REGISTRY_KEEPALIVE_TIMEOUT", &cfg.RegistryClientKeepaliveTimeout},
		{"SCOUT_CATALOG_DISCOVERY_RETRY_MIN", &cfg.DiscoveryRetryMin},
		{"SCOUT_CATALOG_DISCOVERY_RETRY_MAX", &cfg.DiscoveryRetryMax},
		{"SCOUT_CATALOG_HEALTH_INTERVAL", &cfg.HealthInterval},
		{"SCOUT_CATALOG_HEALTH_RETRY_INTERVAL", &cfg.HealthRetryInterval},
		{"SCOUT_CATALOG_HEALTH_UNHEALTHY_AFTER", &cfg.HealthUnhealthyAfter},
		{"SCOUT_CATALOG_HEALTH_FRESHNESS", &cfg.HealthFreshness},
		{"SCOUT_CATALOG_HEALTH_PROBE_TIMEOUT", &cfg.HealthProbeTimeout},
		{"SCOUT_CATALOG_HEALTH_MANUAL_MIN_INTERVAL", &cfg.HealthManualMinInterval},
		{"SCOUT_CATALOG_HEALTH_CONNECTED_INTERVAL", &cfg.HealthConnectedInterval},
		{"SCOUT_CATALOG_HEALTH_REVIEW_INTERVAL", &cfg.HealthReviewInterval},
	}
	var err error
	for _, d := range durations {
		if *d.target, err = env.Duration(d.key, *d.target); err != nil {
			return nil, err
		}
	}
	ints := []struct {
		key    string
		target *int
	}{
		{"SCOUT_CATALOG_DELTA_BUFFER_SIZE", &cfg.DeltaBufferSize},
		{"SCOUT_CATALOG_REGISTRY_BACKOFF_JITTER_PERCENT", &cfg.RegistryBackoffJitterPercent},
		{"SCOUT_AGENT_REGISTRY_MAX_RECEIVE_MESSAGE_BYTES", &cfg.RegistryClientMaxReceiveMessageBytes},
		{"SCOUT_CATALOG_DISCOVERY_PARALLELISM", &cfg.DiscoveryParallelism},
		{"SCOUT_CATALOG_HEALTH_DEGRADED_AFTER", &cfg.HealthDegradedAfter},
		{"SCOUT_CATALOG_HEALTH_PARALLELISM", &cfg.HealthParallelism},
	}
	for _, i := range ints {
		if *i.target, err = env.Int(i.key, *i.target); err != nil {
			return nil, err
		}
	}
	cfg.deriveHealthCadence(env)
	return cfg, nil
}

// Applies reports whether the catalog may run in the process of core, so its
// settings must be valid there: a standalone Scout of VorPilot
// Server, with agent enrollment or without. The visibility policy and
// kubectl access run in the same processes. A Scout without licensing (Server
// CE, the open core's own image) runs none of them.
func Applies(core *config.Config) bool {
	return core != nil && !core.Embedded && core.LicensingRequired
}

// Validate checks every bound; nil is rejected.
func (c *Config) Validate() error {
	if c == nil {
		return errors.New("catalog config is required")
	}
	if err := c.validateCatalog(); err != nil {
		return err
	}
	if err := c.validateRegistryBackoff(); err != nil {
		return err
	}
	if err := c.validateDiscovery(); err != nil {
		return err
	}
	if err := c.validateHealth(); err != nil {
		return err
	}
	return c.validateRegistryClient()
}

// RegistryBackoffJitter is the jitter as the [0, 1) fraction the registry
// source expects.
func (c *Config) RegistryBackoffJitter() float64 {
	return float64(c.RegistryBackoffJitterPercent) / 100
}

// RegistryClientKeepaliveEnabled reports whether client pings are configured.
func (c *Config) RegistryClientKeepaliveEnabled() bool {
	return c.RegistryClientKeepaliveTime > 0
}

func (c *Config) validateCatalog() error {
	if c.ReadyTimeout <= 0 || c.ReadyTimeout >= readyTimeoutCeiling {
		return fmt.Errorf("SCOUT_CATALOG_READY_TIMEOUT must be positive and strictly below %s (Envoy GetCluster route timeout), got %s",
			readyTimeoutCeiling, c.ReadyTimeout)
	}
	if c.DeltaBufferSize <= 0 || c.DeltaBufferSize > maxDeltaBufferSize {
		return fmt.Errorf("SCOUT_CATALOG_DELTA_BUFFER_SIZE must be between 1 and %d, got %d",
			maxDeltaBufferSize, c.DeltaBufferSize)
	}
	return nil
}

func (c *Config) validateRegistryBackoff() error {
	if c.RegistryBackoffMin < minRegistryBackoff || c.RegistryBackoffMin > maxRegistryBackoffMin {
		return fmt.Errorf("SCOUT_CATALOG_REGISTRY_BACKOFF_MIN must be between %s and %s, got %s",
			minRegistryBackoff, maxRegistryBackoffMin, c.RegistryBackoffMin)
	}
	if c.RegistryBackoffMax < c.RegistryBackoffMin || c.RegistryBackoffMax > maxRegistryBackoffMax {
		return fmt.Errorf("SCOUT_CATALOG_REGISTRY_BACKOFF_MAX must be between SCOUT_CATALOG_REGISTRY_BACKOFF_MIN (%s) and %s, got %s",
			c.RegistryBackoffMin, maxRegistryBackoffMax, c.RegistryBackoffMax)
	}
	if c.RegistryBackoffJitterPercent < 0 || c.RegistryBackoffJitterPercent >= 100 {
		return fmt.Errorf("SCOUT_CATALOG_REGISTRY_BACKOFF_JITTER_PERCENT must be between 0 and 99, got %d",
			c.RegistryBackoffJitterPercent)
	}
	return nil
}

func (c *Config) validateDiscovery() error {
	if c.DiscoveryParallelism <= 0 || c.DiscoveryParallelism > maxDiscoveryParallelism {
		return fmt.Errorf("SCOUT_CATALOG_DISCOVERY_PARALLELISM must be between 1 and %d, got %d",
			maxDiscoveryParallelism, c.DiscoveryParallelism)
	}
	if c.DiscoveryRetryMin < minDiscoveryRetry || c.DiscoveryRetryMin > maxDiscoveryRetryMin {
		return fmt.Errorf("SCOUT_CATALOG_DISCOVERY_RETRY_MIN must be between %s and %s, got %s",
			minDiscoveryRetry, maxDiscoveryRetryMin, c.DiscoveryRetryMin)
	}
	if c.DiscoveryRetryMax < c.DiscoveryRetryMin || c.DiscoveryRetryMax > maxDiscoveryRetryMax {
		return fmt.Errorf("SCOUT_CATALOG_DISCOVERY_RETRY_MAX must be between SCOUT_CATALOG_DISCOVERY_RETRY_MIN (%s) and %s, got %s",
			c.DiscoveryRetryMin, maxDiscoveryRetryMax, c.DiscoveryRetryMax)
	}
	return nil
}

func (c *Config) validateRegistryClient() error {
	if c.RegistryClientMaxReceiveMessageBytes < minRegistryClientMaxReceiveMessageBytes ||
		c.RegistryClientMaxReceiveMessageBytes > maxRegistryClientMaxReceiveMessageBytes {
		return fmt.Errorf("SCOUT_AGENT_REGISTRY_MAX_RECEIVE_MESSAGE_BYTES must be between %d and %d, got %d",
			minRegistryClientMaxReceiveMessageBytes, maxRegistryClientMaxReceiveMessageBytes, c.RegistryClientMaxReceiveMessageBytes)
	}
	if c.RegistryClientKeepaliveTime == 0 {
		return nil
	}
	if c.RegistryClientKeepaliveTime < minRegistryClientKeepaliveTime {
		return fmt.Errorf("SCOUT_AGENT_REGISTRY_KEEPALIVE_TIME must be 0 (disabled) or at least %s (registry server MinTime), got %s",
			minRegistryClientKeepaliveTime, c.RegistryClientKeepaliveTime)
	}
	if c.RegistryClientKeepaliveTimeout <= 0 || c.RegistryClientKeepaliveTimeout > maxRegistryClientKeepaliveTimeout {
		return fmt.Errorf("SCOUT_AGENT_REGISTRY_KEEPALIVE_TIMEOUT must be positive and at most %s, got %s",
			maxRegistryClientKeepaliveTimeout, c.RegistryClientKeepaliveTimeout)
	}
	return nil
}
