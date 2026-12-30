// enrollment_test.go verifies role-specific enrollment configuration bounds.
package agentconfig

import (
	"strings"
	"testing"
	"time"

	"vortilis.com/vorpilot/internal/config"
)

// The tests set the process environment, as a pod's.
func LoadAgentEnrollmentConfigFromEnv() (*AgentEnrollmentConfig, error) {
	return LoadAgentEnrollmentConfig(config.ProcessEnv())
}

func LoadGatewayConfigFromEnv() (*GatewayConfig, error) {
	return LoadGatewayConfig(config.ProcessEnv())
}

func TestAgentEnrollmentConfig_ValidateRoleBoundaries(t *testing.T) {
	cfg := DefaultAgentEnrollmentConfig()
	if err := cfg.Validate(config.ProcessRoleDefault, true, false); err != nil {
		t.Fatalf("disabled default config rejected: %v", err)
	}
	cfg.Enabled = true
	if err := cfg.Validate(config.ProcessRoleDefault, true, false); err == nil || !strings.Contains(err.Error(), "registry address") {
		t.Fatalf("incomplete main Scout config error = %v", err)
	}
	cfg.RegistryAddress = "gateway.test:50053"
	cfg.RegistryServerName = "gateway.test"
	cfg.RegistryCAFile = "/ca"
	cfg.RegistryClientCertFile = "/cert"
	cfg.RegistryClientKeyFile = "/key"
	if err := cfg.Validate(config.ProcessRoleDefault, true, false); err != nil {
		t.Fatalf("main Scout config rejected: %v", err)
	}
	cfg.TunnelEnabled = true
	if err := cfg.Validate(config.ProcessRoleDefault, true, false); err == nil || !strings.Contains(err.Error(), "TUNNEL_ADDRESS") {
		t.Fatalf("incomplete tunnel config error = %v", err)
	}
	cfg.TunnelAddress = "gateway.test:50055"
	cfg.TunnelServerName = "gateway.test"
	if err := cfg.Validate(config.ProcessRoleDefault, true, false); err != nil {
		t.Fatalf("main Scout tunnel config rejected: %v", err)
	}
	if err := cfg.Validate("some-extension-role", true, false); err != nil {
		t.Fatalf("registry consumer config of an extension role rejected: %v", err)
	}
	if err := cfg.Validate(ProcessRoleRemoteAgent, true, false); err == nil {
		t.Fatal("the agent role accepted as a registry consumer")
	}
	cfg.TunnelReplicasAddress = "gateway-replicas.test"
	if err := cfg.Validate(config.ProcessRoleDefault, true, false); err == nil || !strings.Contains(err.Error(), "TUNNEL_REPLICAS_ADDRESS") {
		t.Fatalf("replicas address without a port error = %v", err)
	}
	cfg.TunnelReplicasAddress = "gateway-replicas.test:50055"
	if err := cfg.Validate(config.ProcessRoleDefault, true, false); err != nil {
		t.Fatalf("replicas address rejected: %v", err)
	}
	cfg.RegistryReplicasAddress = "gateway-replicas.test"
	if err := cfg.Validate(config.ProcessRoleDefault, true, false); err == nil || !strings.Contains(err.Error(), "REGISTRY_REPLICAS_ADDRESS") {
		t.Fatalf("registry replicas address without a port error = %v", err)
	}
	cfg.RegistryReplicasAddress = "gateway-replicas.test:50053"
	if err := cfg.Validate(config.ProcessRoleDefault, true, false); err != nil {
		t.Fatalf("registry replicas address rejected: %v", err)
	}
	if err := cfg.Validate(ProcessRoleRemoteAgent, true, false); err == nil || !strings.Contains(err.Error(), "registry consumer") {
		t.Fatalf("remote-agent registry consumer boundary error = %v", err)
	}
	if err := cfg.Validate(ProcessRoleTunnelGateway, true, false); err != nil {
		t.Fatalf("gateway config rejected: %v", err)
	}
	if err := cfg.Validate(ProcessRoleTunnelGateway, false, false); err == nil || !strings.Contains(err.Error(), "SCOUT_LICENSING_REQUIRED") {
		t.Fatalf("gateway outside VorPilot Server: error = %v", err)
	}
	if err := cfg.Validate(config.ProcessRoleDefault, true, true); err == nil || !strings.Contains(err.Error(), "embedded") {
		t.Fatalf("embedded config error = %v", err)
	}
}

// The agent listeners face the network directly behind a LoadBalancer:
// a connection must finish its handshake quickly, and one on the
// control listener that carries no call is sent away.
func TestAgentEnrollmentConfig_HandshakeAndIdleLimits(t *testing.T) {
	cfg := DefaultAgentEnrollmentConfig()
	if cfg.AgentHandshakeTimeout != 10*time.Second || cfg.AgentControlMaxIdle != 5*time.Minute || cfg.AgentUnauthenticatedMaxAge != time.Minute {
		t.Fatalf("defaults = %s/%s/%s", cfg.AgentHandshakeTimeout, cfg.AgentControlMaxIdle, cfg.AgentUnauthenticatedMaxAge)
	}
	for _, tc := range []struct {
		name   string
		mutate func(*AgentEnrollmentConfig)
		want   string
	}{
		{"handshake too short", func(c *AgentEnrollmentConfig) { c.AgentHandshakeTimeout = 500 * time.Millisecond }, "SCOUT_AGENT_SERVER_HANDSHAKE_TIMEOUT"},
		{"handshake too long", func(c *AgentEnrollmentConfig) { c.AgentHandshakeTimeout = 2 * time.Minute }, "SCOUT_AGENT_SERVER_HANDSHAKE_TIMEOUT"},
		{"idle too short", func(c *AgentEnrollmentConfig) { c.AgentControlMaxIdle = 30 * time.Second }, "SCOUT_AGENT_CONTROL_MAX_IDLE"},
		{"idle too long", func(c *AgentEnrollmentConfig) { c.AgentControlMaxIdle = 2 * time.Hour }, "SCOUT_AGENT_CONTROL_MAX_IDLE"},
		{"unauthenticated age too short", func(c *AgentEnrollmentConfig) { c.AgentUnauthenticatedMaxAge = 9 * time.Second }, "SCOUT_AGENT_UNAUTHENTICATED_CONNECTION_MAX_AGE"},
		{"unauthenticated age too long", func(c *AgentEnrollmentConfig) { c.AgentUnauthenticatedMaxAge = 11 * time.Minute }, "SCOUT_AGENT_UNAUTHENTICATED_CONNECTION_MAX_AGE"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := DefaultAgentEnrollmentConfig()
			tc.mutate(c)
			if err := c.Validate(config.ProcessRoleDefault, true, false); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Validate() = %v, want %s", err, tc.want)
			}
		})
	}
	t.Setenv("SCOUT_AGENT_SERVER_HANDSHAKE_TIMEOUT", "15s")
	t.Setenv("SCOUT_AGENT_CONTROL_MAX_IDLE", "10m")
	t.Setenv("SCOUT_AGENT_UNAUTHENTICATED_CONNECTION_MAX_AGE", "2m")
	loaded, err := LoadAgentEnrollmentConfigFromEnv()
	if err != nil || loaded.AgentHandshakeTimeout != 15*time.Second || loaded.AgentControlMaxIdle != 10*time.Minute || loaded.AgentUnauthenticatedMaxAge != 2*time.Minute {
		t.Fatalf("overrides = %v / %s/%s/%s", err, loaded.AgentHandshakeTimeout, loaded.AgentControlMaxIdle, loaded.AgentUnauthenticatedMaxAge)
	}
	t.Setenv("SCOUT_AGENT_SERVER_HANDSHAKE_TIMEOUT", "fast")
	if _, err := LoadAgentEnrollmentConfigFromEnv(); err == nil || !strings.Contains(err.Error(), "SCOUT_AGENT_SERVER_HANDSHAKE_TIMEOUT") {
		t.Fatalf("malformed handshake timeout error = %v", err)
	}
}

func TestLoadAgentEnrollmentConfigFromEnv_StrictBounds(t *testing.T) {
	t.Setenv("SCOUT_AGENT_ENROLLMENT_ENABLED", "true")
	t.Setenv("SCOUT_AGENT_TOKEN_DEFAULT_TTL", "2h")
	t.Setenv("SCOUT_AGENT_TOKEN_MAX_TTL", "4h")
	t.Setenv("SCOUT_AGENT_TOKEN_DEFAULT_INSTALLATIONS", "7")
	t.Setenv("SCOUT_AGENT_TOKEN_CLEANUP_INTERVAL", "30m")
	t.Setenv("SCOUT_AGENT_TOKEN_CLEANUP_PAGE_SIZE", "25")
	if DefaultAgentEnrollmentConfig().EnrollmentRequestsEnabled {
		t.Fatal("tokens made outside the hub must be off by default")
	}
	t.Setenv("SCOUT_AGENT_ENROLLMENT_REQUESTS_ENABLED", "true")
	t.Setenv("SCOUT_AGENT_BOOTSTRAP_MAX_MESSAGE_BYTES", "131072")
	t.Setenv("SCOUT_AGENT_ACCESS_CREDENTIAL_MAX_TTL", "3h")
	t.Setenv("SCOUT_AGENT_ACCESS_CACHE_CAPACITY", "64")
	t.Setenv("SCOUT_AGENT_ACCESS_WATCH_RETRY_DELAY", "2s")
	t.Setenv("SCOUT_AGENT_CREDENTIAL_RECONCILE_RETRY_DELAY", "3s")
	t.Setenv("SCOUT_AGENT_CREDENTIAL_INFORMER_REFRESH_TIMEOUT", "21s")
	t.Setenv("SCOUT_AGENT_CREDENTIAL_SESSION_CLOSE_TIMEOUT", "7s")
	t.Setenv("SCOUT_AGENT_TUNNEL_ENABLED", "true")
	t.Setenv("SCOUT_AGENT_TUNNEL_ADDRESS", "gateway.test:50055")
	t.Setenv("SCOUT_AGENT_TUNNEL_SERVER_NAME", "gateway.test")
	t.Setenv("SCOUT_AGENT_TUNNEL_MAX_CONNECTIONS", "128")
	t.Setenv("SCOUT_AGENT_TUNNEL_STREAM_WINDOW", "524288")
	t.Setenv("SCOUT_AGENT_MAX_CONTROL_CONNECTIONS", "6000")
	cfg, err := LoadAgentEnrollmentConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.TokenDefaultTTL != 2*time.Hour || cfg.TokenMaxTTL != 4*time.Hour || cfg.TokenDefaultInstallations != 7 || cfg.TokenCleanupInterval != 30*time.Minute || cfg.TokenCleanupPageSize != 25 || cfg.BootstrapMaxMessageBytes != 131072 || cfg.AccessCredentialMaxTTL != 3*time.Hour || cfg.AccessCacheCapacity != 64 || cfg.AccessWatchRetryDelay != 2*time.Second || cfg.CredentialReconcileRetryDelay != 3*time.Second || cfg.CredentialInformerRefreshTimeout != 21*time.Second || cfg.CredentialSessionCloseTimeout != 7*time.Second || !cfg.TunnelEnabled || cfg.TunnelMaxConnections != 128 || cfg.MaxControlConnections != 6000 {
		t.Fatalf("unexpected config: %#v", cfg)
	}
	if !cfg.EnrollmentRequestsEnabled {
		t.Fatal("SCOUT_AGENT_ENROLLMENT_REQUESTS_ENABLED was not read")
	}
	if cfg.TunnelStreamWindow != 512*1024 {
		t.Fatalf("tunnel stream window = %d", cfg.TunnelStreamWindow)
	}
	// The timeout leaves room for a ping queued behind bulk data.
	if cfg.AgentKeepaliveTime != 30*time.Second || cfg.AgentKeepaliveTimeout != 20*time.Second {
		t.Fatalf("agent keepalive defaults = %s/%s", cfg.AgentKeepaliveTime, cfg.AgentKeepaliveTimeout)
	}
	if cfg.TunnelReplicasAddress != "" || cfg.TunnelReplicasRefresh != 5*time.Second {
		t.Fatalf("tunnel replicas defaults = %q/%s", cfg.TunnelReplicasAddress, cfg.TunnelReplicasRefresh)
	}
	t.Setenv("SCOUT_AGENT_TUNNEL_REPLICAS_ADDRESS", "gateway-replicas.test:50055")
	t.Setenv("SCOUT_AGENT_TUNNEL_REPLICAS_REFRESH", "3s")
	t.Setenv("SCOUT_AGENT_REGISTRY_REPLICAS_ADDRESS", "gateway-replicas.test:50053")
	if cfg, err = LoadAgentEnrollmentConfigFromEnv(); err != nil || cfg.TunnelReplicasAddress != "gateway-replicas.test:50055" || cfg.TunnelReplicasRefresh != 3*time.Second || cfg.RegistryReplicasAddress != "gateway-replicas.test:50053" {
		t.Fatalf("tunnel replicas overrides = %v / %+v", err, cfg)
	}
	t.Setenv("SCOUT_AGENT_SERVER_KEEPALIVE_TIME", "45s")
	t.Setenv("SCOUT_AGENT_SERVER_KEEPALIVE_TIMEOUT", "5s")
	if cfg, err = LoadAgentEnrollmentConfigFromEnv(); err != nil || cfg.AgentKeepaliveTime != 45*time.Second || cfg.AgentKeepaliveTimeout != 5*time.Second {
		t.Fatalf("agent keepalive overrides = %v / %+v", err, cfg)
	}
	if cfg.AccessWatchGrace != 30*time.Second {
		t.Fatalf("access watch grace default = %s", cfg.AccessWatchGrace)
	}
	if cfg.AccessWatchRetryMaxDelay != 15*time.Second {
		t.Fatalf("access watch retry ceiling default = %s", cfg.AccessWatchRetryMaxDelay)
	}
	t.Setenv("SCOUT_AGENT_ACCESS_WATCH_RETRY_MAX_DELAY", "10s")
	if cfg, err = LoadAgentEnrollmentConfigFromEnv(); err != nil || cfg.AccessWatchRetryMaxDelay != 10*time.Second {
		t.Fatalf("access watch retry ceiling override = %v / %s", err, cfg.AccessWatchRetryMaxDelay)
	}
	// An older install's retry delay above the ceiling (an upgrade renders the
	// 15s default): no backoff instead of a refused start.
	t.Setenv("SCOUT_AGENT_ACCESS_WATCH_RETRY_DELAY", "30s")
	t.Setenv("SCOUT_AGENT_ACCESS_WATCH_RETRY_MAX_DELAY", "15s")
	if cfg, err = LoadAgentEnrollmentConfigFromEnv(); err != nil || cfg.AccessWatchRetryMaxDelay != 30*time.Second {
		t.Fatalf("ceiling below the retry delay = %v / %s, want 30s", err, cfg.AccessWatchRetryMaxDelay)
	}
	t.Setenv("SCOUT_AGENT_ACCESS_WATCH_RETRY_DELAY", "1s")
	t.Setenv("SCOUT_AGENT_ACCESS_WATCH_GRACE", "0s")
	if cfg, err = LoadAgentEnrollmentConfigFromEnv(); err != nil || cfg.AccessWatchGrace != 0 {
		t.Fatalf("access watch grace off = %v / %s", err, cfg.AccessWatchGrace)
	}

	t.Setenv("SCOUT_AGENT_MAX_CSR_BYTES", "unbounded")
	if _, err := LoadAgentEnrollmentConfigFromEnv(); err == nil || !strings.Contains(err.Error(), "SCOUT_AGENT_MAX_CSR_BYTES") {
		t.Fatalf("malformed bound error = %v", err)
	}
}

func TestAgentEnrollmentConfig_RejectsUnsafeRelationships(t *testing.T) {
	// By the error each value must get: another rule refusing it first would
	// leave its own unchecked.
	for want, tests := range map[string][]func(*AgentEnrollmentConfig){
		"agent enrollment token TTLs must be ordered": {
			func(cfg *AgentEnrollmentConfig) { cfg.TokenDefaultTTL = cfg.TokenMaxTTL + time.Second },
			func(cfg *AgentEnrollmentConfig) { cfg.TokenMaxTTL = maximumEnrollmentTokenTTL + time.Second },
		},
		"agent certificate TTLs must be ordered": {
			func(cfg *AgentEnrollmentConfig) { cfg.AgentCertificateTTL = cfg.AgentCertificateMaxTTL + time.Second },
			func(cfg *AgentEnrollmentConfig) {
				cfg.AgentCertificateMaxTTL = maximumAgentCertificateTTL + time.Second
			},
		},
		"agent certificate TTLs must be whole seconds": {
			func(cfg *AgentEnrollmentConfig) { cfg.AgentCertificateTTL = 1500 * time.Millisecond },
			func(cfg *AgentEnrollmentConfig) { cfg.AgentCertificateTTL = 500 * time.Millisecond },
			func(cfg *AgentEnrollmentConfig) {
				cfg.AgentCertificateTTL = time.Hour
				cfg.AgentCertificateMaxTTL = 2*time.Hour + 500*time.Millisecond
			},
		},
		"agent enrollment installation limits must be": {
			func(cfg *AgentEnrollmentConfig) { cfg.TokenDefaultInstallations = cfg.TokenMaxInstallations + 1 },
		},
		"page size must be between 1 and 1000": {
			func(cfg *AgentEnrollmentConfig) { cfg.TokenCleanupPageSize = 1001 },
		},
		"SCOUT_AGENT_RECOVERY_RECONCILE_TIMEOUT must be": {
			func(cfg *AgentEnrollmentConfig) { cfg.RecoveryReconcileTimeout = time.Minute + time.Nanosecond },
		},
		"SCOUT_AGENT_MAX_CERTIFICATES_PER_CLUSTER must be": {
			func(cfg *AgentEnrollmentConfig) { cfg.MaxCertificatesPerCluster = 0 },
		},
		"SCOUT_AGENT_MAX_CSR_BYTES must be": {
			func(cfg *AgentEnrollmentConfig) { cfg.MaxCSRBytes = 1024*1024 + 1 },
		},
		"SCOUT_AGENT_MAX_BOOTSTRAP_CONNECTIONS must be": {
			func(cfg *AgentEnrollmentConfig) { cfg.MaxBootstrapConnections = 65537 },
		},
		"SCOUT_AGENT_MAX_CONTROL_CONNECTIONS must be": {
			func(cfg *AgentEnrollmentConfig) { cfg.MaxControlConnections = 0 },
			func(cfg *AgentEnrollmentConfig) { cfg.MaxControlConnections = 65537 },
		},
		"SCOUT_AGENT_ACCESS_WATCH_RETRY_MAX_DELAY must be": {
			func(cfg *AgentEnrollmentConfig) {
				cfg.AccessWatchRetryMaxDelay = cfg.AccessWatchRetryDelay - time.Millisecond
			},
			func(cfg *AgentEnrollmentConfig) { cfg.AccessWatchRetryMaxDelay = 5*time.Minute + time.Second },
		},
		"SCOUT_AGENT_ACCESS_CREDENTIAL_MAX_TTL must be": {
			func(cfg *AgentEnrollmentConfig) { cfg.AccessCredentialMaxTTL = 24*time.Hour + time.Second },
			func(cfg *AgentEnrollmentConfig) { cfg.AccessCredentialMaxTTL = time.Second + time.Nanosecond },
		},
		"SCOUT_AGENT_ACCESS_CACHE_CAPACITY must be": {
			func(cfg *AgentEnrollmentConfig) { cfg.AccessCacheCapacity = 0 },
			func(cfg *AgentEnrollmentConfig) { cfg.AccessCacheCapacity = 4097 },
		},
		"SCOUT_AGENT_ACCESS_WATCH_RETRY_DELAY must be": {
			func(cfg *AgentEnrollmentConfig) { cfg.AccessWatchRetryDelay = 99 * time.Millisecond },
			func(cfg *AgentEnrollmentConfig) { cfg.AccessWatchRetryDelay = time.Minute + time.Nanosecond },
		},
		"agent credential reconciliation delays and timeouts must be": {
			func(cfg *AgentEnrollmentConfig) { cfg.CredentialReconcileRetryDelay = 0 },
			func(cfg *AgentEnrollmentConfig) { cfg.CredentialInformerRefreshTimeout = time.Minute + time.Nanosecond },
			func(cfg *AgentEnrollmentConfig) { cfg.CredentialSessionCloseTimeout = 0 },
		},
		"SCOUT_AGENT_TUNNEL_CONNECT_TIMEOUT must not": {
			func(cfg *AgentEnrollmentConfig) { cfg.TunnelConnectTimeout = time.Minute + time.Nanosecond },
		},
		"SCOUT_AGENT_TUNNEL_MAX_CONNECTIONS must be": {
			func(cfg *AgentEnrollmentConfig) { cfg.TunnelMaxConnections = 65537 },
		},
		// gRPC ignores windows below 64KiB.
		"SCOUT_AGENT_TUNNEL_STREAM_WINDOW must be": {
			func(cfg *AgentEnrollmentConfig) { cfg.TunnelStreamWindow = 64*1024 - 1 },
			func(cfg *AgentEnrollmentConfig) { cfg.TunnelStreamWindow = 16*1024*1024 + 1 },
		},
		"SCOUT_AGENT_TUNNEL_REPLICAS_REFRESH must be": {
			func(cfg *AgentEnrollmentConfig) { cfg.TunnelReplicasRefresh = time.Second - time.Nanosecond },
			func(cfg *AgentEnrollmentConfig) { cfg.TunnelReplicasRefresh = time.Minute + time.Nanosecond },
		},
		"SCOUT_AGENT_SERVER_KEEPALIVE_TIME must be": {
			func(cfg *AgentEnrollmentConfig) { cfg.AgentKeepaliveTime = 10*time.Second - time.Nanosecond },
			func(cfg *AgentEnrollmentConfig) { cfg.AgentKeepaliveTime = time.Hour + time.Nanosecond },
		},
		"SCOUT_AGENT_SERVER_KEEPALIVE_TIMEOUT must be": {
			func(cfg *AgentEnrollmentConfig) { cfg.AgentKeepaliveTimeout = time.Second - time.Nanosecond },
			func(cfg *AgentEnrollmentConfig) { cfg.AgentKeepaliveTimeout = time.Minute + time.Nanosecond },
		},
		"SCOUT_AGENT_ACCESS_WATCH_GRACE must be": {
			func(cfg *AgentEnrollmentConfig) { cfg.AccessWatchGrace = time.Second - time.Nanosecond },
			func(cfg *AgentEnrollmentConfig) { cfg.AccessWatchGrace = 5*time.Minute + time.Nanosecond },
		},
	} {
		for i, mutate := range tests {
			cfg := DefaultAgentEnrollmentConfig()
			mutate(cfg)
			if err := cfg.Validate(config.ProcessRoleDefault, true, false); err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("case %d of %q: %v", i, want, err)
			}
		}
	}
}

// An outage of the hub longer than the certificate TTL must not cut off the
// agents: certificates last 14 days by default, at most 30, and an
// expired one may still be renewed for 90 days unless the grace is turned off.
func TestAgentEnrollmentConfig_CertificateLifetimeAndExpiredRenewalGrace(t *testing.T) {
	cfg := DefaultAgentEnrollmentConfig()
	if cfg.AgentCertificateTTL != 14*24*time.Hour || cfg.AgentCertificateMaxTTL != 30*24*time.Hour || cfg.AgentExpiredRenewalGrace != 90*24*time.Hour {
		t.Fatalf("defaults = %s/%s/%s", cfg.AgentCertificateTTL, cfg.AgentCertificateMaxTTL, cfg.AgentExpiredRenewalGrace)
	}
	for _, tc := range []struct {
		name   string
		mutate func(*AgentEnrollmentConfig)
		want   string
	}{
		{"ceiling", func(c *AgentEnrollmentConfig) {
			c.AgentCertificateMaxTTL = 30 * 24 * time.Hour
			c.AgentCertificateTTL = c.AgentCertificateMaxTTL
		}, ""},
		{"above the ceiling", func(c *AgentEnrollmentConfig) { c.AgentCertificateMaxTTL = 30*24*time.Hour + time.Second }, "at most 30d"},
		{"grace off", func(c *AgentEnrollmentConfig) { c.AgentExpiredRenewalGrace = 0 }, ""},
		{"shortest grace", func(c *AgentEnrollmentConfig) { c.AgentExpiredRenewalGrace = time.Minute }, ""},
		{"longest grace", func(c *AgentEnrollmentConfig) { c.AgentExpiredRenewalGrace = 365 * 24 * time.Hour }, ""},
		{"grace too short", func(c *AgentEnrollmentConfig) { c.AgentExpiredRenewalGrace = 59 * time.Second }, "SCOUT_AGENT_EXPIRED_RENEWAL_GRACE"},
		{"grace too long", func(c *AgentEnrollmentConfig) { c.AgentExpiredRenewalGrace = 365*24*time.Hour + time.Second }, "SCOUT_AGENT_EXPIRED_RENEWAL_GRACE"},
		{"grace negative", func(c *AgentEnrollmentConfig) { c.AgentExpiredRenewalGrace = -time.Hour }, "SCOUT_AGENT_EXPIRED_RENEWAL_GRACE"},
		{"grace fractional", func(c *AgentEnrollmentConfig) { c.AgentExpiredRenewalGrace = time.Hour + 500*time.Millisecond }, "SCOUT_AGENT_EXPIRED_RENEWAL_GRACE"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := DefaultAgentEnrollmentConfig()
			tc.mutate(c)
			err := c.Validate(config.ProcessRoleDefault, true, false)
			if tc.want == "" && err != nil {
				t.Fatalf("Validate() = %v", err)
			}
			if tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("Validate() = %v, want %s", err, tc.want)
			}
		})
	}
	t.Setenv("SCOUT_AGENT_EXPIRED_RENEWAL_GRACE", "0")
	if loaded, err := LoadAgentEnrollmentConfigFromEnv(); err != nil || loaded.AgentExpiredRenewalGrace != 0 {
		t.Fatalf("grace off = %v / %+v", err, loaded)
	}
	t.Setenv("SCOUT_AGENT_EXPIRED_RENEWAL_GRACE", "10m")
	if loaded, err := LoadAgentEnrollmentConfigFromEnv(); err != nil || loaded.AgentExpiredRenewalGrace != 10*time.Minute {
		t.Fatalf("grace override = %v / %+v", err, loaded)
	}
	t.Setenv("SCOUT_AGENT_EXPIRED_RENEWAL_GRACE", "forever")
	if _, err := LoadAgentEnrollmentConfigFromEnv(); err == nil || !strings.Contains(err.Error(), "SCOUT_AGENT_EXPIRED_RENEWAL_GRACE") {
		t.Fatalf("malformed grace error = %v", err)
	}
}

func TestAgentEnrollmentConfig_RequiresControlHeadroom(t *testing.T) {
	cfg := DefaultAgentEnrollmentConfig()
	if err := cfg.ValidateControlCapacity(4096); err != nil {
		t.Fatal(err)
	}
	cfg.MaxControlConnections = 5119
	if err := cfg.ValidateControlCapacity(4096); err == nil || !strings.Contains(err.Error(), "SCOUT_AGENT_MAX_CONTROL_CONNECTIONS") {
		t.Fatalf("insufficient control capacity error = %v", err)
	}
	cfg.MaxControlConnections = 5120
	cfg.MaxBootstrapConnections = 1025
	if err := cfg.ValidateControlCapacity(4096); err == nil {
		t.Fatal("larger bootstrap headroom did not invalidate control capacity")
	}
}

func TestAgentEnrollmentConfig_RequiresRenewalOverlapCapacity(t *testing.T) {
	cfg := DefaultAgentEnrollmentConfig()
	if err := cfg.ValidateCertificateOverlap(16); err != nil {
		t.Fatal(err)
	}
	cfg.MaxCertificatesPerCluster = 31
	if err := cfg.ValidateCertificateOverlap(16); err == nil {
		t.Fatal("certificate capacity below two records per instance was accepted")
	}
	if err := cfg.ValidateCertificateOverlap(513); err == nil {
		t.Fatal("instance bound that cannot fit two records within the hard cap was accepted")
	}
}
