// enrollment.go defines the bounded admin-client and gateway
// bootstrap/token/certificate configuration (SCOUT_AGENT_*). Every duration and
// limit is sourced from the environment and validated before runtime wiring.
package agentconfig

import (
	"fmt"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/util/validation"

	"vortilis.com/vorpilot/internal/config"
)

const (
	maximumEnrollmentTokenTTL  = 30 * 24 * time.Hour
	maximumAgentCertificateTTL = 30 * 24 * time.Hour
	maximumExpiredRenewalGrace = 365 * 24 * time.Hour
)

// AgentEnrollmentConfig configures both sides of the enrollment boundary.
// Registry client fields are consumed by every process that loads this config
// except the agent; bootstrap, token, and signing fields are consumed only by
// tunnel-gateway. The public enrollment admin API stays with the main Scout.
type AgentEnrollmentConfig struct {
	// Exposed through GetConfig so the UI can offer agent onboarding:
	// the hub's Wire hands it to the core's runtime config.
	Enabled                          bool          `json:"enabled"`
	RegistryAddress                  string        `json:"registry_address"`
	RegistryServerName               string        `json:"registry_server_name"`
	RegistryCAFile                   string        `json:"registry_ca_file"`
	RegistryClientCertFile           string        `json:"registry_client_cert_file"`
	RegistryClientKeyFile            string        `json:"registry_client_key_file"`
	RegistryRPCTimeout               time.Duration `json:"registry_rpc_timeout"`
	AccessCacheCapacity              int           `json:"access_cache_capacity"`
	AccessWatchRetryDelay            time.Duration `json:"access_watch_retry_delay"`
	AccessWatchRetryMaxDelay         time.Duration `json:"access_watch_retry_max_delay"` // ceiling of the doubling pause of a failing access watch
	CredentialReconcileRetryDelay    time.Duration `json:"credential_reconcile_retry_delay"`
	CredentialInformerRefreshTimeout time.Duration `json:"credential_informer_refresh_timeout"`
	CredentialSessionCloseTimeout    time.Duration `json:"credential_session_close_timeout"`
	TunnelEnabled                    bool          `json:"tunnel_enabled"`
	TunnelAddress                    string        `json:"tunnel_address"`
	TunnelServerName                 string        `json:"tunnel_server_name"`
	TunnelConnectTimeout             time.Duration `json:"tunnel_connect_timeout"`
	TunnelMaxConnections             int           `json:"tunnel_max_connections"`
	BootstrapListenAddress           string        `json:"bootstrap_listen_address"`
	BootstrapTLSCertFile             string        `json:"bootstrap_tls_cert_file"`
	BootstrapTLSKeyFile              string        `json:"bootstrap_tls_key_file"`
	AgentCACertFile                  string        `json:"agent_ca_cert_file"`
	AgentCAKeyFile                   string        `json:"agent_ca_key_file"`
	TokenDefaultTTL                  time.Duration `json:"token_default_ttl"`
	TokenMaxTTL                      time.Duration `json:"token_max_ttl"`
	TokenDefaultInstallations        int           `json:"token_default_installations"`
	TokenMaxInstallations            int           `json:"token_max_installations"`
	TokenCleanupInterval             time.Duration `json:"token_cleanup_interval"`
	TokenCleanupPageSize             int64         `json:"token_cleanup_page_size"`
	// EnrollmentRequestsEnabled: the gateway accepts tokens made outside the
	// hub, put as labeled Secrets into the registry namespace
	// (registry/kubernetes_enrollment_requests.go). Off by default: whoever
	// may create those Secrets connects clusters.
	EnrollmentRequestsEnabled bool          `json:"enrollment_requests_enabled"`
	RecoveryReconcileTimeout  time.Duration `json:"recovery_reconcile_timeout"`
	AgentCertificateTTL       time.Duration `json:"agent_certificate_ttl"`
	AgentCertificateMaxTTL    time.Duration `json:"agent_certificate_max_ttl"`
	// AgentExpiredRenewalGrace is how long after its certificate expired an
	// agent may still renew it by proving its key, without a token:
	// an outage of the hub longer than the certificate TTL must not cut off
	// every agent. Zero turns the renewal after expiry off. Revoke, an agent
	// CA key change and removal still need explicit recovery.
	AgentExpiredRenewalGrace  time.Duration `json:"agent_expired_renewal_grace"`
	AccessCredentialMaxTTL    time.Duration `json:"access_credential_max_ttl"`
	MaxCertificatesPerCluster int           `json:"max_certificates_per_cluster"`
	MaxCSRBytes               int           `json:"max_csr_bytes"`
	// MaxBootstrapConnections is the room MaxControlConnections keeps for agents
	// that enroll or reconnect, not a limit of its own: connections without a
	// client certificate have a fixed one (gatewayserver/unproven.go).
	MaxBootstrapConnections  int           `json:"max_bootstrap_connections"`
	MaxControlConnections    int           `json:"max_control_connections"`
	BootstrapMaxMessageBytes int           `json:"bootstrap_max_message_bytes"`
	BootstrapShutdownTimeout time.Duration `json:"bootstrap_shutdown_timeout"`
	// AgentKeepaliveTime / AgentKeepaliveTimeout: the gateway pings every agent
	// connection (control and tunnel) and drops one that does not answer. A
	// half-open or stalled agent then leaves within Time+Timeout, so no dial
	// goes to it any more and its reconnect replaces it; TCP keepalive
	// alone misses a stopped process, whose kernel still answers. The timeout
	// leaves room for a ping queued behind bulk data on a slow link.
	AgentKeepaliveTime    time.Duration `json:"agent_keepalive_time"`
	AgentKeepaliveTimeout time.Duration `json:"agent_keepalive_timeout"`
	// AgentHandshakeTimeout bounds the TLS and HTTP/2 handshake of an agent
	// connection on both agent listeners; AgentControlMaxIdle sends away a
	// control connection that carries no call. Both listeners take a
	// connection slot before the handshake and face the network directly in
	// the loadBalancer ingress mode: without these a silent or idle
	// peer would hold its slot for gRPC's two-minute default, or for ever. A
	// real agent always keeps its lifecycle watch open on the control listener.
	AgentHandshakeTimeout time.Duration `json:"agent_handshake_timeout"`
	AgentControlMaxIdle   time.Duration `json:"agent_control_max_idle"`
	// AgentUnauthenticatedMaxAge closes a control connection that presented no
	// client certificate this long after its handshake. Such a peer may open a
	// call and never send its body, which keeps the connection out of
	// AgentControlMaxIdle and has no deadline. Bootstrap and recovery are one
	// short call each; agents with an identity present their certificate.
	AgentUnauthenticatedMaxAge time.Duration `json:"agent_unauthenticated_max_age"`
	// TunnelReplicasAddress is the headless Service of the gateway replicas
	// (host:port of their Scout tunnel listener). When set, Scout keeps a
	// connection to every ready replica and a dial tries them until one has
	// the agent; TunnelAddress stays the fallback.
	// TunnelReplicasRefresh bounds how stale the cached replica list may get.
	TunnelReplicasAddress string        `json:"tunnel_replicas_address"`
	TunnelReplicasRefresh time.Duration `json:"tunnel_replicas_refresh"`
	// TunnelStreamWindow is the HTTP/2 flow-control window of every tunnel
	// stream Scout opens to the gateway: the same hub value the gateway uses.
	TunnelStreamWindow int `json:"tunnel_stream_window"`
	// RegistryReplicasAddress is the same headless Service at the registry
	// port. When set, the catalog leader asks every ready replica which agents
	// it holds a tunnel to and publishes the count.
	RegistryReplicasAddress string `json:"registry_replicas_address"`
	// AccessWatchGrace keeps an agent cluster's last access credential usable
	// while its watch reconnects after a transport break — the gateway replica
	// serving it went away — so the cluster's sessions on this replica
	// stay open. Zero publishes the credential unavailable at once, as before.
	AccessWatchGrace time.Duration `json:"access_watch_grace"`
}

// DefaultAgentEnrollmentConfig returns conservative finite defaults while
// leaving the main-Scout registry endpoint unset until the chart enables it.
func DefaultAgentEnrollmentConfig() *AgentEnrollmentConfig {
	return &AgentEnrollmentConfig{
		RegistryRPCTimeout:               5 * time.Second,
		AccessCacheCapacity:              256,
		AccessWatchRetryDelay:            time.Second,
		AccessWatchRetryMaxDelay:         15 * time.Second,
		CredentialReconcileRetryDelay:    2 * time.Second,
		CredentialInformerRefreshTimeout: 15 * time.Second,
		CredentialSessionCloseTimeout:    5 * time.Second,
		TunnelConnectTimeout:             10 * time.Second,
		TunnelMaxConnections:             4096,
		TunnelStreamWindow:               1024 * 1024,
		TunnelReplicasRefresh:            5 * time.Second,
		BootstrapListenAddress:           "0.0.0.0:50054",
		BootstrapTLSCertFile:             "/etc/scout/gateway/agent-server-tls/tls.crt",
		BootstrapTLSKeyFile:              "/etc/scout/gateway/agent-server-tls/tls.key",
		AgentCACertFile:                  "/etc/scout/gateway/agent-ca/tls.crt",
		AgentCAKeyFile:                   "/etc/scout/gateway/agent-ca/tls.key",
		TokenDefaultTTL:                  24 * time.Hour,
		TokenMaxTTL:                      30 * 24 * time.Hour,
		TokenDefaultInstallations:        100,
		TokenMaxInstallations:            4096,
		TokenCleanupInterval:             15 * time.Minute,
		TokenCleanupPageSize:             100,
		RecoveryReconcileTimeout:         5 * time.Second,
		AgentCertificateTTL:              14 * 24 * time.Hour,
		AgentCertificateMaxTTL:           30 * 24 * time.Hour,
		AgentExpiredRenewalGrace:         90 * 24 * time.Hour,
		AccessCredentialMaxTTL:           24 * time.Hour,
		MaxCertificatesPerCluster:        32,
		MaxCSRBytes:                      16 * 1024,
		MaxBootstrapConnections:          1024,
		MaxControlConnections:            5120,
		BootstrapMaxMessageBytes:         256 * 1024,
		BootstrapShutdownTimeout:         10 * time.Second,
		AgentKeepaliveTime:               30 * time.Second,
		AgentKeepaliveTimeout:            20 * time.Second,
		AgentHandshakeTimeout:            10 * time.Second,
		AgentControlMaxIdle:              5 * time.Minute,
		AgentUnauthenticatedMaxAge:       time.Minute,
		AccessWatchGrace:                 30 * time.Second,
	}
}

// ValidateCertificateOverlap ensures every supported concurrent agent key can
// retain its authenticating leaf while a new-key renewal is committed.
func (c *AgentEnrollmentConfig) ValidateCertificateOverlap(maxInstancesPerCluster int) error {
	if c == nil || maxInstancesPerCluster <= 0 {
		return fmt.Errorf("agent certificate overlap requires a positive instance bound")
	}
	if maxInstancesPerCluster > 512 || c.MaxCertificatesPerCluster < 2*maxInstancesPerCluster {
		return fmt.Errorf("SCOUT_AGENT_MAX_CERTIFICATES_PER_CLUSTER must be at least twice SCOUT_GATEWAY_MAX_INSTANCES_PER_CLUSTER")
	}
	return nil
}

// ValidateControlCapacity reserves one long-lived control connection per live
// cluster plus a bootstrap/reconnect headroom. Multi-instance sizing requires
// an explicitly higher connection budget and separate load evidence.
func (c *AgentEnrollmentConfig) ValidateControlCapacity(maxLiveClusters int) error {
	if c == nil || maxLiveClusters <= 0 {
		return fmt.Errorf("agent control capacity requires a positive live cluster bound")
	}
	if c.MaxControlConnections < maxLiveClusters+c.MaxBootstrapConnections {
		return fmt.Errorf("SCOUT_AGENT_MAX_CONTROL_CONNECTIONS must be at least SCOUT_GATEWAY_MAX_LIVE_CLUSTERS+SCOUT_AGENT_MAX_BOOTSTRAP_CONNECTIONS")
	}
	return nil
}

// LoadAgentEnrollmentConfig strictly parses explicit values from env: a
// malformed value is an error rather than a silent default. It does not
// validate (Validate needs the role).
func LoadAgentEnrollmentConfig(env config.EnvSource) (*AgentEnrollmentConfig, error) {
	cfg := DefaultAgentEnrollmentConfig()
	var err error
	if cfg.Enabled, err = env.Bool("SCOUT_AGENT_ENROLLMENT_ENABLED", cfg.Enabled); err != nil {
		return nil, err
	}
	if cfg.TunnelEnabled, err = env.Bool("SCOUT_AGENT_TUNNEL_ENABLED", cfg.TunnelEnabled); err != nil {
		return nil, err
	}
	if cfg.EnrollmentRequestsEnabled, err = env.Bool("SCOUT_AGENT_ENROLLMENT_REQUESTS_ENABLED", cfg.EnrollmentRequestsEnabled); err != nil {
		return nil, err
	}
	for _, setting := range []struct {
		key, defaultValue string
		target            *string
	}{
		{"SCOUT_AGENT_REGISTRY_ADDRESS", "", &cfg.RegistryAddress},
		{"SCOUT_AGENT_REGISTRY_SERVER_NAME", "", &cfg.RegistryServerName},
		{"SCOUT_AGENT_REGISTRY_CA_FILE", "/etc/scout/registry-client/ca.crt", &cfg.RegistryCAFile},
		{"SCOUT_AGENT_REGISTRY_CLIENT_CERT_FILE", "/etc/scout/registry-client/tls.crt", &cfg.RegistryClientCertFile},
		{"SCOUT_AGENT_REGISTRY_CLIENT_KEY_FILE", "/etc/scout/registry-client/tls.key", &cfg.RegistryClientKeyFile},
		{"SCOUT_AGENT_TUNNEL_ADDRESS", "", &cfg.TunnelAddress},
		{"SCOUT_AGENT_TUNNEL_SERVER_NAME", "", &cfg.TunnelServerName},
		{"SCOUT_AGENT_TUNNEL_REPLICAS_ADDRESS", "", &cfg.TunnelReplicasAddress},
		{"SCOUT_AGENT_REGISTRY_REPLICAS_ADDRESS", "", &cfg.RegistryReplicasAddress},
		{"SCOUT_AGENT_BOOTSTRAP_LISTEN_ADDRESS", cfg.BootstrapListenAddress, &cfg.BootstrapListenAddress},
		{"SCOUT_AGENT_BOOTSTRAP_TLS_CERT_FILE", cfg.BootstrapTLSCertFile, &cfg.BootstrapTLSCertFile},
		{"SCOUT_AGENT_BOOTSTRAP_TLS_KEY_FILE", cfg.BootstrapTLSKeyFile, &cfg.BootstrapTLSKeyFile},
		{"SCOUT_AGENT_CA_CERT_FILE", cfg.AgentCACertFile, &cfg.AgentCACertFile},
		{"SCOUT_AGENT_CA_KEY_FILE", cfg.AgentCAKeyFile, &cfg.AgentCAKeyFile},
	} {
		*setting.target = env.String(setting.key, setting.defaultValue)
	}
	for _, setting := range []struct {
		key    string
		target *time.Duration
	}{
		{"SCOUT_AGENT_REGISTRY_RPC_TIMEOUT", &cfg.RegistryRPCTimeout},
		{"SCOUT_AGENT_ACCESS_WATCH_RETRY_DELAY", &cfg.AccessWatchRetryDelay},
		{"SCOUT_AGENT_ACCESS_WATCH_RETRY_MAX_DELAY", &cfg.AccessWatchRetryMaxDelay},
		{"SCOUT_AGENT_ACCESS_WATCH_GRACE", &cfg.AccessWatchGrace},
		{"SCOUT_AGENT_CREDENTIAL_RECONCILE_RETRY_DELAY", &cfg.CredentialReconcileRetryDelay},
		{"SCOUT_AGENT_CREDENTIAL_INFORMER_REFRESH_TIMEOUT", &cfg.CredentialInformerRefreshTimeout},
		{"SCOUT_AGENT_CREDENTIAL_SESSION_CLOSE_TIMEOUT", &cfg.CredentialSessionCloseTimeout},
		{"SCOUT_AGENT_TUNNEL_CONNECT_TIMEOUT", &cfg.TunnelConnectTimeout},
		{"SCOUT_AGENT_TUNNEL_REPLICAS_REFRESH", &cfg.TunnelReplicasRefresh},
		{"SCOUT_AGENT_TOKEN_DEFAULT_TTL", &cfg.TokenDefaultTTL},
		{"SCOUT_AGENT_TOKEN_MAX_TTL", &cfg.TokenMaxTTL},
		{"SCOUT_AGENT_TOKEN_CLEANUP_INTERVAL", &cfg.TokenCleanupInterval},
		{"SCOUT_AGENT_RECOVERY_RECONCILE_TIMEOUT", &cfg.RecoveryReconcileTimeout},
		{"SCOUT_AGENT_CERTIFICATE_TTL", &cfg.AgentCertificateTTL},
		{"SCOUT_AGENT_CERTIFICATE_MAX_TTL", &cfg.AgentCertificateMaxTTL},
		{"SCOUT_AGENT_EXPIRED_RENEWAL_GRACE", &cfg.AgentExpiredRenewalGrace},
		{"SCOUT_AGENT_ACCESS_CREDENTIAL_MAX_TTL", &cfg.AccessCredentialMaxTTL},
		{"SCOUT_AGENT_BOOTSTRAP_SHUTDOWN_TIMEOUT", &cfg.BootstrapShutdownTimeout},
		{"SCOUT_AGENT_SERVER_KEEPALIVE_TIME", &cfg.AgentKeepaliveTime},
		{"SCOUT_AGENT_SERVER_KEEPALIVE_TIMEOUT", &cfg.AgentKeepaliveTimeout},
		{"SCOUT_AGENT_SERVER_HANDSHAKE_TIMEOUT", &cfg.AgentHandshakeTimeout},
		{"SCOUT_AGENT_CONTROL_MAX_IDLE", &cfg.AgentControlMaxIdle},
		{"SCOUT_AGENT_UNAUTHENTICATED_CONNECTION_MAX_AGE", &cfg.AgentUnauthenticatedMaxAge},
	} {
		if *setting.target, err = env.Duration(setting.key, *setting.target); err != nil {
			return nil, err
		}
	}
	// A ceiling below the first pause would stop the process at start: an
	// install whose retry delay is above the ceiling's default (15s, which an
	// upgrade that reuses older values renders) would crash-loop. Such a ceiling
	// means no backoff — the pause stays the retry delay, as before.
	cfg.AccessWatchRetryMaxDelay = max(cfg.AccessWatchRetryMaxDelay, cfg.AccessWatchRetryDelay)
	for _, setting := range []struct {
		key    string
		target *int
	}{
		{"SCOUT_AGENT_ACCESS_CACHE_CAPACITY", &cfg.AccessCacheCapacity},
		{"SCOUT_AGENT_TUNNEL_MAX_CONNECTIONS", &cfg.TunnelMaxConnections},
		{"SCOUT_AGENT_TUNNEL_STREAM_WINDOW", &cfg.TunnelStreamWindow},
		{"SCOUT_AGENT_TOKEN_DEFAULT_INSTALLATIONS", &cfg.TokenDefaultInstallations},
		{"SCOUT_AGENT_TOKEN_MAX_INSTALLATIONS", &cfg.TokenMaxInstallations},
		{"SCOUT_AGENT_MAX_CERTIFICATES_PER_CLUSTER", &cfg.MaxCertificatesPerCluster},
		{"SCOUT_AGENT_MAX_CSR_BYTES", &cfg.MaxCSRBytes},
		{"SCOUT_AGENT_MAX_BOOTSTRAP_CONNECTIONS", &cfg.MaxBootstrapConnections},
		{"SCOUT_AGENT_MAX_CONTROL_CONNECTIONS", &cfg.MaxControlConnections},
		{"SCOUT_AGENT_BOOTSTRAP_MAX_MESSAGE_BYTES", &cfg.BootstrapMaxMessageBytes},
	} {
		if *setting.target, err = env.Int(setting.key, *setting.target); err != nil {
			return nil, err
		}
	}
	cleanupPageSize, err := env.Int("SCOUT_AGENT_TOKEN_CLEANUP_PAGE_SIZE", int(cfg.TokenCleanupPageSize))
	if err != nil {
		return nil, err
	}
	cfg.TokenCleanupPageSize = int64(cleanupPageSize)
	return cfg, nil
}

// Validate rejects incomplete role-specific endpoints and unbounded settings.
func (c *AgentEnrollmentConfig) Validate(role config.ProcessRole, licensingRequired, embedded bool) error {
	if c == nil {
		return fmt.Errorf("agent enrollment config is required")
	}
	if c.RegistryRPCTimeout <= 0 || c.TunnelConnectTimeout <= 0 || c.TokenDefaultTTL <= 0 || c.TokenMaxTTL <= 0 || c.TokenCleanupInterval <= 0 || c.RecoveryReconcileTimeout <= 0 || c.AgentCertificateTTL <= 0 || c.AgentCertificateMaxTTL <= 0 || c.AccessCredentialMaxTTL <= 0 || c.BootstrapShutdownTimeout <= 0 {
		return fmt.Errorf("agent enrollment durations must be positive")
	}
	if c.AccessCacheCapacity <= 0 || c.AccessCacheCapacity > 4096 {
		return fmt.Errorf("SCOUT_AGENT_ACCESS_CACHE_CAPACITY must be between 1 and 4096")
	}
	if c.AccessWatchRetryDelay < 100*time.Millisecond || c.AccessWatchRetryDelay > time.Minute {
		return fmt.Errorf("SCOUT_AGENT_ACCESS_WATCH_RETRY_DELAY must be between 100ms and 1m")
	}
	// Small on purpose: a new credential the agent writes waits at most this.
	if c.AccessWatchRetryMaxDelay < c.AccessWatchRetryDelay || c.AccessWatchRetryMaxDelay > 5*time.Minute {
		return fmt.Errorf("SCOUT_AGENT_ACCESS_WATCH_RETRY_MAX_DELAY must be between SCOUT_AGENT_ACCESS_WATCH_RETRY_DELAY and 5m")
	}
	// Bounded: a watch that stays away this long is an outage, not a replica
	// going away, and the cached credential must then fail closed.
	if c.AccessWatchGrace != 0 && (c.AccessWatchGrace < time.Second || c.AccessWatchGrace > 5*time.Minute) {
		return fmt.Errorf("SCOUT_AGENT_ACCESS_WATCH_GRACE must be 0 or between 1s and 5m")
	}
	if c.CredentialReconcileRetryDelay < 100*time.Millisecond || c.CredentialReconcileRetryDelay > time.Minute || c.CredentialInformerRefreshTimeout <= 0 || c.CredentialInformerRefreshTimeout > time.Minute || c.CredentialSessionCloseTimeout <= 0 || c.CredentialSessionCloseTimeout > time.Minute {
		return fmt.Errorf("agent credential reconciliation delays and timeouts must be positive and at most 1m")
	}
	if c.TunnelConnectTimeout > time.Minute {
		return fmt.Errorf("SCOUT_AGENT_TUNNEL_CONNECT_TIMEOUT must not exceed 1m")
	}
	if c.TunnelMaxConnections <= 0 || c.TunnelMaxConnections > 65536 {
		return fmt.Errorf("SCOUT_AGENT_TUNNEL_MAX_CONNECTIONS must be between 1 and 65536")
	}
	// Each tunnel connection is one gateway stream: its window is the most a
	// slow reader holds, and it stops only that connection. gRPC
	// ignores windows below 64KiB.
	if c.TunnelStreamWindow < 64*1024 || c.TunnelStreamWindow > 16*1024*1024 {
		return fmt.Errorf("SCOUT_AGENT_TUNNEL_STREAM_WINDOW must be between 65536 and 16777216")
	}
	if c.TunnelReplicasRefresh < time.Second || c.TunnelReplicasRefresh > time.Minute {
		return fmt.Errorf("SCOUT_AGENT_TUNNEL_REPLICAS_REFRESH must be between 1s and 1m")
	}
	if c.TokenDefaultTTL > c.TokenMaxTTL || c.TokenMaxTTL > maximumEnrollmentTokenTTL {
		return fmt.Errorf("agent enrollment token TTLs must be ordered and at most 30d")
	}
	if c.AgentCertificateTTL > c.AgentCertificateMaxTTL || c.AgentCertificateMaxTTL > maximumAgentCertificateTTL {
		return fmt.Errorf("agent certificate TTLs must be ordered and at most 30d")
	}
	if c.AgentExpiredRenewalGrace != 0 && (c.AgentExpiredRenewalGrace < time.Minute ||
		c.AgentExpiredRenewalGrace > maximumExpiredRenewalGrace || c.AgentExpiredRenewalGrace%time.Second != 0) {
		return fmt.Errorf("SCOUT_AGENT_EXPIRED_RENEWAL_GRACE must be 0 or whole seconds between 1m and 365d")
	}
	if c.AccessCredentialMaxTTL > 24*time.Hour || c.AccessCredentialMaxTTL%time.Second != 0 {
		return fmt.Errorf("SCOUT_AGENT_ACCESS_CREDENTIAL_MAX_TTL must be whole seconds and at most 24h")
	}
	if c.AgentCertificateTTL < time.Second || c.AgentCertificateMaxTTL < time.Second || c.AgentCertificateTTL%time.Second != 0 || c.AgentCertificateMaxTTL%time.Second != 0 {
		return fmt.Errorf("agent certificate TTLs must be whole seconds")
	}
	if c.TokenDefaultInstallations <= 0 || c.TokenDefaultInstallations > c.TokenMaxInstallations || c.TokenMaxInstallations > 4096 {
		return fmt.Errorf("agent enrollment installation limits must be positive, ordered, and at most 4096")
	}
	if c.TokenCleanupInterval > 24*time.Hour || c.TokenCleanupPageSize <= 0 || c.TokenCleanupPageSize > 1000 {
		return fmt.Errorf("agent enrollment token cleanup interval must be at most 24h and page size must be between 1 and 1000")
	}
	if c.RecoveryReconcileTimeout > time.Minute {
		return fmt.Errorf("SCOUT_AGENT_RECOVERY_RECONCILE_TIMEOUT must be at most 1m")
	}
	if c.MaxCertificatesPerCluster <= 0 || c.MaxCertificatesPerCluster > 1024 {
		return fmt.Errorf("SCOUT_AGENT_MAX_CERTIFICATES_PER_CLUSTER must be between 1 and 1024")
	}
	if c.MaxCSRBytes < 1024 || c.MaxCSRBytes > 1024*1024 {
		return fmt.Errorf("SCOUT_AGENT_MAX_CSR_BYTES must be between 1024 and 1048576")
	}
	if c.MaxBootstrapConnections <= 0 || c.MaxBootstrapConnections > 65536 {
		return fmt.Errorf("SCOUT_AGENT_MAX_BOOTSTRAP_CONNECTIONS must be between 1 and 65536")
	}
	if c.MaxControlConnections <= 0 || c.MaxControlConnections > 65536 {
		return fmt.Errorf("SCOUT_AGENT_MAX_CONTROL_CONNECTIONS must be between 1 and 65536")
	}
	if c.BootstrapMaxMessageBytes < 64*1024 || c.BootstrapMaxMessageBytes > 4*1024*1024 {
		return fmt.Errorf("SCOUT_AGENT_BOOTSTRAP_MAX_MESSAGE_BYTES must be between 65536 and 4194304")
	}
	// gRPC raises a server ping interval below 1s to 1s; 10s keeps the ping
	// load per tunnel sane, and the timeout must leave room for a slow link.
	if c.AgentKeepaliveTime < 10*time.Second || c.AgentKeepaliveTime > time.Hour {
		return fmt.Errorf("SCOUT_AGENT_SERVER_KEEPALIVE_TIME must be between 10s and 1h")
	}
	if c.AgentKeepaliveTimeout < time.Second || c.AgentKeepaliveTimeout > time.Minute {
		return fmt.Errorf("SCOUT_AGENT_SERVER_KEEPALIVE_TIMEOUT must be between 1s and 1m")
	}
	// The handshake must fit a slow link but release a silent peer's slot
	// soon; the idle limit stays above a real agent's gaps between calls.
	if c.AgentHandshakeTimeout < time.Second || c.AgentHandshakeTimeout > time.Minute {
		return fmt.Errorf("SCOUT_AGENT_SERVER_HANDSHAKE_TIMEOUT must be between 1s and 1m")
	}
	if c.AgentControlMaxIdle < time.Minute || c.AgentControlMaxIdle > time.Hour {
		return fmt.Errorf("SCOUT_AGENT_CONTROL_MAX_IDLE must be between 1m and 1h")
	}
	// Long enough for one bootstrap or recovery call on a slow link.
	if c.AgentUnauthenticatedMaxAge < 10*time.Second || c.AgentUnauthenticatedMaxAge > 10*time.Minute {
		return fmt.Errorf("SCOUT_AGENT_UNAUTHENTICATED_CONNECTION_MAX_AGE must be between 10s and 10m")
	}
	if !c.Enabled {
		return nil
	}
	if embedded {
		return fmt.Errorf("agent enrollment is not available in embedded Scout")
	}
	if !licensingRequired {
		return fmt.Errorf("agent enrollment is a part of VorPilot Server: SCOUT_LICENSING_REQUIRED must be true (the hub works without a license all the same)")
	}
	if role == ProcessRoleTunnelGateway {
		if err := config.ValidateHostPort("SCOUT_AGENT_BOOTSTRAP_LISTEN_ADDRESS", c.BootstrapListenAddress); err != nil {
			return err
		}
		if strings.TrimSpace(c.BootstrapTLSCertFile) == "" || strings.TrimSpace(c.BootstrapTLSKeyFile) == "" || strings.TrimSpace(c.AgentCACertFile) == "" || strings.TrimSpace(c.AgentCAKeyFile) == "" {
			return fmt.Errorf("gateway bootstrap TLS and agent CA files are required")
		}
		return nil
	}
	// Every other role that loads this config consumes the agent registry: the
	// main Scout, scout-pf and the kube-proxy. The agent runs its own config
	// and never gets here.
	if role == ProcessRoleRemoteAgent {
		return fmt.Errorf("agent registry consumer is not available in the %s role", role)
	}
	if strings.TrimSpace(c.RegistryAddress) == "" || strings.TrimSpace(c.RegistryServerName) == "" || strings.TrimSpace(c.RegistryCAFile) == "" || strings.TrimSpace(c.RegistryClientCertFile) == "" || strings.TrimSpace(c.RegistryClientKeyFile) == "" {
		return fmt.Errorf("agent registry address, server name, CA, and client identity files are required")
	}
	if c.RegistryReplicasAddress != "" {
		if err := config.ValidateHostPort("SCOUT_AGENT_REGISTRY_REPLICAS_ADDRESS", c.RegistryReplicasAddress); err != nil {
			return err
		}
	}
	if c.TunnelEnabled {
		if err := config.ValidateHostPort("SCOUT_AGENT_TUNNEL_ADDRESS", c.TunnelAddress); err != nil {
			return err
		}
		if errors := validation.IsDNS1123Subdomain(c.TunnelServerName); len(errors) > 0 {
			return fmt.Errorf("SCOUT_AGENT_TUNNEL_SERVER_NAME must be a DNS subdomain: %s", strings.Join(errors, "; "))
		}
		if c.TunnelReplicasAddress != "" {
			if err := config.ValidateHostPort("SCOUT_AGENT_TUNNEL_REPLICAS_ADDRESS", c.TunnelReplicasAddress); err != nil {
				return err
			}
		}
	}
	return nil
}
