// runtime.go defines strict environment-backed configuration for the
// chart-installed remote-agent process role (SCOUT_REMOTE_AGENT_*).
package agentconfig

import (
	"fmt"
	"strings"
	"time"
	"unicode"

	"k8s.io/apimachinery/pkg/util/validation"

	"vortilis.com/vorpilot/internal/config"
)

// AgentRuntimeConfig configures the spoke-side agent: credential publisher and
// tunnel. Its only listener is the health endpoint; it uses only in-cluster
// Kubernetes identity.
type AgentRuntimeConfig struct {
	Logger                  config.LoggerConfig `json:"logger"`
	GatewayAddress          string              `json:"gateway_address"`
	GatewayServerName       string              `json:"gateway_server_name"`
	GatewayKeepaliveTime    time.Duration       `json:"gateway_keepalive_time"`
	GatewayCAFile           string              `json:"gateway_ca_file"`
	EnrollmentTokenFile     string              `json:"enrollment_token_file"`
	NamespaceFile           string              `json:"namespace_file"`
	ServiceAccountCAFile    string              `json:"service_account_ca_file"`
	IdentitySecretName      string              `json:"identity_secret_name"`
	AccessServiceAccount    string              `json:"access_service_account"`
	KubernetesTLSServerName string              `json:"kubernetes_tls_server_name"`
	DisplayName             string              `json:"display_name"`
	TokenTTL                time.Duration       `json:"token_ttl"`
	TokenRefreshBefore      time.Duration       `json:"token_refresh_before"`
	RPCTimeout              time.Duration       `json:"rpc_timeout"`
	RetryInitialDelay       time.Duration       `json:"retry_initial_delay"`
	RetryMaxDelay           time.Duration       `json:"retry_max_delay"`
	MaxMessageBytes         int                 `json:"max_message_bytes"`
	// The agent tunnel (VorPilot Server remoteagent/tunnel_client.go): one
	// connection to every ready gateway replica.
	TunnelEnabled        bool   `json:"tunnel_enabled"`
	TunnelGatewayAddress string `json:"tunnel_gateway_address"`
	TunnelServerName     string `json:"tunnel_server_name"`
	TunnelCAFile         string `json:"tunnel_ca_file"`
	// TunnelHealthAddress serves /readyz (ready once it holds connections to
	// all ready gateway replicas but one) and /healthz.
	TunnelHealthAddress string        `json:"tunnel_health_address"`
	TunnelKeepaliveTime time.Duration `json:"tunnel_keepalive_time"`
	// TunnelShutdownTimeout is the drain window on SIGTERM: no new dials, the
	// open streams may finish.
	TunnelShutdownTimeout time.Duration `json:"tunnel_shutdown_timeout"`
	// TunnelMaxStreams bounds the tunneled connections of the process; a dial
	// beyond it is refused (STREAM_LIMIT) and the hub tries another replica.
	TunnelMaxStreams int `json:"tunnel_max_streams"`
	// Replicas of one installation elect a single credential writer: only the
	// Lease holder bootstraps, renews, recovers, and publishes access
	// credentials; every replica serves its own control stream and tunnel.
	// An empty lease name keeps the pre-election single-writer behavior, so
	// a new image under an older chart (no Lease, one replica) still works.
	PodName             string        `json:"pod_name"`
	WriterLeaseName     string        `json:"writer_lease_name"`
	WriterLeaseDuration time.Duration `json:"writer_lease_duration"`
	WriterRenewDeadline time.Duration `json:"writer_renew_deadline"`
	WriterRetryPeriod   time.Duration `json:"writer_retry_period"`
	// A writer whose enrollment, publication, or recovery keeps failing this
	// long releases the Lease so a replica that can reach the gateway, or a
	// corrected rollout, takes over. Raised to RetryMaxDelay when shorter
	// (EffectiveWriterStepDownAfter).
	WriterStepDownAfter time.Duration `json:"writer_step_down_after"`
	// Replicas adopt a renewed certificate at a random point within this
	// window (capped by half the old leaf's remaining validity) so they do not
	// all reconnect at once: the control stream reopens, and the tunnel starts
	// handing its connections over, both then.
	RenewalSwitchSpread time.Duration `json:"renewal_switch_spread"`
	// MetricsPort serves the agent's /metrics (SCOUT_METRICS_PORT); 0 = none.
	MetricsPort int `json:"metrics_port"`
}

// DefaultAgentRuntimeConfig returns the agent's defaults.
func DefaultAgentRuntimeConfig() *AgentRuntimeConfig {
	return &AgentRuntimeConfig{
		Logger: config.LoggerConfig{
			Level: "INFO", Format: "colored", Output: "stdout", Component: "remote-agent",
			UseColoredOutput: true, ForceLogTypes: true,
		},
		GatewayCAFile:           "/etc/scout/remote-agent/gateway/ca.crt",
		GatewayKeepaliveTime:    5 * time.Minute,
		EnrollmentTokenFile:     "/etc/scout/remote-agent/enrollment/token",
		NamespaceFile:           "/var/run/secrets/kubernetes.io/serviceaccount/namespace",
		ServiceAccountCAFile:    "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt",
		IdentitySecretName:      "vorp-remote-agent-identity",
		AccessServiceAccount:    "vorp-access",
		KubernetesTLSServerName: "kubernetes.default.svc",
		// A token lives an hour and is refreshed 20 minutes ahead (2/3, as the
		// certificate): established streams break only if the writer publishes
		// nothing for 20 minutes in a row.
		TokenTTL:              time.Hour,
		TokenRefreshBefore:    20 * time.Minute,
		RPCTimeout:            10 * time.Second,
		RetryInitialDelay:     time.Second,
		RetryMaxDelay:         10 * time.Second,
		MaxMessageBytes:       256 * 1024,
		TunnelCAFile:          "/etc/scout/remote-agent/gateway/ca.crt",
		TunnelHealthAddress:   "0.0.0.0:8093",
		TunnelKeepaliveTime:   30 * time.Second,
		TunnelShutdownTimeout: 30 * time.Second,
		TunnelMaxStreams:      1024,
		WriterLeaseDuration:   15 * time.Second,
		WriterRenewDeadline:   10 * time.Second,
		WriterRetryPeriod:     2 * time.Second,
		WriterStepDownAfter:   2 * time.Minute,
		RenewalSwitchSpread:   5 * time.Minute,
	}
}

// LoadAgentRuntimeConfigFromEnv strictly loads and validates the agent's
// settings from the process environment.
func LoadAgentRuntimeConfigFromEnv() (*AgentRuntimeConfig, error) {
	return LoadAgentRuntimeConfig(config.ProcessEnv())
}

// LoadAgentRuntimeConfig strictly loads and validates the agent's settings
// from env.
func LoadAgentRuntimeConfig(env config.EnvSource) (*AgentRuntimeConfig, error) {
	cfg := DefaultAgentRuntimeConfig()
	cfg.Logger = loadAgentRuntimeLoggerConfig(env)
	var err error
	cfg.GatewayAddress = env.String("SCOUT_REMOTE_AGENT_GATEWAY_ADDRESS", "")
	cfg.GatewayServerName = env.String("SCOUT_REMOTE_AGENT_GATEWAY_SERVER_NAME", "")
	cfg.GatewayCAFile = env.String("SCOUT_REMOTE_AGENT_GATEWAY_CA_FILE", cfg.GatewayCAFile)
	cfg.EnrollmentTokenFile = env.String("SCOUT_REMOTE_AGENT_ENROLLMENT_TOKEN_FILE", cfg.EnrollmentTokenFile)
	cfg.NamespaceFile = env.String("SCOUT_REMOTE_AGENT_NAMESPACE_FILE", cfg.NamespaceFile)
	cfg.ServiceAccountCAFile = env.String("SCOUT_REMOTE_AGENT_KUBERNETES_CA_FILE", cfg.ServiceAccountCAFile)
	cfg.IdentitySecretName = env.String("SCOUT_REMOTE_AGENT_IDENTITY_SECRET_NAME", cfg.IdentitySecretName)
	cfg.AccessServiceAccount = env.String("SCOUT_REMOTE_AGENT_ACCESS_SERVICE_ACCOUNT", cfg.AccessServiceAccount)
	// SCOUT_REMOTE_AGENT_TOKEN_AUDIENCE is no longer read: the access token
	// carries the API server's default audiences, the only ones every provider
	// accepts. Older charts still set it; it is ignored.
	cfg.KubernetesTLSServerName = env.String("SCOUT_REMOTE_AGENT_KUBERNETES_TLS_SERVER_NAME", cfg.KubernetesTLSServerName)
	cfg.DisplayName = env.String("SCOUT_REMOTE_AGENT_DISPLAY_NAME", "")
	if cfg.TunnelEnabled, err = env.Bool("SCOUT_REMOTE_AGENT_TUNNEL_ENABLED", cfg.TunnelEnabled); err != nil {
		return nil, err
	}
	cfg.TunnelGatewayAddress = env.String("SCOUT_REMOTE_AGENT_TUNNEL_GATEWAY_ADDRESS", cfg.GatewayAddress)
	cfg.TunnelServerName = env.String("SCOUT_REMOTE_AGENT_TUNNEL_SERVER_NAME", cfg.GatewayServerName)
	cfg.TunnelCAFile = env.String("SCOUT_REMOTE_AGENT_TUNNEL_CA_FILE", cfg.GatewayCAFile)
	cfg.TunnelHealthAddress = env.String("SCOUT_REMOTE_AGENT_TUNNEL_HEALTH_ADDRESS", cfg.TunnelHealthAddress)
	cfg.PodName = env.String("POD_NAME", "")
	cfg.WriterLeaseName = env.String("SCOUT_REMOTE_AGENT_WRITER_LEASE_NAME", cfg.WriterLeaseName)
	// SCOUT_REMOTE_AGENT_CERTIFICATE_RENEW_BEFORE is no longer read: the
	// gateway's renew_after (two thirds of the validity) decides when to renew,
	// so an outage of up to a third of the TTL never costs the identity.
	// Older charts still set it; it is ignored.
	for _, setting := range []struct {
		key    string
		target *time.Duration
	}{
		{"SCOUT_REMOTE_AGENT_GATEWAY_KEEPALIVE_TIME", &cfg.GatewayKeepaliveTime},
		{"SCOUT_REMOTE_AGENT_TOKEN_TTL", &cfg.TokenTTL},
		{"SCOUT_REMOTE_AGENT_TOKEN_REFRESH_BEFORE", &cfg.TokenRefreshBefore},
		{"SCOUT_REMOTE_AGENT_RPC_TIMEOUT", &cfg.RPCTimeout},
		{"SCOUT_REMOTE_AGENT_RETRY_INITIAL_DELAY", &cfg.RetryInitialDelay},
		{"SCOUT_REMOTE_AGENT_RETRY_MAX_DELAY", &cfg.RetryMaxDelay},
		{"SCOUT_REMOTE_AGENT_TUNNEL_KEEPALIVE_TIME", &cfg.TunnelKeepaliveTime},
		{"SCOUT_REMOTE_AGENT_TUNNEL_SHUTDOWN_TIMEOUT", &cfg.TunnelShutdownTimeout},
		{"SCOUT_REMOTE_AGENT_WRITER_LEASE_DURATION", &cfg.WriterLeaseDuration},
		{"SCOUT_REMOTE_AGENT_WRITER_RENEW_DEADLINE", &cfg.WriterRenewDeadline},
		{"SCOUT_REMOTE_AGENT_WRITER_RETRY_PERIOD", &cfg.WriterRetryPeriod},
		{"SCOUT_REMOTE_AGENT_WRITER_STEP_DOWN_AFTER", &cfg.WriterStepDownAfter},
		{"SCOUT_REMOTE_AGENT_RENEWAL_SWITCH_SPREAD", &cfg.RenewalSwitchSpread},
	} {
		if *setting.target, err = env.Duration(setting.key, *setting.target); err != nil {
			return nil, err
		}
	}
	for _, setting := range []struct {
		key    string
		target *int
	}{
		{"SCOUT_REMOTE_AGENT_MAX_MESSAGE_BYTES", &cfg.MaxMessageBytes},
		{"SCOUT_REMOTE_AGENT_TUNNEL_MAX_STREAMS", &cfg.TunnelMaxStreams},
		{"SCOUT_METRICS_PORT", &cfg.MetricsPort},
	} {
		if *setting.target, err = env.Int(setting.key, *setting.target); err != nil {
			return nil, err
		}
	}
	return cfg, cfg.Validate()
}

// LoadAgentRuntimeLoggerConfigFromEnv is intentionally independent from the
// strict runtime config so configuration failures can still use typed logging.
func LoadAgentRuntimeLoggerConfigFromEnv() config.LoggerConfig {
	return loadAgentRuntimeLoggerConfig(config.ProcessEnv())
}

// loadAgentRuntimeLoggerConfig never fails: a malformed SCOUT_LOG_COLORED
// keeps the default.
func loadAgentRuntimeLoggerConfig(env config.EnvSource) config.LoggerConfig {
	logger := DefaultAgentRuntimeConfig().Logger
	logger.Level = env.String("SCOUT_LOG_LEVEL", logger.Level)
	logger.Format = env.String("SCOUT_LOG_FORMAT", logger.Format)
	logger.Output = env.String("SCOUT_LOG_OUTPUT", logger.Output)
	if colored, err := env.Bool("SCOUT_LOG_COLORED", logger.UseColoredOutput); err == nil {
		logger.UseColoredOutput = colored
	}
	return logger
}

// Validate rejects missing endpoints and unsafe bounds.
func (c *AgentRuntimeConfig) Validate() error {
	if c == nil {
		return fmt.Errorf("remote agent config is required")
	}
	if err := config.ValidateHostPort("SCOUT_REMOTE_AGENT_GATEWAY_ADDRESS", c.GatewayAddress); err != nil {
		return err
	}
	for key, value := range map[string]string{
		"SCOUT_REMOTE_AGENT_GATEWAY_SERVER_NAME":        c.GatewayServerName,
		"SCOUT_REMOTE_AGENT_GATEWAY_CA_FILE":            c.GatewayCAFile,
		"SCOUT_REMOTE_AGENT_ENROLLMENT_TOKEN_FILE":      c.EnrollmentTokenFile,
		"SCOUT_REMOTE_AGENT_NAMESPACE_FILE":             c.NamespaceFile,
		"SCOUT_REMOTE_AGENT_KUBERNETES_CA_FILE":         c.ServiceAccountCAFile,
		"SCOUT_REMOTE_AGENT_KUBERNETES_TLS_SERVER_NAME": c.KubernetesTLSServerName,
	} {
		if strings.TrimSpace(value) == "" || strings.TrimSpace(value) != value {
			return fmt.Errorf("%s is required without surrounding whitespace", key)
		}
	}
	if errors := validation.IsDNS1123Subdomain(c.GatewayServerName); len(errors) > 0 {
		return fmt.Errorf("SCOUT_REMOTE_AGENT_GATEWAY_SERVER_NAME must be a DNS subdomain: %s", strings.Join(errors, "; "))
	}
	if errors := validation.IsDNS1123Subdomain(c.KubernetesTLSServerName); len(errors) > 0 {
		return fmt.Errorf("SCOUT_REMOTE_AGENT_KUBERNETES_TLS_SERVER_NAME must be a DNS subdomain: %s", strings.Join(errors, "; "))
	}
	for key, value := range map[string]string{
		"SCOUT_REMOTE_AGENT_IDENTITY_SECRET_NAME":   c.IdentitySecretName,
		"SCOUT_REMOTE_AGENT_ACCESS_SERVICE_ACCOUNT": c.AccessServiceAccount,
	} {
		if errors := validation.IsDNS1123Subdomain(value); len(errors) > 0 {
			return fmt.Errorf("%s must be a DNS subdomain: %s", key, strings.Join(errors, "; "))
		}
	}
	// The hub's rule for a name (registry.ValidateDisplayName), so a name it would
	// refuse stops the agent here instead of being dropped on every connection.
	if len(c.DisplayName) > 253 || strings.TrimSpace(c.DisplayName) != c.DisplayName ||
		strings.ContainsFunc(c.DisplayName, func(r rune) bool { return unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp) }) {
		return fmt.Errorf("SCOUT_REMOTE_AGENT_DISPLAY_NAME must not exceed 253 bytes or contain surrounding whitespace, invisible characters or line separators")
	}
	if c.MetricsPort < 0 || c.MetricsPort > 65535 {
		return fmt.Errorf("SCOUT_METRICS_PORT must be between 0 (off) and 65535")
	}
	if c.TokenTTL < 10*time.Minute || c.TokenTTL > 24*time.Hour || c.TokenTTL%time.Second != 0 {
		return fmt.Errorf("SCOUT_REMOTE_AGENT_TOKEN_TTL must be whole seconds between 10m and 24h")
	}
	if c.TokenRefreshBefore < time.Minute || c.TokenRefreshBefore >= c.TokenTTL {
		return fmt.Errorf("SCOUT_REMOTE_AGENT_TOKEN_REFRESH_BEFORE must be at least 1m and less than token TTL")
	}
	if c.RPCTimeout <= 0 || c.RPCTimeout > time.Minute {
		return fmt.Errorf("SCOUT_REMOTE_AGENT_RPC_TIMEOUT must be between 1ns and 1m")
	}
	// The control listener keeps gRPC's default ping enforcement (5m); the
	// tunnel listener accepts pings every 10s (TunnelKeepaliveTime below).
	if c.GatewayKeepaliveTime < 5*time.Minute || c.GatewayKeepaliveTime > 24*time.Hour {
		return fmt.Errorf("SCOUT_REMOTE_AGENT_GATEWAY_KEEPALIVE_TIME must be between 5m and 24h")
	}
	if c.RetryInitialDelay < 100*time.Millisecond || c.RetryMaxDelay < c.RetryInitialDelay || c.RetryMaxDelay > 5*time.Minute {
		return fmt.Errorf("remote agent retry delays must be ordered between 100ms and 5m")
	}
	if c.MaxMessageBytes < 64*1024 || c.MaxMessageBytes > 4*1024*1024 {
		return fmt.Errorf("SCOUT_REMOTE_AGENT_MAX_MESSAGE_BYTES must be between 65536 and 4194304")
	}
	if err := c.validateWriterLease(); err != nil {
		return err
	}
	if c.TunnelEnabled {
		return c.validateTunnel()
	}
	return nil
}

// validateWriterLease mirrors client-go leaderelection's own ordering checks
// (lease > renew deadline > 1.2 x retry period) so a bad chart value fails at
// startup with the ENV name instead of inside the elector. The lease duration
// must be whole seconds: client-go stores LeaseDurationSeconds truncated, so
// 900ms would publish 0 and 1500ms would publish 1s, breaking the election.
func (c *AgentRuntimeConfig) validateWriterLease() error {
	if c.WriterLeaseName != "" {
		if errors := validation.IsDNS1123Subdomain(c.WriterLeaseName); len(errors) > 0 {
			return fmt.Errorf("SCOUT_REMOTE_AGENT_WRITER_LEASE_NAME must be a DNS subdomain: %s", strings.Join(errors, "; "))
		}
	}
	if strings.TrimSpace(c.PodName) != c.PodName {
		return fmt.Errorf("POD_NAME must not contain surrounding whitespace")
	}
	if c.WriterRetryPeriod < 100*time.Millisecond ||
		c.WriterRenewDeadline*5 <= c.WriterRetryPeriod*6 ||
		c.WriterLeaseDuration <= c.WriterRenewDeadline ||
		c.WriterLeaseDuration < time.Second || c.WriterLeaseDuration%time.Second != 0 ||
		c.WriterLeaseDuration > 5*time.Minute {
		return fmt.Errorf("remote-agent writer lease timings must satisfy 100ms <= retry period, 1.2 x retry period < renew deadline < lease duration <= 5m, with the lease duration in whole seconds")
	}
	if c.WriterStepDownAfter <= 0 || c.WriterStepDownAfter > time.Hour {
		return fmt.Errorf("SCOUT_REMOTE_AGENT_WRITER_STEP_DOWN_AFTER must be between 1ns and 1h")
	}
	if c.RenewalSwitchSpread < 0 || c.RenewalSwitchSpread > time.Hour {
		return fmt.Errorf("SCOUT_REMOTE_AGENT_RENEWAL_SWITCH_SPREAD must be between 0 and 1h")
	}
	return nil
}

// EffectiveWriterStepDownAfter is the step-down bound the writer uses: never
// shorter than one maximum retry delay, so a single backed-off attempt cannot
// trigger it. Clamping rather than rejecting keeps releases that raised
// SCOUT_REMOTE_AGENT_RETRY_MAX_DELAY (up to 5m) starting after an upgrade.
func (c *AgentRuntimeConfig) EffectiveWriterStepDownAfter() time.Duration {
	if c.WriterStepDownAfter < c.RetryMaxDelay {
		return c.RetryMaxDelay
	}
	return c.WriterStepDownAfter
}

func (c *AgentRuntimeConfig) validateTunnel() error {
	if err := config.ValidateHostPort("SCOUT_REMOTE_AGENT_TUNNEL_GATEWAY_ADDRESS", c.TunnelGatewayAddress); err != nil {
		return err
	}
	if err := config.ValidateHostPort("SCOUT_REMOTE_AGENT_TUNNEL_HEALTH_ADDRESS", c.TunnelHealthAddress); err != nil {
		return err
	}
	for key, value := range map[string]string{
		"SCOUT_REMOTE_AGENT_TUNNEL_SERVER_NAME": c.TunnelServerName,
		"SCOUT_REMOTE_AGENT_TUNNEL_CA_FILE":     c.TunnelCAFile,
	} {
		if strings.TrimSpace(value) == "" || strings.TrimSpace(value) != value {
			return fmt.Errorf("%s is required without surrounding whitespace", key)
		}
	}
	if errors := validation.IsDNS1123Subdomain(c.TunnelServerName); len(errors) > 0 {
		return fmt.Errorf("SCOUT_REMOTE_AGENT_TUNNEL_SERVER_NAME must be a DNS subdomain: %s", strings.Join(errors, "; "))
	}
	// The tunnel listener accepts pings every 10s; a dead link is noticed
	// within keepalive time plus a 20s timeout.
	if c.TunnelKeepaliveTime < 20*time.Second || c.TunnelKeepaliveTime > time.Hour {
		return fmt.Errorf("SCOUT_REMOTE_AGENT_TUNNEL_KEEPALIVE_TIME must be between 20s and 1h")
	}
	if c.TunnelShutdownTimeout < time.Second || c.TunnelShutdownTimeout > 10*time.Minute {
		return fmt.Errorf("SCOUT_REMOTE_AGENT_TUNNEL_SHUTDOWN_TIMEOUT must be between 1s and 10m")
	}
	if c.TunnelMaxStreams < 1 || c.TunnelMaxStreams > 65536 {
		return fmt.Errorf("SCOUT_REMOTE_AGENT_TUNNEL_MAX_STREAMS must be between 1 and 65536")
	}
	return nil
}
