// runtime_test.go verifies strict remote-agent environment loading and
// validation, including logging config available on startup failures.
package agentconfig

import (
	"strings"
	"testing"
	"time"
)

func TestAgentRuntimeConfigValidate(t *testing.T) {
	cfg := DefaultAgentRuntimeConfig()
	cfg.GatewayAddress = "agents.example.test:443"
	cfg.GatewayServerName = "agents.example.test"
	cfg.TunnelEnabled = true
	cfg.TunnelGatewayAddress = "tunnel.example.test:8443"
	cfg.TunnelServerName = "tunnel.example.test"
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if cfg.WriterLeaseName != "" {
		t.Fatalf("default writer lease %q: an unset lease must keep the single-writer mode of older charts", cfg.WriterLeaseName)
	}
	named := *cfg
	named.WriterLeaseName = "release-vorp-agent-writer"
	if err := named.Validate(); err != nil {
		t.Fatal(err)
	}
	// Releases that raised the retry ceiling (allowed up to 5m) must keep
	// starting: the step-down bound is clamped up, not rejected.
	slowRetry := *cfg
	slowRetry.RetryMaxDelay = 3 * time.Minute
	if err := slowRetry.Validate(); err != nil {
		t.Fatalf("retry ceiling above the default step-down bound rejected: %v", err)
	}
	if got := slowRetry.EffectiveWriterStepDownAfter(); got != 3*time.Minute {
		t.Fatalf("effective step-down = %s, want the 3m retry ceiling", got)
	}
	if got := cfg.EffectiveWriterStepDownAfter(); got != 2*time.Minute {
		t.Fatalf("default effective step-down = %s, want 2m", got)
	}
	// The tunnel listener accepts pings every 10s; the control listener keeps
	// gRPC's 5m enforcement.
	if cfg.GatewayKeepaliveTime != 5*time.Minute || cfg.TunnelKeepaliveTime != 30*time.Second {
		t.Fatalf("default gateway/tunnel keepalive = %s/%s, want 5m/30s", cfg.GatewayKeepaliveTime, cfg.TunnelKeepaliveTime)
	}
	if cfg.TunnelShutdownTimeout != 30*time.Second || cfg.TunnelMaxStreams != 1024 || cfg.TunnelHealthAddress != "0.0.0.0:8093" {
		t.Fatalf("default tunnel drain/streams/health = %s/%d/%s", cfg.TunnelShutdownTimeout, cfg.TunnelMaxStreams, cfg.TunnelHealthAddress)
	}
	// An hour-long token refreshed 20 minutes ahead.
	if cfg.TokenTTL != time.Hour || cfg.TokenRefreshBefore != 20*time.Minute {
		t.Fatalf("default token TTL/refresh = %s/%s, want 1h/20m", cfg.TokenTTL, cfg.TokenRefreshBefore)
	}
	// Retries back off to 10s at most: an agent reconnects within about that
	// once its hub is reachable again.
	if cfg.RetryInitialDelay != time.Second || cfg.RetryMaxDelay != 10*time.Second {
		t.Fatalf("default retry delays = %s..%s, want 1s..10s", cfg.RetryInitialDelay, cfg.RetryMaxDelay)
	}
	// The gateway address and the TLS server name may differ: the server name
	// is set explicitly, not taken from the dial host.
	renamed := *cfg
	renamed.TunnelServerName = "other.example.test"
	if err := renamed.Validate(); err != nil {
		t.Fatalf("a tunnel server name other than the dial host rejected: %v", err)
	}

	tests := []struct {
		name   string
		mutate func(*AgentRuntimeConfig)
		want   string
	}{
		{name: "URL address", mutate: func(c *AgentRuntimeConfig) { c.GatewayAddress = "https://agents.example.test:443" }, want: "host:port"},
		{name: "refresh after expiry", mutate: func(c *AgentRuntimeConfig) { c.TokenRefreshBefore = c.TokenTTL }, want: "less than token TTL"},
		{name: "token shorter than Kubernetes minimum", mutate: func(c *AgentRuntimeConfig) { c.TokenTTL = 9*time.Minute + 59*time.Second }, want: "between 10m and 24h"},
		{name: "unbounded token", mutate: func(c *AgentRuntimeConfig) { c.TokenTTL = 25 * time.Hour }, want: "between 10m and 24h"},
		{name: "invalid secret", mutate: func(c *AgentRuntimeConfig) { c.IdentitySecretName = "Bad_Name" }, want: "DNS subdomain"},
		{name: "bad tunnel health address", mutate: func(c *AgentRuntimeConfig) { c.TunnelHealthAddress = "8093" }, want: "TUNNEL_HEALTH_ADDRESS"},
		{name: "invalid tunnel server name", mutate: func(c *AgentRuntimeConfig) { c.TunnelServerName = "Bad_Name" }, want: "TUNNEL_SERVER_NAME"},
		{name: "control keepalive below gateway minimum", mutate: func(c *AgentRuntimeConfig) { c.GatewayKeepaliveTime = 4*time.Minute + 59*time.Second }, want: "GATEWAY_KEEPALIVE_TIME must be between 5m and 24h"},
		{name: "unbounded control keepalive", mutate: func(c *AgentRuntimeConfig) { c.GatewayKeepaliveTime = 25 * time.Hour }, want: "GATEWAY_KEEPALIVE_TIME must be between 5m and 24h"},
		{name: "keepalive below the tunnel minimum", mutate: func(c *AgentRuntimeConfig) { c.TunnelKeepaliveTime = 20*time.Second - time.Nanosecond }, want: "between 20s and 1h"},
		{name: "unbounded keepalive", mutate: func(c *AgentRuntimeConfig) { c.TunnelKeepaliveTime = time.Hour + time.Second }, want: "between 20s and 1h"},
		{name: "short drain", mutate: func(c *AgentRuntimeConfig) { c.TunnelShutdownTimeout = time.Second - time.Nanosecond }, want: "TUNNEL_SHUTDOWN_TIMEOUT"},
		{name: "no streams", mutate: func(c *AgentRuntimeConfig) { c.TunnelMaxStreams = 0 }, want: "TUNNEL_MAX_STREAMS"},
		{name: "unbounded streams", mutate: func(c *AgentRuntimeConfig) { c.TunnelMaxStreams = 65537 }, want: "TUNNEL_MAX_STREAMS"},
		{name: "invalid writer lease name", mutate: func(c *AgentRuntimeConfig) { c.WriterLeaseName = "Bad_Lease" }, want: "WRITER_LEASE_NAME"},
		{name: "padded pod name", mutate: func(c *AgentRuntimeConfig) { c.PodName = " agent-0" }, want: "POD_NAME"},
		{name: "retry period too short", mutate: func(c *AgentRuntimeConfig) { c.WriterRetryPeriod = 99 * time.Millisecond }, want: "writer lease timings"},
		{name: "renew deadline within jittered retry", mutate: func(c *AgentRuntimeConfig) { c.WriterRenewDeadline = 2400 * time.Millisecond }, want: "writer lease timings"},
		{name: "lease not longer than renew deadline", mutate: func(c *AgentRuntimeConfig) { c.WriterLeaseDuration = c.WriterRenewDeadline }, want: "writer lease timings"},
		{name: "unbounded lease", mutate: func(c *AgentRuntimeConfig) { c.WriterLeaseDuration = 5*time.Minute + time.Second }, want: "writer lease timings"},
		{name: "sub-second lease truncated by client-go", mutate: func(c *AgentRuntimeConfig) {
			c.WriterLeaseDuration, c.WriterRenewDeadline, c.WriterRetryPeriod = 900*time.Millisecond, 500*time.Millisecond, 100*time.Millisecond
		}, want: "whole seconds"},
		{name: "fractional lease truncated by client-go", mutate: func(c *AgentRuntimeConfig) { c.WriterLeaseDuration = 15500 * time.Millisecond }, want: "whole seconds"},
		{name: "zero step-down", mutate: func(c *AgentRuntimeConfig) { c.WriterStepDownAfter = 0 }, want: "WRITER_STEP_DOWN_AFTER"},
		{name: "unbounded step-down", mutate: func(c *AgentRuntimeConfig) { c.WriterStepDownAfter = time.Hour + time.Second }, want: "WRITER_STEP_DOWN_AFTER"},
		{name: "negative switch spread", mutate: func(c *AgentRuntimeConfig) { c.RenewalSwitchSpread = -time.Second }, want: "RENEWAL_SWITCH_SPREAD"},
		{name: "unbounded switch spread", mutate: func(c *AgentRuntimeConfig) { c.RenewalSwitchSpread = time.Hour + time.Second }, want: "RENEWAL_SWITCH_SPREAD"},
		// The hub would refuse to record such a name on every connection.
		{name: "padded display name", mutate: func(c *AgentRuntimeConfig) { c.DisplayName = "prod " }, want: "DISPLAY_NAME"},
		{name: "display name with a tab", mutate: func(c *AgentRuntimeConfig) { c.DisplayName = "prod\teast" }, want: "DISPLAY_NAME"},
		{name: "display name with a zero-width space", mutate: func(c *AgentRuntimeConfig) { c.DisplayName = "prod\u200beast" }, want: "DISPLAY_NAME"},
		{name: "display name with a line separator", mutate: func(c *AgentRuntimeConfig) { c.DisplayName = "prod\u2028east" }, want: "DISPLAY_NAME"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			candidate := *cfg
			test.mutate(&candidate)
			if err := candidate.Validate(); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("Validate() error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestLoadAgentRuntimeConfigFromEnvIsStrict(t *testing.T) {
	t.Setenv("SCOUT_REMOTE_AGENT_GATEWAY_ADDRESS", "agents.example.test:443")
	t.Setenv("SCOUT_REMOTE_AGENT_GATEWAY_SERVER_NAME", "agents.example.test")
	t.Setenv("SCOUT_REMOTE_AGENT_GATEWAY_KEEPALIVE_TIME", "6m")
	t.Setenv("SCOUT_REMOTE_AGENT_TOKEN_TTL", "17m")
	t.Setenv("SCOUT_REMOTE_AGENT_TOKEN_REFRESH_BEFORE", "5m")
	t.Setenv("SCOUT_REMOTE_AGENT_TUNNEL_ENABLED", "true")
	t.Setenv("SCOUT_REMOTE_AGENT_TUNNEL_GATEWAY_ADDRESS", "tunnel.example.test:8443")
	t.Setenv("SCOUT_REMOTE_AGENT_TUNNEL_SERVER_NAME", "tunnel.example.test")
	t.Setenv("SCOUT_REMOTE_AGENT_TUNNEL_KEEPALIVE_TIME", "45s")
	t.Setenv("SCOUT_REMOTE_AGENT_TUNNEL_SHUTDOWN_TIMEOUT", "40s")
	t.Setenv("SCOUT_REMOTE_AGENT_TUNNEL_MAX_STREAMS", "2048")
	t.Setenv("POD_NAME", "agent-0")
	t.Setenv("SCOUT_REMOTE_AGENT_WRITER_LEASE_NAME", "release-writer")
	t.Setenv("SCOUT_REMOTE_AGENT_WRITER_LEASE_DURATION", "20s")
	t.Setenv("SCOUT_REMOTE_AGENT_WRITER_RENEW_DEADLINE", "12s")
	t.Setenv("SCOUT_REMOTE_AGENT_WRITER_RETRY_PERIOD", "3s")
	t.Setenv("SCOUT_REMOTE_AGENT_WRITER_STEP_DOWN_AFTER", "3m")
	t.Setenv("SCOUT_REMOTE_AGENT_RENEWAL_SWITCH_SPREAD", "0s")
	// Older charts set the audience; it is ignored, whatever it holds.
	t.Setenv("SCOUT_REMOTE_AGENT_TOKEN_AUDIENCE", "one,two")
	cfg, err := LoadAgentRuntimeConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.TokenTTL != 17*time.Minute || cfg.GatewayKeepaliveTime != 6*time.Minute || !cfg.TunnelEnabled ||
		cfg.TunnelKeepaliveTime != 45*time.Second || cfg.TunnelShutdownTimeout != 40*time.Second || cfg.TunnelMaxStreams != 2048 {
		t.Fatalf("loaded remote-agent config has unexpected values: token TTL=%s, control keepalive=%s, tunnel enabled=%v, tunnel keepalive=%s, drain=%s, streams=%d",
			cfg.TokenTTL, cfg.GatewayKeepaliveTime, cfg.TunnelEnabled, cfg.TunnelKeepaliveTime, cfg.TunnelShutdownTimeout, cfg.TunnelMaxStreams)
	}
	if cfg.PodName != "agent-0" || cfg.WriterLeaseName != "release-writer" || cfg.WriterLeaseDuration != 20*time.Second || cfg.WriterRenewDeadline != 12*time.Second || cfg.WriterRetryPeriod != 3*time.Second ||
		cfg.WriterStepDownAfter != 3*time.Minute || cfg.RenewalSwitchSpread != 0 {
		t.Fatalf("loaded writer lease config = %q %q %s/%s/%s step-down=%s spread=%s", cfg.PodName, cfg.WriterLeaseName, cfg.WriterLeaseDuration, cfg.WriterRenewDeadline, cfg.WriterRetryPeriod, cfg.WriterStepDownAfter, cfg.RenewalSwitchSpread)
	}
	t.Setenv("SCOUT_REMOTE_AGENT_WRITER_RETRY_PERIOD", "soon")
	if _, err := LoadAgentRuntimeConfigFromEnv(); err == nil || !strings.Contains(err.Error(), "SCOUT_REMOTE_AGENT_WRITER_RETRY_PERIOD") {
		t.Fatalf("invalid writer retry period error = %v", err)
	}
	t.Setenv("SCOUT_REMOTE_AGENT_WRITER_RETRY_PERIOD", "3s")
	t.Setenv("SCOUT_REMOTE_AGENT_TUNNEL_MAX_STREAMS", "many")
	if _, err := LoadAgentRuntimeConfigFromEnv(); err == nil || !strings.Contains(err.Error(), "SCOUT_REMOTE_AGENT_TUNNEL_MAX_STREAMS") {
		t.Fatalf("invalid stream budget error = %v", err)
	}
	t.Setenv("SCOUT_REMOTE_AGENT_TUNNEL_MAX_STREAMS", "2048")
	t.Setenv("SCOUT_REMOTE_AGENT_GATEWAY_KEEPALIVE_TIME", "4m")
	if _, err := LoadAgentRuntimeConfigFromEnv(); err == nil || !strings.Contains(err.Error(), "GATEWAY_KEEPALIVE_TIME must be between 5m and 24h") {
		t.Fatalf("invalid control keepalive error = %v", err)
	}
	t.Setenv("SCOUT_REMOTE_AGENT_GATEWAY_KEEPALIVE_TIME", "6m")

	t.Setenv("SCOUT_REMOTE_AGENT_TOKEN_TTL", "forever")
	if _, err := LoadAgentRuntimeConfigFromEnv(); err == nil || !strings.Contains(err.Error(), "must be a duration") {
		t.Fatalf("invalid duration error = %v", err)
	}
	t.Setenv("SCOUT_REMOTE_AGENT_TOKEN_TTL", "17m")
	// Older agent charts still set the renew-before window; the gateway's
	// renew_after decides now, so any value is ignored.
	t.Setenv("SCOUT_REMOTE_AGENT_CERTIFICATE_RENEW_BEFORE", "never")
	if _, err := LoadAgentRuntimeConfigFromEnv(); err != nil {
		t.Fatalf("an older chart's renew-before value was not ignored: %v", err)
	}
}

func TestLoadAgentRuntimeLoggerConfigFromEnv(t *testing.T) {
	t.Setenv("SCOUT_LOG_LEVEL", "ERROR")
	t.Setenv("SCOUT_LOG_FORMAT", "json")
	t.Setenv("SCOUT_LOG_OUTPUT", "discard")
	t.Setenv("SCOUT_LOG_COLORED", "false")

	cfg := LoadAgentRuntimeLoggerConfigFromEnv()
	if cfg.Level != "ERROR" || cfg.Format != "json" || cfg.Output != "discard" || cfg.UseColoredOutput {
		t.Fatalf("logger config = %#v", cfg)
	}
}
