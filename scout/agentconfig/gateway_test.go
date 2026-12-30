// gateway_test.go verifies strict tunnel-gateway configuration and role gating.
package agentconfig

import (
	"strings"
	"testing"
	"time"

	"vortilis.com/vorpilot/internal/config"
)

func TestGatewayConfig_ValidateRoleRequirements(t *testing.T) {
	cfg := DefaultGatewayConfig()
	if err := cfg.Validate(config.ProcessRoleDefault); err != nil {
		t.Fatalf("default role rejected: %v", err)
	}
	if err := cfg.Validate(ProcessRoleTunnelGateway); err == nil || !strings.Contains(err.Error(), "REGISTRY_NAMESPACE") {
		t.Fatalf("missing namespace error = %v", err)
	}

	cfg.RegistryNamespace = "vorp-system"
	if err := cfg.Validate(ProcessRoleTunnelGateway); err != nil {
		t.Fatalf("valid gateway config rejected: %v", err)
	}
}

func TestLoadGatewayConfigFromEnv_Overrides(t *testing.T) {
	t.Setenv("POD_NAMESPACE", "vorp-system")
	t.Setenv("SCOUT_GATEWAY_LISTEN_ADDRESS", "127.0.0.1:15053")
	t.Setenv("SCOUT_GATEWAY_WATCH_RETRY_DELAY", "250ms")
	t.Setenv("SCOUT_GATEWAY_MAX_LIVE_CLUSTERS", "123")
	t.Setenv("SCOUT_GATEWAY_MAX_INSTANCES_PER_CLUSTER", "7")
	t.Setenv("SCOUT_GATEWAY_TUNNEL_ENABLED", "true")
	t.Setenv("SCOUT_GATEWAY_TUNNEL_AGENT_ADDRESS", "0.0.0.0:16057")
	t.Setenv("SCOUT_GATEWAY_TUNNEL_SCOUT_ADDRESS", "0.0.0.0:16055")
	t.Setenv("SCOUT_GATEWAY_TUNNEL_REPLICAS_ADDRESS", "gateway-headless.vorp-system.svc:16055")
	t.Setenv("SCOUT_GATEWAY_TUNNEL_MAX_AGENT_CONNECTIONS", "200")
	t.Setenv("SCOUT_GATEWAY_TUNNEL_CONNECT_TIMEOUT", "7s")
	t.Setenv("SCOUT_GATEWAY_TUNNEL_DRAIN_TIMEOUT", "45s")
	t.Setenv("SCOUT_GATEWAY_TUNNEL_STREAM_WINDOW", "262144")
	t.Setenv("SCOUT_GATEWAY_TUNNEL_MAX_STREAMS_PER_AGENT_CONNECTION", "64")
	t.Setenv("SCOUT_GATEWAY_TUNNEL_MAX_STREAMS_PER_REPLICA", "1024")
	t.Setenv("SCOUT_GATEWAY_TUNNEL_STALLED_READER_TIMEOUT", "0s")
	t.Setenv("SCOUT_GATEWAY_TUNNEL_DIAL_ACK_TIMEOUT", "3s")
	t.Setenv("SCOUT_GATEWAY_TUNNEL_HELLO_TIMEOUT", "4s")
	t.Setenv("SCOUT_GATEWAY_KUBE_API_QPS", "80")
	t.Setenv("SCOUT_GATEWAY_KUBE_API_BURST", "160")

	cfg, err := LoadGatewayConfigFromEnv()
	if err != nil {
		t.Fatalf("LoadGatewayConfigFromEnv() failed: %v", err)
	}
	if cfg.KubeAPIQPS != 80 || cfg.KubeAPIBurst != 160 {
		t.Fatalf("API limits = %v/%d", cfg.KubeAPIQPS, cfg.KubeAPIBurst)
	}
	if cfg.RegistryNamespace != "vorp-system" || cfg.ListenAddress != "127.0.0.1:15053" {
		t.Fatalf("unexpected endpoint config: %#v", cfg)
	}
	if cfg.WatchRetryDelay != 250*time.Millisecond || cfg.MaxLiveClusters != 123 || cfg.MaxInstancesPerCluster != 7 {
		t.Fatalf("unexpected bounded config: %#v", cfg)
	}
	want := GatewayTunnelConfig{
		Enabled: true, AgentAddress: "0.0.0.0:16057", ScoutAddress: "0.0.0.0:16055",
		ReplicasAddress: "gateway-headless.vorp-system.svc:16055", MaxAgentConnections: 200,
		ConnectTimeout: 7 * time.Second, DrainTimeout: 45 * time.Second, StreamWindow: 262144,
		MaxStreamsPerAgentConnection: 64, MaxStreamsPerReplica: 1024, StalledReaderTimeout: 0,
		DialAckTimeout: 3 * time.Second, HelloTimeout: 4 * time.Second,
	}
	if cfg.Tunnel != want {
		t.Fatalf("tunnel config = %#v, want %#v", cfg.Tunnel, want)
	}
}

func TestLoadGatewayConfigFromEnv_RejectsMalformedBounds(t *testing.T) {
	t.Setenv("SCOUT_GATEWAY_MAX_LIVE_CLUSTERS", "many")
	if _, err := LoadGatewayConfigFromEnv(); err == nil || !strings.Contains(err.Error(), "SCOUT_GATEWAY_MAX_LIVE_CLUSTERS") {
		t.Fatalf("error = %v", err)
	}
}

func TestLoadGatewayConfigFromEnv_RejectsMalformedTunnelSettings(t *testing.T) {
	for _, key := range []string{
		"SCOUT_GATEWAY_TUNNEL_ENABLED", "SCOUT_GATEWAY_TUNNEL_MAX_AGENT_CONNECTIONS",
		"SCOUT_GATEWAY_TUNNEL_STREAM_WINDOW", "SCOUT_GATEWAY_TUNNEL_DRAIN_TIMEOUT",
	} {
		t.Run(key, func(t *testing.T) {
			t.Setenv(key, "many")
			if _, err := LoadGatewayConfigFromEnv(); err == nil || !strings.Contains(err.Error(), key) {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

// The agent listener holds one connection per agent instance, so its bound
// covers every live cluster plus reconnect and handover headroom by default.
func TestDefaultGatewayConfig_AgentConnectionsCoverLiveClusters(t *testing.T) {
	cfg := DefaultGatewayConfig()
	if cfg.Tunnel.MaxAgentConnections <= cfg.MaxLiveClusters {
		t.Fatalf("default agent connections %d leave no reconnect headroom over %d live clusters", cfg.Tunnel.MaxAgentConnections, cfg.MaxLiveClusters)
	}
}

// The tunnel's defaults are chosen values, not free to drift.
func TestDefaultGatewayConfig_TunnelDefaults(t *testing.T) {
	tunnel := DefaultGatewayConfig().Tunnel
	if tunnel.StreamWindow != 1<<20 || tunnel.MaxStreamsPerAgentConnection != 512 || tunnel.MaxStreamsPerReplica != 8192 ||
		tunnel.DrainTimeout != time.Minute || tunnel.StalledReaderTimeout != 30*time.Minute ||
		tunnel.DialAckTimeout != 5*time.Second || tunnel.HelloTimeout != 10*time.Second || tunnel.ConnectTimeout != 10*time.Second {
		t.Fatalf("tunnel defaults = %#v", tunnel)
	}
}

func TestLoadSettings_TunnelGatewayRole(t *testing.T) {
	settings, err := LoadSettings(&config.Config{ProcessRole: ProcessRoleTunnelGateway},
		settingsEnv(map[string]string{"POD_NAMESPACE": "vorp-system"}))
	if err != nil {
		t.Fatalf("LoadSettings() failed: %v", err)
	}
	if settings.Gateway.RegistryNamespace != "vorp-system" {
		t.Fatalf("registry namespace = %q, want the pod's", settings.Gateway.RegistryNamespace)
	}
}

func TestGatewayConfig_RejectsUnsafeValues(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*GatewayConfig)
		want   string
	}{
		{"invalid namespace", func(cfg *GatewayConfig) { cfg.RegistryNamespace = "Not_A_Namespace" }, "REGISTRY_NAMESPACE must be a DNS label"},
		{"invalid route domain", func(cfg *GatewayConfig) { cfg.RouteDomain = "bad domain" }, "ROUTE_DOMAIN must be a DNS subdomain"},
		{"invalid client URI", func(cfg *GatewayConfig) { cfg.AllowedClientURI = "not-a-uri" }, "ALLOWED_CLIENT_URI must be"},
		// A valid DNS name, only too long for a route host under it.
		{"route domain too long", func(cfg *GatewayConfig) { cfg.RouteDomain = strings.Repeat("a.", 109) + "a" }, "ROUTE_DOMAIN must not exceed"},
		{"watch retry too short", func(cfg *GatewayConfig) { cfg.WatchRetryDelay = 99 * time.Millisecond }, "WATCH_RETRY_DELAY must be"},
		{"watch retry too long", func(cfg *GatewayConfig) { cfg.WatchRetryDelay = time.Minute + time.Nanosecond }, "WATCH_RETRY_DELAY must be"},
		{"unbounded clusters", func(cfg *GatewayConfig) { cfg.MaxLiveClusters = 65537 }, "MAX_LIVE_CLUSTERS must be"},
		{"unbounded instances", func(cfg *GatewayConfig) { cfg.MaxInstancesPerCluster = 1025 }, "MAX_INSTANCES_PER_CLUSTER must be"},
		{"unbounded snapshot page", func(cfg *GatewayConfig) { cfg.SnapshotPageSize = 17 }, "SNAPSHOT_PAGE_SIZE must be"},
		{"message below registry envelope", func(cfg *GatewayConfig) { cfg.MaxMessageBytes = 4*1024*1024 - 1 }, "MAX_MESSAGE_BYTES must be"},
		{"API QPS zero", func(cfg *GatewayConfig) { cfg.KubeAPIQPS = 0 }, "KUBE_API_QPS must be"},
		{"API burst below QPS", func(cfg *GatewayConfig) { cfg.KubeAPIBurst = 10 }, "KUBE_API_BURST between"},
		{"API burst unbounded", func(cfg *GatewayConfig) { cfg.KubeAPIBurst = 2001 }, "KUBE_API_BURST between"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := DefaultGatewayConfig()
			cfg.RegistryNamespace = "vorp-system"
			tc.mutate(cfg)
			if err := cfg.Validate(ProcessRoleTunnelGateway); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Validate() = %v, want an error with %q", err, tc.want)
			}
		})
	}
}

func TestGatewayConfig_ValidateTunnelBoundary(t *testing.T) {
	valid := func() *GatewayConfig {
		cfg := DefaultGatewayConfig()
		cfg.RegistryNamespace = "vorp-system"
		cfg.Tunnel.Enabled = true
		cfg.Tunnel.ReplicasAddress = "scout-tunnel-gateway-headless.vorp-system.svc:50055"
		return cfg
	}
	if err := valid().Validate(ProcessRoleTunnelGateway); err != nil {
		t.Fatalf("valid tunnel config rejected: %v", err)
	}
	disabled := valid()
	disabled.Tunnel.StalledReaderTimeout = 0
	if err := disabled.Validate(ProcessRoleTunnelGateway); err != nil {
		t.Fatalf("stalled-reader timeout 0 (off) rejected: %v", err)
	}
	tests := []struct {
		name   string
		mutate func(*GatewayConfig)
		want   string
	}{
		{name: "shared port", mutate: func(c *GatewayConfig) { c.Tunnel.ScoutAddress = "0.0.0.0:50057" }, want: "distinct ports"},
		{name: "bad agent address", mutate: func(c *GatewayConfig) { c.Tunnel.AgentAddress = "50057" }, want: "TUNNEL_AGENT_ADDRESS"},
		{name: "bad replicas address", mutate: func(c *GatewayConfig) { c.Tunnel.ReplicasAddress = "headless" }, want: "TUNNEL_REPLICAS_ADDRESS"},
		{name: "unbounded connect", mutate: func(c *GatewayConfig) { c.Tunnel.ConnectTimeout = time.Minute + time.Nanosecond }, want: "TUNNEL_CONNECT_TIMEOUT"},
		{name: "short drain", mutate: func(c *GatewayConfig) { c.Tunnel.DrainTimeout = time.Second - time.Nanosecond }, want: "TUNNEL_DRAIN_TIMEOUT"},
		{name: "window below gRPC minimum", mutate: func(c *GatewayConfig) { c.Tunnel.StreamWindow = 64*1024 - 1 }, want: "TUNNEL_STREAM_WINDOW"},
		{name: "unbounded window", mutate: func(c *GatewayConfig) { c.Tunnel.StreamWindow = maxGatewayStreamWindow + 1 }, want: "TUNNEL_STREAM_WINDOW"},
		{name: "no streams", mutate: func(c *GatewayConfig) { c.Tunnel.MaxStreamsPerAgentConnection = 0 }, want: "MAX_STREAMS_PER_AGENT_CONNECTION"},
		{name: "replica below connection", mutate: func(c *GatewayConfig) { c.Tunnel.MaxStreamsPerReplica = c.Tunnel.MaxStreamsPerAgentConnection - 1 }, want: "MAX_STREAMS_PER_REPLICA"},
		{name: "short stall bound", mutate: func(c *GatewayConfig) { c.Tunnel.StalledReaderTimeout = 59 * time.Second }, want: "STALLED_READER_TIMEOUT"},
		{name: "ack beyond connect", mutate: func(c *GatewayConfig) { c.Tunnel.DialAckTimeout = c.Tunnel.ConnectTimeout + time.Second }, want: "DIAL_ACK_TIMEOUT"},
		{name: "unbounded hello", mutate: func(c *GatewayConfig) { c.Tunnel.HelloTimeout = time.Minute + time.Nanosecond }, want: "HELLO_TIMEOUT"},
		{name: "no agent connections", mutate: func(c *GatewayConfig) { c.Tunnel.MaxAgentConnections = 0 }, want: "TUNNEL_MAX_AGENT_CONNECTIONS"},
		{name: "unbounded agent connections", mutate: func(c *GatewayConfig) { c.Tunnel.MaxAgentConnections = 65537 }, want: "TUNNEL_MAX_AGENT_CONNECTIONS"},
		{name: "agent connections below live clusters", mutate: func(c *GatewayConfig) { c.Tunnel.MaxAgentConnections = c.MaxLiveClusters - 1 }, want: "TUNNEL_MAX_AGENT_CONNECTIONS"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := valid()
			tc.mutate(cfg)
			err := cfg.Validate(ProcessRoleTunnelGateway)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Validate() error = %v, want %q", err, tc.want)
			}
		})
	}
}
