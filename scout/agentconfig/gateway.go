// gateway.go defines the isolated tunnel-gateway registry runtime configuration
// (SCOUT_GATEWAY_*), read by the tunnel gateway process only.
package agentconfig

import (
	"fmt"
	"net"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/util/validation"

	"vortilis.com/vorpilot/internal/config"
)

// GatewayConfig contains the private registry listener, Kubernetes storage,
// bounded in-memory live-connection settings and the agent tunnel listeners of
// the tunnel gateway.
type GatewayConfig struct {
	RegistryNamespace string `json:"registry_namespace"`
	// HubNamespace is the gateway's own namespace (POD_NAMESPACE): the hub it
	// belongs to, the owner it records on the registry namespace. One hub per
	// namespace, so the namespace alone names the hub.
	HubNamespace string `json:"hub_namespace"`
	// HealthAddress serves /healthz from the process start and /readyz once
	// the registry namespace is this hub's, the registrations' CRD fits this
	// version, and every listener is open: the
	// Pod's probes read them, so a replica that cannot serve is never counted
	// and announced to agents.
	HealthAddress          string        `json:"health_address"`
	ListenAddress          string        `json:"listen_address"`
	TLSCertFile            string        `json:"tls_cert_file"`
	TLSKeyFile             string        `json:"tls_key_file"`
	ClientCAFile           string        `json:"client_ca_file"`
	AllowedClientURI       string        `json:"allowed_client_uri"`
	RouteDomain            string        `json:"route_domain"`
	WatchRetryDelay        time.Duration `json:"watch_retry_delay"`
	ShutdownTimeout        time.Duration `json:"shutdown_timeout"`
	MaxLiveClusters        int           `json:"max_live_clusters"`
	MaxInstancesPerCluster int           `json:"max_instances_per_cluster"`
	SnapshotPageSize       int           `json:"snapshot_page_size"`
	MaxMessageBytes        int           `json:"max_message_bytes"`
	// KubeAPIQPS and KubeAPIBurst bound the gateway's own Kubernetes API
	// clients (registry store, admission reads). client-go's 5/10 would turn
	// the reconnect of every agent after a replica restart into minutes of
	// queued admissions.
	KubeAPIQPS   float32 `json:"kube_api_qps"`
	KubeAPIBurst int     `json:"kube_api_burst"`
	// Tunnel holds the agent tunnel listeners: agents connect to the agent
	// listener, Scout to the Scout listener, and the gateway joins their
	// streams (VorPilot Server agenttunnel).
	Tunnel GatewayTunnelConfig `json:"tunnel"`
	// AgentInstallFile holds what an admin needs to install a spoke
	// (install.go). Read per request; absence means "not configured".
	AgentInstallFile string `json:"agent_install_file"`
}

// GatewayTunnelConfig configures the agent tunnel of one gateway replica.
// Every agent keeps one connection to every ready replica, and every
// connection to an agent cluster's API is one stream with its own HTTP/2 flow
// control window: the window is the most a stalled reader can hold.
type GatewayTunnelConfig struct {
	Enabled bool `json:"enabled"`
	// AgentAddress and ScoutAddress are the two listeners: agents (TLS 1.3, a
	// current agent certificate) and Scout (TLS 1.3, the registry client URI).
	AgentAddress string `json:"agent_address"`
	ScoutAddress string `json:"scout_address"`
	// ReplicasAddress is the headless Service of the gateway replicas
	// (host:port). Its ready addresses are counted and announced to agents,
	// which keep a connection to as many replicas. Empty: one replica.
	ReplicasAddress string `json:"replicas_address"`
	// MaxAgentConnections bounds the agent listener's connections: one per
	// agent instance on this replica, plus reconnects and connections being
	// handed over at certificate renewal. A hub may expose the listener
	// straight through a cloud LoadBalancer, so it carries its own bound.
	MaxAgentConnections int `json:"max_agent_connections"`
	// ConnectTimeout bounds how long a dial waits for the agent to connect to
	// its API, within the opening budget Scout sends, and an agent
	// connection's admission after its Hello.
	ConnectTimeout time.Duration `json:"connect_timeout"`
	// DrainTimeout is how long a stopping replica lets its streams finish
	// after it stopped taking new ones.
	DrainTimeout time.Duration `json:"drain_timeout"`
	// StreamWindow is the HTTP/2 flow-control window of every tunnel stream.
	StreamWindow int `json:"stream_window"`
	// MaxStreamsPerAgentConnection and MaxStreamsPerReplica bound the joined
	// streams (and dials being opened) on one agent connection and on the
	// whole replica; a dial beyond either is refused before it is sent.
	MaxStreamsPerAgentConnection int `json:"max_streams_per_agent_connection"`
	MaxStreamsPerReplica         int `json:"max_streams_per_replica"`
	// StalledReaderTimeout closes a stream whose reader took nothing while its
	// window stayed full this long. Zero turns it off.
	StalledReaderTimeout time.Duration `json:"stalled_reader_timeout"`
	// DialAckTimeout: an agent connection that does not acknowledge a dial in
	// this time takes no new dials until it does; its streams stay.
	DialAckTimeout time.Duration `json:"dial_ack_timeout"`
	// HelloTimeout closes an agent connection whose Hello has not arrived this
	// long after it connected: it holds a connection slot. Admission after
	// Hello is bounded by ConnectTimeout instead.
	HelloTimeout time.Duration `json:"hello_timeout"`
}

// maxGatewayStreamWindow bounds the per-stream window: a stalled stream holds
// at most one window on each side of the gateway.
const maxGatewayStreamWindow = 16 * 1024 * 1024

// DefaultGatewayConfig returns bounded defaults. Role-specific paths and the
// namespace are validated only when the tunnel-gateway role is selected.
func DefaultGatewayConfig() *GatewayConfig {
	return &GatewayConfig{
		HealthAddress:          "0.0.0.0:8081",
		ListenAddress:          "0.0.0.0:50053",
		TLSCertFile:            "/etc/scout/gateway/server-tls/tls.crt",
		TLSKeyFile:             "/etc/scout/gateway/server-tls/tls.key",
		ClientCAFile:           "/etc/scout/gateway/client-ca/ca.crt",
		AllowedClientURI:       "spiffe://vortilis.com/scout/registry-client",
		RouteDomain:            "tunnel.vortilis.internal",
		WatchRetryDelay:        time.Second,
		ShutdownTimeout:        10 * time.Second,
		MaxLiveClusters:        4096,
		MaxInstancesPerCluster: 16,
		SnapshotPageSize:       16,
		MaxMessageBytes:        4 * 1024 * 1024,
		KubeAPIQPS:             50,
		KubeAPIBurst:           100,
		Tunnel: GatewayTunnelConfig{
			AgentAddress: "0.0.0.0:50057",
			ScoutAddress: "0.0.0.0:50055",
			// MaxLiveClusters plus reconnect headroom, as the control listener.
			MaxAgentConnections:          5120,
			ConnectTimeout:               10 * time.Second,
			DrainTimeout:                 60 * time.Second,
			StreamWindow:                 1024 * 1024,
			MaxStreamsPerAgentConnection: 512,
			MaxStreamsPerReplica:         8192,
			StalledReaderTimeout:         30 * time.Minute,
			DialAckTimeout:               5 * time.Second,
			HelloTimeout:                 10 * time.Second,
		},
		AgentInstallFile: DefaultAgentInstallFile,
	}
}

// LoadGatewayConfig strictly loads explicit gateway settings from env: a
// malformed value is an error rather than a silent default. It does not
// validate (Validate needs the role).
func LoadGatewayConfig(env config.EnvSource) (*GatewayConfig, error) {
	cfg := DefaultGatewayConfig()
	cfg.RegistryNamespace = env.String("SCOUT_GATEWAY_REGISTRY_NAMESPACE", env.String("POD_NAMESPACE", ""))
	cfg.HubNamespace = env.String("POD_NAMESPACE", "")
	cfg.HealthAddress = env.String("SCOUT_GATEWAY_HEALTH_ADDRESS", cfg.HealthAddress)
	cfg.ListenAddress = env.String("SCOUT_GATEWAY_LISTEN_ADDRESS", cfg.ListenAddress)
	cfg.TLSCertFile = env.String("SCOUT_GATEWAY_TLS_CERT_FILE", cfg.TLSCertFile)
	cfg.TLSKeyFile = env.String("SCOUT_GATEWAY_TLS_KEY_FILE", cfg.TLSKeyFile)
	cfg.ClientCAFile = env.String("SCOUT_GATEWAY_CLIENT_CA_FILE", cfg.ClientCAFile)
	cfg.AllowedClientURI = env.String("SCOUT_GATEWAY_ALLOWED_CLIENT_URI", cfg.AllowedClientURI)
	cfg.RouteDomain = env.String("SCOUT_GATEWAY_ROUTE_DOMAIN", cfg.RouteDomain)
	cfg.AgentInstallFile = env.String("SCOUT_GATEWAY_AGENT_INSTALL_FILE", cfg.AgentInstallFile)

	var err error
	if cfg.Tunnel, err = loadGatewayTunnelConfig(env, cfg.Tunnel); err != nil {
		return nil, err
	}
	if cfg.WatchRetryDelay, err = env.Duration("SCOUT_GATEWAY_WATCH_RETRY_DELAY", cfg.WatchRetryDelay); err != nil {
		return nil, err
	}
	if cfg.ShutdownTimeout, err = env.Duration("SCOUT_GATEWAY_SHUTDOWN_TIMEOUT", cfg.ShutdownTimeout); err != nil {
		return nil, err
	}
	if cfg.MaxLiveClusters, err = env.Int("SCOUT_GATEWAY_MAX_LIVE_CLUSTERS", cfg.MaxLiveClusters); err != nil {
		return nil, err
	}
	if cfg.MaxInstancesPerCluster, err = env.Int("SCOUT_GATEWAY_MAX_INSTANCES_PER_CLUSTER", cfg.MaxInstancesPerCluster); err != nil {
		return nil, err
	}
	if cfg.SnapshotPageSize, err = env.Int("SCOUT_GATEWAY_SNAPSHOT_PAGE_SIZE", cfg.SnapshotPageSize); err != nil {
		return nil, err
	}
	if cfg.MaxMessageBytes, err = env.Int("SCOUT_GATEWAY_MAX_MESSAGE_BYTES", cfg.MaxMessageBytes); err != nil {
		return nil, err
	}
	qps, err := env.Int("SCOUT_GATEWAY_KUBE_API_QPS", int(cfg.KubeAPIQPS))
	if err != nil {
		return nil, err
	}
	cfg.KubeAPIQPS = float32(qps)
	if cfg.KubeAPIBurst, err = env.Int("SCOUT_GATEWAY_KUBE_API_BURST", cfg.KubeAPIBurst); err != nil {
		return nil, err
	}
	return cfg, nil
}

// loadGatewayTunnelConfig strictly loads the agent tunnel settings.
func loadGatewayTunnelConfig(env config.EnvSource, cfg GatewayTunnelConfig) (GatewayTunnelConfig, error) {
	cfg.AgentAddress = env.String("SCOUT_GATEWAY_TUNNEL_AGENT_ADDRESS", cfg.AgentAddress)
	cfg.ScoutAddress = env.String("SCOUT_GATEWAY_TUNNEL_SCOUT_ADDRESS", cfg.ScoutAddress)
	cfg.ReplicasAddress = env.String("SCOUT_GATEWAY_TUNNEL_REPLICAS_ADDRESS", cfg.ReplicasAddress)
	var err error
	if cfg.Enabled, err = env.Bool("SCOUT_GATEWAY_TUNNEL_ENABLED", cfg.Enabled); err != nil {
		return cfg, err
	}
	for _, setting := range []struct {
		key    string
		target *int
	}{
		{"SCOUT_GATEWAY_TUNNEL_MAX_AGENT_CONNECTIONS", &cfg.MaxAgentConnections},
		{"SCOUT_GATEWAY_TUNNEL_STREAM_WINDOW", &cfg.StreamWindow},
		{"SCOUT_GATEWAY_TUNNEL_MAX_STREAMS_PER_AGENT_CONNECTION", &cfg.MaxStreamsPerAgentConnection},
		{"SCOUT_GATEWAY_TUNNEL_MAX_STREAMS_PER_REPLICA", &cfg.MaxStreamsPerReplica},
	} {
		if *setting.target, err = env.Int(setting.key, *setting.target); err != nil {
			return cfg, err
		}
	}
	for _, setting := range []struct {
		key    string
		target *time.Duration
	}{
		{"SCOUT_GATEWAY_TUNNEL_CONNECT_TIMEOUT", &cfg.ConnectTimeout},
		{"SCOUT_GATEWAY_TUNNEL_DRAIN_TIMEOUT", &cfg.DrainTimeout},
		{"SCOUT_GATEWAY_TUNNEL_STALLED_READER_TIMEOUT", &cfg.StalledReaderTimeout},
		{"SCOUT_GATEWAY_TUNNEL_DIAL_ACK_TIMEOUT", &cfg.DialAckTimeout},
		{"SCOUT_GATEWAY_TUNNEL_HELLO_TIMEOUT", &cfg.HelloTimeout},
	} {
		if *setting.target, err = env.Duration(setting.key, *setting.target); err != nil {
			return cfg, err
		}
	}
	return cfg, nil
}

// Validate rejects incomplete role-specific settings and unsafe bounds.
func (c *GatewayConfig) Validate(role config.ProcessRole) error {
	if c == nil {
		return fmt.Errorf("gateway config is required")
	}
	if err := c.validateBounds(); err != nil {
		return err
	}
	if role != ProcessRoleTunnelGateway {
		return nil
	}
	return c.validateTunnelGateway()
}

// validateBounds checks every numeric/duration bound independent of the role.
// Split by field group only to keep each function within the complexity
// budget; the registry group runs first, so the first failing bound — and its
// error text — is unchanged.
func (c *GatewayConfig) validateBounds() error {
	if err := c.validateRegistryBounds(); err != nil {
		return err
	}
	return c.Tunnel.validateBounds()
}

func (c *GatewayConfig) validateRegistryBounds() error {
	if c.WatchRetryDelay < 100*time.Millisecond || c.WatchRetryDelay > time.Minute {
		return fmt.Errorf("SCOUT_GATEWAY_WATCH_RETRY_DELAY must be between 100ms and 1m")
	}
	if c.ShutdownTimeout <= 0 {
		return fmt.Errorf("gateway shutdown duration must be positive")
	}
	if c.MaxLiveClusters <= 0 || c.MaxLiveClusters > 65536 {
		return fmt.Errorf("SCOUT_GATEWAY_MAX_LIVE_CLUSTERS must be between 1 and 65536")
	}
	if c.MaxInstancesPerCluster <= 0 || c.MaxInstancesPerCluster > 1024 {
		return fmt.Errorf("SCOUT_GATEWAY_MAX_INSTANCES_PER_CLUSTER must be between 1 and 1024")
	}
	if c.SnapshotPageSize <= 0 || c.SnapshotPageSize > 16 {
		return fmt.Errorf("SCOUT_GATEWAY_SNAPSHOT_PAGE_SIZE must be between 1 and 16")
	}
	if c.MaxMessageBytes < 4*1024*1024 || c.MaxMessageBytes > 16*1024*1024 {
		return fmt.Errorf("SCOUT_GATEWAY_MAX_MESSAGE_BYTES must be between 4194304 and 16777216")
	}
	return c.validateKubeAPILimits()
}

func (c *GatewayConfig) validateKubeAPILimits() error {
	if c.KubeAPIQPS < 1 || c.KubeAPIQPS > 1000 || c.KubeAPIBurst < int(c.KubeAPIQPS) || c.KubeAPIBurst > 2000 {
		return fmt.Errorf("SCOUT_GATEWAY_KUBE_API_QPS must be between 1 and 1000 and SCOUT_GATEWAY_KUBE_API_BURST between it and 2000")
	}
	return nil
}

// validateBounds is enforced even when the tunnel is disabled: the bounds
// guard the defaults as well as explicit overrides. Split in two only to keep
// each function within the complexity budget.
func (c GatewayTunnelConfig) validateBounds() error {
	if err := c.validateTimeouts(); err != nil {
		return err
	}
	return c.validateCapacity()
}

func (c GatewayTunnelConfig) validateTimeouts() error {
	if c.ConnectTimeout <= 0 || c.ConnectTimeout > time.Minute {
		return fmt.Errorf("SCOUT_GATEWAY_TUNNEL_CONNECT_TIMEOUT must be between 1ns and 1m")
	}
	if c.DrainTimeout < time.Second || c.DrainTimeout > 10*time.Minute {
		return fmt.Errorf("SCOUT_GATEWAY_TUNNEL_DRAIN_TIMEOUT must be between 1s and 10m")
	}
	// The sweep runs every 30s; a shorter bound would close healthy pauses.
	if c.StalledReaderTimeout != 0 && (c.StalledReaderTimeout < time.Minute || c.StalledReaderTimeout > 24*time.Hour) {
		return fmt.Errorf("SCOUT_GATEWAY_TUNNEL_STALLED_READER_TIMEOUT must be 0 or between 1m and 24h")
	}
	if c.DialAckTimeout < time.Second || c.DialAckTimeout > c.ConnectTimeout {
		return fmt.Errorf("SCOUT_GATEWAY_TUNNEL_DIAL_ACK_TIMEOUT must be at least 1s and at most SCOUT_GATEWAY_TUNNEL_CONNECT_TIMEOUT")
	}
	if c.HelloTimeout < time.Second || c.HelloTimeout > time.Minute {
		return fmt.Errorf("SCOUT_GATEWAY_TUNNEL_HELLO_TIMEOUT must be between 1s and 1m")
	}
	return nil
}

func (c GatewayTunnelConfig) validateCapacity() error {
	if c.MaxAgentConnections < 1 || c.MaxAgentConnections > 65536 {
		return fmt.Errorf("SCOUT_GATEWAY_TUNNEL_MAX_AGENT_CONNECTIONS must be between 1 and 65536")
	}
	// gRPC ignores windows below 64KiB.
	if c.StreamWindow < 64*1024 || c.StreamWindow > maxGatewayStreamWindow {
		return fmt.Errorf("SCOUT_GATEWAY_TUNNEL_STREAM_WINDOW must be between 65536 and %d", maxGatewayStreamWindow)
	}
	if c.MaxStreamsPerAgentConnection < 1 || c.MaxStreamsPerAgentConnection > 65536 ||
		c.MaxStreamsPerReplica < c.MaxStreamsPerAgentConnection || c.MaxStreamsPerReplica > 1<<20 {
		return fmt.Errorf("SCOUT_GATEWAY_TUNNEL_MAX_STREAMS_PER_AGENT_CONNECTION must be between 1 and 65536 and at most SCOUT_GATEWAY_TUNNEL_MAX_STREAMS_PER_REPLICA (at most 1048576)")
	}
	return nil
}

// validateTunnelGateway checks the role's own endpoints. The role is VorPilot
// Server's: the open core does not run it.
func (c *GatewayConfig) validateTunnelGateway() error {
	if err := config.ValidateHostPort("SCOUT_GATEWAY_LISTEN_ADDRESS", c.ListenAddress); err != nil {
		return err
	}
	if err := config.ValidateHostPort("SCOUT_GATEWAY_HEALTH_ADDRESS", c.HealthAddress); err != nil {
		return err
	}
	if err := c.validateRegistryNames(); err != nil {
		return err
	}
	if err := c.validateRegistryTLS(); err != nil {
		return err
	}
	if !filepath.IsAbs(c.AgentInstallFile) {
		return fmt.Errorf("SCOUT_GATEWAY_AGENT_INSTALL_FILE must be an absolute path")
	}
	if c.Tunnel.Enabled {
		return c.validateTunnel()
	}
	return nil
}

// validateRegistryNames checks the namespace and route-domain naming rules of
// the tunnel-gateway role.
func (c *GatewayConfig) validateRegistryNames() error {
	if errors := validation.IsDNS1123Label(c.RegistryNamespace); len(errors) > 0 {
		return fmt.Errorf("SCOUT_GATEWAY_REGISTRY_NAMESPACE must be a DNS label: %s", strings.Join(errors, "; "))
	}
	// Empty outside a Pod (tests, local runs); the registry owner check then
	// refuses to start instead of recording no one.
	if c.HubNamespace != "" {
		if errors := validation.IsDNS1123Label(c.HubNamespace); len(errors) > 0 {
			return fmt.Errorf("POD_NAMESPACE must be a DNS label: %s", strings.Join(errors, "; "))
		}
	}
	if errors := validation.IsDNS1123Subdomain(c.RouteDomain); len(errors) > 0 {
		return fmt.Errorf("SCOUT_GATEWAY_ROUTE_DOMAIN must be a DNS subdomain: %s", strings.Join(errors, "; "))
	}
	if len(c.RouteDomain) > 218 {
		return fmt.Errorf("SCOUT_GATEWAY_ROUTE_DOMAIN must not exceed 218 characters so generated route hosts remain valid")
	}
	return nil
}

// validateRegistryTLS checks the mTLS material paths and the single allowed
// client identity of the registry listener.
func (c *GatewayConfig) validateRegistryTLS() error {
	if strings.TrimSpace(c.TLSCertFile) == "" || strings.TrimSpace(c.TLSKeyFile) == "" || strings.TrimSpace(c.ClientCAFile) == "" {
		return fmt.Errorf("gateway TLS certificate, key, and client CA files are required")
	}
	identity, err := url.Parse(c.AllowedClientURI)
	if err != nil || identity.Scheme == "" || identity.Host == "" || identity.User != nil || identity.RawQuery != "" || identity.Fragment != "" {
		return fmt.Errorf("SCOUT_GATEWAY_ALLOWED_CLIENT_URI must be one absolute URI without credentials, query, or fragment")
	}
	return nil
}

func (c *GatewayConfig) validateTunnel() error {
	addresses := []struct {
		key   string
		value string
	}{
		{"SCOUT_GATEWAY_TUNNEL_AGENT_ADDRESS", c.Tunnel.AgentAddress},
		{"SCOUT_GATEWAY_TUNNEL_SCOUT_ADDRESS", c.Tunnel.ScoutAddress},
	}
	for _, address := range addresses {
		if err := config.ValidateHostPort(address.key, address.value); err != nil {
			return err
		}
	}
	_, agentPort, _ := net.SplitHostPort(c.Tunnel.AgentAddress)
	_, scoutPort, _ := net.SplitHostPort(c.Tunnel.ScoutAddress)
	if agentPort == scoutPort {
		return fmt.Errorf("SCOUT_GATEWAY_TUNNEL_AGENT_ADDRESS and SCOUT_GATEWAY_TUNNEL_SCOUT_ADDRESS must use distinct ports")
	}
	if c.Tunnel.ReplicasAddress != "" {
		if err := config.ValidateHostPort("SCOUT_GATEWAY_TUNNEL_REPLICAS_ADDRESS", c.Tunnel.ReplicasAddress); err != nil {
			return err
		}
	}
	// Every live cluster keeps a connection to every replica: fewer slots
	// than live clusters would turn connected agents away at full capacity.
	if c.Tunnel.MaxAgentConnections < c.MaxLiveClusters {
		return fmt.Errorf("SCOUT_GATEWAY_TUNNEL_MAX_AGENT_CONNECTIONS must be at least SCOUT_GATEWAY_MAX_LIVE_CLUSTERS")
	}
	return nil
}
