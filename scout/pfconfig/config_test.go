// config_test.go verifies strict environment loading, bounded defaults, and
// role-specific authority validation of hub port-forward's settings.
package pfconfig

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"vortilis.com/vorpilot/internal/config"
)

func mapEnv(values map[string]string) config.EnvSource {
	return func(key string) (string, bool) {
		v, ok := values[key]
		return v, ok
	}
}

func TestDefault(t *testing.T) {
	cfg := Default()

	if err := cfg.Validate(config.ProcessRoleDefault); err != nil {
		t.Fatalf("default config Validate() failed: %v", err)
	}
	want := &Config{
		DataPlane: DataPlaneConfig{
			PublicServerAddress:      "grpc://localhost:50051",
			MaxFrameBytes:            64 * 1024,
			ConnectionWindowBytes:    1024 * 1024,
			WriterQueueCapacity:      64,
			MaxConnectionsPerSession: 32,
			MaxRemoteSessions:        256,
			MaxSessionsPerOwner:      16,
			HandshakeTimeout:         10 * time.Second,
			PendingAttachTimeout:     5 * time.Minute,
			CloseTimeout:             5 * time.Second,
			JoinTimeout:              10 * time.Second,
			TerminalNotifyTimeout:    2 * time.Second,
			WriterStallTimeout:       60 * time.Second,
		},
		Authority: AuthorityConfig{
			ListenAddress:       "0.0.0.0:50052",
			Audience:            "vortilis-scout-pf-authority",
			TokenReviewTimeout:  5 * time.Second,
			RPCTimeout:          5 * time.Second,
			HeartbeatInterval:   5 * time.Second,
			FreshnessTimeout:    15 * time.Second,
			DisconnectGrace:     30 * time.Second,
			LeaseDuration:       2 * time.Minute,
			TouchInterval:       30 * time.Second,
			MaxConnectionAge:    time.Hour,
			PolicyQueueCapacity: 64,
			MaxMessageBytes:     256 * 1024,
		},
	}
	if !reflect.DeepEqual(cfg, want) {
		t.Fatalf("defaults = %#v, want %#v", cfg, want)
	}
}

func TestLoad_EmptyEnvironmentGivesTheDefaults(t *testing.T) {
	cfg, err := Load(mapEnv(nil))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(cfg, Default()) {
		t.Fatalf("Load(empty) = %#v, want the defaults", cfg)
	}
}

func TestLoad_Overrides(t *testing.T) {
	cfg, err := Load(mapEnv(map[string]string{
		"SCOUT_PF_PUBLIC_SERVER_ADDRESS":           "grpcs://vorp.example.com:443",
		"SCOUT_PF_MAX_FRAME_BYTES":                 "32768",
		"SCOUT_PF_CONNECTION_WINDOW_BYTES":         "262144",
		"SCOUT_PF_MAX_CONNECTIONS_PER_SESSION":     "8",
		"SCOUT_PF_HANDSHAKE_TIMEOUT":               "3s",
		"SCOUT_PF_WRITER_STALL_TIMEOUT":            "90s",
		"SCOUT_PF_AUTHORITY_ENABLED":               "true",
		"SCOUT_PF_AUTHORITY_DISCONNECT_GRACE":      "0s",
		"SCOUT_PF_AUTHORITY_POLICY_QUEUE_CAPACITY": "12",
		"SCOUT_PF_AUTHORITY_MAX_MESSAGE_BYTES":     "524288",
		"SCOUT_PF_AUTHORITY_TOKEN_FILE":            "/var/run/scout-pf/token",
		"SCOUT_PF_AUTHORITY_MAX_CONNECTION_AGE":    "0s",
	}))
	if err != nil {
		t.Fatalf("Load() failed: %v", err)
	}
	d, a := cfg.DataPlane, cfg.Authority
	if d.MaxFrameBytes != 32768 || d.ConnectionWindowBytes != 256*1024 || d.MaxConnectionsPerSession != 8 {
		t.Errorf("data plane bounds = %+v", d)
	}
	if d.PublicServerAddress != "grpcs://vorp.example.com:443" {
		t.Errorf("PublicServerAddress = %q", d.PublicServerAddress)
	}
	if d.HandshakeTimeout != 3*time.Second || d.WriterStallTimeout != 90*time.Second {
		t.Errorf("data plane timeouts = %+v", d)
	}
	if !a.Enabled || a.DisconnectGrace != 0 || a.PolicyQueueCapacity != 12 || a.MaxMessageBytes != 512*1024 || a.MaxConnectionAge != 0 {
		t.Errorf("authority = %+v", a)
	}
	if a.TokenFile != "/var/run/scout-pf/token" {
		t.Errorf("TokenFile = %q", a.TokenFile)
	}
}

func TestLoad_RejectsMalformedValues(t *testing.T) {
	tests := []struct {
		name  string
		key   string
		value string
	}{
		{name: "integer", key: "SCOUT_PF_MAX_FRAME_BYTES", value: "many"},
		{name: "duration", key: "SCOUT_PF_JOIN_TIMEOUT", value: "soon"},
		{name: "boolean", key: "SCOUT_PF_AUTHORITY_ENABLED", value: "perhaps"},
		{name: "authority integer", key: "SCOUT_PF_AUTHORITY_MAX_MESSAGE_BYTES", value: "big"},
		{name: "authority duration", key: "SCOUT_PF_AUTHORITY_TOUCH_INTERVAL", value: "often"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(mapEnv(map[string]string{tc.key: tc.value}))
			if err == nil || !strings.Contains(err.Error(), tc.key) {
				t.Fatalf("error = %v, want error containing %s", err, tc.key)
			}
		})
	}
}

func TestValidate_Bounds(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Config)
	}{
		{"public address without port", func(cfg *Config) { cfg.DataPlane.PublicServerAddress = "grpcs://vorp.example.com" }},
		{"public address with path", func(cfg *Config) { cfg.DataPlane.PublicServerAddress = "grpcs://vorp.example.com:443/grpc" }},
		{"frame too small", func(cfg *Config) { cfg.DataPlane.MaxFrameBytes = 1 }},
		// A full frame must fit, or a connection could never send.
		{"connection window below frame", func(cfg *Config) { cfg.DataPlane.ConnectionWindowBytes = cfg.DataPlane.MaxFrameBytes - 1 }},
		{"connection window above hard bound", func(cfg *Config) { cfg.DataPlane.ConnectionWindowBytes = MaxConnectionWindowBytes + 1 }},
		{"owner sessions exceed process", func(cfg *Config) { cfg.DataPlane.MaxSessionsPerOwner = cfg.DataPlane.MaxRemoteSessions + 1 }},
		{"process sessions exceed hard bound", func(cfg *Config) { cfg.DataPlane.MaxRemoteSessions = 65537 }},
		// Per-connection close must get its chance before the attachment ends.
		{"writer stall not above close timeout", func(cfg *Config) { cfg.DataPlane.WriterStallTimeout = cfg.DataPlane.CloseTimeout }},
		{"writer stall above hard bound", func(cfg *Config) { cfg.DataPlane.WriterStallTimeout = 10*time.Minute + time.Second }},
		{"freshness shorter than heartbeat window", func(cfg *Config) { cfg.Authority.FreshnessTimeout = cfg.Authority.HeartbeatInterval }},
		{"lease shorter than touch window", func(cfg *Config) { cfg.Authority.LeaseDuration = cfg.Authority.TouchInterval }},
		{"negative disconnect grace", func(cfg *Config) { cfg.Authority.DisconnectGrace = -time.Second }},
		// Recycling more often than a minute would resync the policy feed for nothing.
		{"connection age below a minute", func(cfg *Config) { cfg.Authority.MaxConnectionAge = 30 * time.Second }},
		{"negative connection age", func(cfg *Config) { cfg.Authority.MaxConnectionAge = -time.Minute }},
		{"ambiguous audience list", func(cfg *Config) { cfg.Authority.Audience = "audience-a,audience-b" }},
		{"authority message bound too small", func(cfg *Config) { cfg.Authority.MaxMessageBytes = 1024 }},
		{"listen address is a URL", func(cfg *Config) { cfg.Authority.ListenAddress = "grpc://0.0.0.0:50052" }},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Default()
			tc.mutate(cfg)
			if err := cfg.Validate(config.ProcessRoleDefault); err == nil {
				t.Fatal("Validate() succeeded for invalid config")
			}
		})
	}
}

func TestValidate_MalformedRoleAndNil(t *testing.T) {
	if err := Default().Validate("Worker 1"); err == nil || !strings.Contains(err.Error(), "SCOUT_PROCESS_ROLE") {
		t.Errorf("malformed role: %v", err)
	}
	var cfg *Config
	if err := cfg.Validate(config.ProcessRoleDefault); err == nil {
		t.Error("nil config validated")
	}
}

func TestValidate_AuthorityMessageBoundIndependentFromDataFrames(t *testing.T) {
	cfg := Default()
	cfg.DataPlane.MaxFrameBytes = 1024
	cfg.DataPlane.MaxRemoteSessions = 65536
	cfg.DataPlane.MaxSessionsPerOwner = 65536
	cfg.Authority.MaxMessageBytes = 64 * 1024
	if err := cfg.Validate(config.ProcessRoleDefault); err != nil {
		t.Fatalf("valid independent control/data bounds rejected: %v", err)
	}
}

func TestValidate_RoleRequirements(t *testing.T) {
	cfg := Default()
	if err := cfg.Validate(Role); err == nil {
		t.Fatal("port-forward role without authority client settings succeeded")
	}

	cfg.Authority.Address = "scout-authority.vorp.svc:50052"
	cfg.Authority.CAFile = "/var/run/scout-pf/ca.crt"
	cfg.Authority.TLSServerName = "scout-authority.vorp.svc"
	cfg.Authority.TokenFile = "/var/run/scout-pf/token"
	if err := cfg.Validate(Role); err != nil {
		t.Fatalf("valid port-forward role config failed: %v", err)
	}

	cfg.Authority.Enabled = true
	if err := cfg.Validate(Role); err == nil {
		t.Fatal("port-forward role serving authority listener succeeded")
	}
}

func TestValidate_AuthorityServerRequirements(t *testing.T) {
	cfg := Default()
	cfg.Authority.Enabled = true
	if err := cfg.Validate(config.ProcessRoleDefault); err == nil {
		t.Fatal("authority server without TLS/workload allowlist succeeded")
	}

	cfg.Authority.TLSCertFile = "/var/run/scout-pf/tls.crt"
	cfg.Authority.TLSKeyFile = "/var/run/scout-pf/tls.key"
	cfg.Authority.AllowedNamespace = "vorp"
	cfg.Authority.AllowedServiceAccount = "scout-pf"
	if err := cfg.Validate(config.ProcessRoleDefault); err != nil {
		t.Fatalf("valid authority server config failed: %v", err)
	}
	if err := cfg.Validate("kube-proxy"); err == nil {
		t.Fatal("authority server on another role succeeded")
	}
}
