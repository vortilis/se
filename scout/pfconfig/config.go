// Package pfconfig is hub port-forward's settings (SCOUT_PF_*): the bounded
// data plane of remote port-forward and both sides of the private authority
// connection between the main Scout and scout-pf. The provider loads it
// from the process environment when it builds the runtime, so a malformed
// SCOUT_PF_* stops the main Scout and scout-pf, and nothing else.
package pfconfig

import (
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"vortilis.com/vorpilot/internal/config"
)

// MaxConnectionWindowBytes bounds a wire-v2 connection window on either side
// of the attach stream.
const MaxConnectionWindowBytes = 16 * 1024 * 1024

// Config contains bounded wire settings and the private main-authority
// transport contract.
type Config struct {
	DataPlane DataPlaneConfig `json:"data_plane"`
	Authority AuthorityConfig `json:"authority"`
}

// DataPlaneConfig bounds memory, concurrency, and shutdown for one remote
// helper attachment and for the process-wide session registry.
// ConnectionWindowBytes is Scout's wire-v2 receive window per helper
// connection: helper DATA it holds for a target that has not taken it yet.
type DataPlaneConfig struct {
	PublicServerAddress      string        `json:"public_server_address"`
	MaxFrameBytes            int           `json:"max_frame_bytes"`
	ConnectionWindowBytes    int           `json:"connection_window_bytes"`
	WriterQueueCapacity      int           `json:"writer_queue_capacity"`
	MaxConnectionsPerSession int           `json:"max_connections_per_session"`
	MaxRemoteSessions        int           `json:"max_remote_sessions"`
	MaxSessionsPerOwner      int           `json:"max_sessions_per_owner"`
	HandshakeTimeout         time.Duration `json:"handshake_timeout"`
	PendingAttachTimeout     time.Duration `json:"pending_attach_timeout"`
	CloseTimeout             time.Duration `json:"close_timeout"`
	JoinTimeout              time.Duration `json:"join_timeout"`
	TerminalNotifyTimeout    time.Duration `json:"terminal_notify_timeout"`
	WriterStallTimeout       time.Duration `json:"writer_stall_timeout"`
}

// AuthorityConfig configures both sides of the private authority connection.
// Server fields are used only when Enabled is true; client fields are required
// only for the port-forward process role.
type AuthorityConfig struct {
	Enabled               bool          `json:"enabled"`
	ListenAddress         string        `json:"listen_address"`
	TLSCertFile           string        `json:"tls_cert_file"`
	TLSKeyFile            string        `json:"tls_key_file"`
	Address               string        `json:"address"`
	CAFile                string        `json:"ca_file"`
	TLSServerName         string        `json:"tls_server_name"`
	TokenFile             string        `json:"token_file"`
	Audience              string        `json:"audience"`
	AllowedNamespace      string        `json:"allowed_namespace"`
	AllowedServiceAccount string        `json:"allowed_service_account"`
	TokenReviewTimeout    time.Duration `json:"token_review_timeout"`
	RPCTimeout            time.Duration `json:"rpc_timeout"`
	HeartbeatInterval     time.Duration `json:"heartbeat_interval"`
	FreshnessTimeout      time.Duration `json:"freshness_timeout"`
	DisconnectGrace       time.Duration `json:"disconnect_grace"`
	LeaseDuration         time.Duration `json:"lease_duration"`
	TouchInterval         time.Duration `json:"touch_interval"`
	// MaxConnectionAge bounds how long the authority listener keeps a client
	// connection (gRPC GOAWAY, then the client reconnects through the
	// Service): a safety net for a connection left pinned to a live replica
	// that lost leadership without the client hearing "not leader". It cannot
	// reach a replica that is gone or unreachable — that one sends nothing.
	// 0 disables.
	MaxConnectionAge    time.Duration `json:"max_connection_age"`
	PolicyQueueCapacity int           `json:"policy_queue_capacity"`
	MaxMessageBytes     int           `json:"max_message_bytes"`
}

// Default returns conservative bounded defaults. The disabled authority keeps
// the main Scout serving port-forward itself.
func Default() *Config {
	return &Config{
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
			Enabled:             false,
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
}

// minMaxConnectionAge is the shortest SCOUT_PF_AUTHORITY_MAX_CONNECTION_AGE.
const minMaxConnectionAge = time.Minute

// Load strictly reads SCOUT_PF_* over the defaults: a malformed value is an
// error rather than a silent default. It does not validate (Validate needs
// the role).
func Load(env config.EnvSource) (*Config, error) {
	cfg := Default()
	if err := loadDataPlane(env, &cfg.DataPlane); err != nil {
		return nil, err
	}
	if err := loadAuthority(env, &cfg.Authority); err != nil {
		return nil, err
	}
	return cfg, nil
}

// intSetting and durationSetting pair a variable with the field it fills.
type intSetting struct {
	key    string
	target *int
}

type durationSetting struct {
	key    string
	target *time.Duration
}

func loadInts(env config.EnvSource, settings []intSetting) error {
	for _, s := range settings {
		value, err := env.Int(s.key, *s.target)
		if err != nil {
			return err
		}
		*s.target = value
	}
	return nil
}

func loadDurations(env config.EnvSource, settings []durationSetting) error {
	for _, s := range settings {
		value, err := env.Duration(s.key, *s.target)
		if err != nil {
			return err
		}
		*s.target = value
	}
	return nil
}

func loadDataPlane(env config.EnvSource, cfg *DataPlaneConfig) error {
	cfg.PublicServerAddress = env.String("SCOUT_PF_PUBLIC_SERVER_ADDRESS", cfg.PublicServerAddress)
	if err := loadInts(env, []intSetting{
		{"SCOUT_PF_MAX_FRAME_BYTES", &cfg.MaxFrameBytes},
		{"SCOUT_PF_CONNECTION_WINDOW_BYTES", &cfg.ConnectionWindowBytes},
		{"SCOUT_PF_WRITER_QUEUE_CAPACITY", &cfg.WriterQueueCapacity},
		{"SCOUT_PF_MAX_CONNECTIONS_PER_SESSION", &cfg.MaxConnectionsPerSession},
		{"SCOUT_PF_MAX_REMOTE_SESSIONS", &cfg.MaxRemoteSessions},
		{"SCOUT_PF_MAX_SESSIONS_PER_OWNER", &cfg.MaxSessionsPerOwner},
	}); err != nil {
		return err
	}
	return loadDurations(env, []durationSetting{
		{"SCOUT_PF_HANDSHAKE_TIMEOUT", &cfg.HandshakeTimeout},
		{"SCOUT_PF_PENDING_ATTACH_TIMEOUT", &cfg.PendingAttachTimeout},
		{"SCOUT_PF_CLOSE_TIMEOUT", &cfg.CloseTimeout},
		{"SCOUT_PF_JOIN_TIMEOUT", &cfg.JoinTimeout},
		{"SCOUT_PF_TERMINAL_NOTIFY_TIMEOUT", &cfg.TerminalNotifyTimeout},
		{"SCOUT_PF_WRITER_STALL_TIMEOUT", &cfg.WriterStallTimeout},
	})
}

func loadAuthority(env config.EnvSource, cfg *AuthorityConfig) (err error) {
	if cfg.Enabled, err = env.Bool("SCOUT_PF_AUTHORITY_ENABLED", cfg.Enabled); err != nil {
		return err
	}
	cfg.ListenAddress = env.String("SCOUT_PF_AUTHORITY_LISTEN_ADDRESS", cfg.ListenAddress)
	cfg.TLSCertFile = env.String("SCOUT_PF_AUTHORITY_TLS_CERT_FILE", "")
	cfg.TLSKeyFile = env.String("SCOUT_PF_AUTHORITY_TLS_KEY_FILE", "")
	cfg.Address = env.String("SCOUT_PF_AUTHORITY_ADDRESS", "")
	cfg.CAFile = env.String("SCOUT_PF_AUTHORITY_CA_FILE", "")
	cfg.TLSServerName = env.String("SCOUT_PF_AUTHORITY_TLS_SERVER_NAME", "")
	cfg.TokenFile = env.String("SCOUT_PF_AUTHORITY_TOKEN_FILE", "")
	cfg.Audience = env.String("SCOUT_PF_AUTHORITY_AUDIENCE", cfg.Audience)
	cfg.AllowedNamespace = env.String("SCOUT_PF_AUTHORITY_ALLOWED_NAMESPACE", "")
	cfg.AllowedServiceAccount = env.String("SCOUT_PF_AUTHORITY_ALLOWED_SERVICE_ACCOUNT", "")
	if err := loadDurations(env, []durationSetting{
		{"SCOUT_PF_AUTHORITY_TOKEN_REVIEW_TIMEOUT", &cfg.TokenReviewTimeout},
		{"SCOUT_PF_AUTHORITY_RPC_TIMEOUT", &cfg.RPCTimeout},
		{"SCOUT_PF_AUTHORITY_HEARTBEAT_INTERVAL", &cfg.HeartbeatInterval},
		{"SCOUT_PF_AUTHORITY_FRESHNESS_TIMEOUT", &cfg.FreshnessTimeout},
		{"SCOUT_PF_AUTHORITY_DISCONNECT_GRACE", &cfg.DisconnectGrace},
		{"SCOUT_PF_AUTHORITY_LEASE_DURATION", &cfg.LeaseDuration},
		{"SCOUT_PF_AUTHORITY_TOUCH_INTERVAL", &cfg.TouchInterval},
		{"SCOUT_PF_AUTHORITY_MAX_CONNECTION_AGE", &cfg.MaxConnectionAge},
	}); err != nil {
		return err
	}
	return loadInts(env, []intSetting{
		{"SCOUT_PF_AUTHORITY_POLICY_QUEUE_CAPACITY", &cfg.PolicyQueueCapacity},
		{"SCOUT_PF_AUTHORITY_MAX_MESSAGE_BYTES", &cfg.MaxMessageBytes},
	})
}

// Validate rejects unsafe bounds and incomplete role-specific authority
// settings. It never mutates the receiver.
func (c *Config) Validate(role config.ProcessRole) error {
	if c == nil {
		return fmt.Errorf("port-forward runtime config is required")
	}
	if err := role.Validate(); err != nil {
		return err
	}
	if err := c.DataPlane.validate(); err != nil {
		return err
	}
	return c.Authority.validate(role)
}

func (d *DataPlaneConfig) validate() error {
	if err := validatePublicServerAddress(d.PublicServerAddress); err != nil {
		return err
	}
	if err := d.validateBounds(); err != nil {
		return err
	}
	if d.HandshakeTimeout <= 0 || d.PendingAttachTimeout <= 0 || d.CloseTimeout <= 0 || d.JoinTimeout <= 0 || d.TerminalNotifyTimeout <= 0 {
		return fmt.Errorf("port-forward handshake, pending, close, join, and terminal notification timeouts must be positive")
	}
	// While Send is blocked the dispatcher may wait up to CloseTimeout for room
	// in the control lane before it drops a connection error; only a Send
	// blocked longer than WriterStallTimeout ends the attachment, so the stall
	// bound has to be the longer one.
	if d.WriterStallTimeout <= d.CloseTimeout || d.WriterStallTimeout > 10*time.Minute {
		return fmt.Errorf("SCOUT_PF_WRITER_STALL_TIMEOUT must exceed SCOUT_PF_CLOSE_TIMEOUT and not exceed 10m")
	}
	return nil
}

func validatePublicServerAddress(value string) error {
	parsed, err := url.Parse(strings.TrimSpace(value))
	if err != nil || parsed.Host == "" || (parsed.Scheme != "grpc" && parsed.Scheme != "grpcs") {
		return fmt.Errorf("SCOUT_PF_PUBLIC_SERVER_ADDRESS must be a grpc:// or grpcs:// URL with host and port")
	}
	if parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return fmt.Errorf("SCOUT_PF_PUBLIC_SERVER_ADDRESS must not contain credentials, path, query, or fragment")
	}
	if _, _, err := net.SplitHostPort(parsed.Host); err != nil {
		return fmt.Errorf("SCOUT_PF_PUBLIC_SERVER_ADDRESS must include a valid host and port: %w", err)
	}
	return nil
}

func (d *DataPlaneConfig) validateBounds() error {
	if d.MaxFrameBytes < 1024 || d.MaxFrameBytes > 1024*1024 {
		return fmt.Errorf("SCOUT_PF_MAX_FRAME_BYTES must be between 1024 and 1048576")
	}
	// A full frame must always fit the window, or a connection could never send.
	if d.ConnectionWindowBytes < d.MaxFrameBytes || d.ConnectionWindowBytes > MaxConnectionWindowBytes {
		return fmt.Errorf("SCOUT_PF_CONNECTION_WINDOW_BYTES must be between SCOUT_PF_MAX_FRAME_BYTES and %d", MaxConnectionWindowBytes)
	}
	if d.WriterQueueCapacity <= 0 || d.WriterQueueCapacity > 4096 {
		return fmt.Errorf("SCOUT_PF_WRITER_QUEUE_CAPACITY must be between 1 and 4096")
	}
	if d.MaxConnectionsPerSession <= 0 || d.MaxConnectionsPerSession > 1024 {
		return fmt.Errorf("SCOUT_PF_MAX_CONNECTIONS_PER_SESSION must be between 1 and 1024")
	}
	if d.MaxRemoteSessions <= 0 || d.MaxRemoteSessions > 65536 {
		return fmt.Errorf("SCOUT_PF_MAX_REMOTE_SESSIONS must be between 1 and 65536")
	}
	if d.MaxSessionsPerOwner <= 0 || d.MaxSessionsPerOwner > d.MaxRemoteSessions {
		return fmt.Errorf("SCOUT_PF_MAX_SESSIONS_PER_OWNER must be positive and not exceed SCOUT_PF_MAX_REMOTE_SESSIONS")
	}
	return nil
}

func (a *AuthorityConfig) validate(role config.ProcessRole) error {
	if err := a.validateEndpointAndAudience(); err != nil {
		return err
	}
	if err := a.validateTimingAndBounds(); err != nil {
		return err
	}
	if err := a.validateServer(role); err != nil {
		return err
	}
	return a.validateClient(role)
}

func (a *AuthorityConfig) validateEndpointAndAudience() error {
	if err := config.ValidateHostPort("SCOUT_PF_AUTHORITY_LISTEN_ADDRESS", a.ListenAddress); err != nil {
		return err
	}
	if strings.TrimSpace(a.Audience) == "" {
		return fmt.Errorf("SCOUT_PF_AUTHORITY_AUDIENCE is required")
	}
	if strings.TrimSpace(a.Audience) != a.Audience || strings.Contains(a.Audience, ",") {
		return fmt.Errorf("SCOUT_PF_AUTHORITY_AUDIENCE must be one exact audience without surrounding whitespace or commas")
	}
	return nil
}

func (a *AuthorityConfig) validateTimingAndBounds() error {
	if a.TokenReviewTimeout <= 0 || a.RPCTimeout <= 0 || a.HeartbeatInterval <= 0 || a.FreshnessTimeout <= 0 || a.LeaseDuration <= 0 || a.TouchInterval <= 0 {
		return fmt.Errorf("port-forward authority timeouts and intervals must be positive")
	}
	if a.DisconnectGrace < 0 {
		return fmt.Errorf("SCOUT_PF_AUTHORITY_DISCONNECT_GRACE must not be negative")
	}
	// Below a minute the policy feed would resync more often than it is worth.
	if a.MaxConnectionAge != 0 && a.MaxConnectionAge < minMaxConnectionAge {
		return fmt.Errorf("SCOUT_PF_AUTHORITY_MAX_CONNECTION_AGE must be 0 (off) or at least %s", minMaxConnectionAge)
	}
	if a.FreshnessTimeout < 2*a.HeartbeatInterval {
		return fmt.Errorf("SCOUT_PF_AUTHORITY_FRESHNESS_TIMEOUT must be at least twice SCOUT_PF_AUTHORITY_HEARTBEAT_INTERVAL")
	}
	if a.LeaseDuration < 2*a.TouchInterval {
		return fmt.Errorf("SCOUT_PF_AUTHORITY_LEASE_DURATION must be at least twice SCOUT_PF_AUTHORITY_TOUCH_INTERVAL")
	}
	if a.PolicyQueueCapacity <= 0 || a.PolicyQueueCapacity > 4096 {
		return fmt.Errorf("SCOUT_PF_AUTHORITY_POLICY_QUEUE_CAPACITY must be between 1 and 4096")
	}
	if a.MaxMessageBytes < 64*1024 || a.MaxMessageBytes > 16*1024*1024 {
		return fmt.Errorf("SCOUT_PF_AUTHORITY_MAX_MESSAGE_BYTES must be between 65536 and 16777216")
	}
	return nil
}

func (a *AuthorityConfig) validateServer(role config.ProcessRole) error {
	if !a.Enabled {
		return nil
	}
	if role != config.ProcessRoleDefault {
		return fmt.Errorf("SCOUT_PF_AUTHORITY_ENABLED is valid only for the default process role")
	}
	if strings.TrimSpace(a.TLSCertFile) == "" || strings.TrimSpace(a.TLSKeyFile) == "" {
		return fmt.Errorf("authority TLS certificate and key files are required when SCOUT_PF_AUTHORITY_ENABLED=true")
	}
	if strings.TrimSpace(a.AllowedNamespace) == "" || strings.TrimSpace(a.AllowedServiceAccount) == "" {
		return fmt.Errorf("authority allowed namespace and ServiceAccount are required when SCOUT_PF_AUTHORITY_ENABLED=true")
	}
	if strings.TrimSpace(a.AllowedNamespace) != a.AllowedNamespace || strings.TrimSpace(a.AllowedServiceAccount) != a.AllowedServiceAccount {
		return fmt.Errorf("authority allowed namespace and ServiceAccount must not contain surrounding whitespace")
	}
	return nil
}

func (a *AuthorityConfig) validateClient(role config.ProcessRole) error {
	if role != Role {
		return nil
	}
	if a.Enabled {
		return fmt.Errorf("port-forward role cannot serve the authority listener")
	}
	if err := config.ValidateHostPort("SCOUT_PF_AUTHORITY_ADDRESS", a.Address); err != nil {
		return err
	}
	if strings.TrimSpace(a.CAFile) == "" || strings.TrimSpace(a.TLSServerName) == "" || strings.TrimSpace(a.TokenFile) == "" {
		return fmt.Errorf("port-forward role requires authority CA file, TLS server name, and projected token file")
	}
	return nil
}
