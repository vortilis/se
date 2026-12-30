// Package kubeaccessconfig is kubectl access through the hub's settings
// (SCOUT_KUBE_ACCESS_*): the hub side that issues and manages the personal
// access tokens, and the kube-proxy process that proxies the Kubernetes API of
// agent and direct clusters under the caller's impersonated identity. The main
// Scout and scout-pf load it in Prepare and the kube-proxy process when it
// starts, from the process environment, so a malformed SCOUT_KUBE_ACCESS_* stops
// these processes and nothing else.
//
// Validate checks every bound wherever kubectl access can run: a standalone
// Scout of VorPilot Server. ValidateProxy refuses the kube-proxy process where
// it would serve the Kubernetes API without impersonation (Server CE, embedded
// Scout) or with kubectl access off, so a misconfigured Helm value fails at
// start instead of serving the API with the ServiceAccount's own permissions.
package kubeaccessconfig

import (
	"errors"
	"fmt"
	"time"

	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/enterprise/catalogconfig"
)

const (
	// The header timeout bounds a slow client before the request is known;
	// the body and the response are unbounded (watch, exec, logs -f).
	minReadHeaderTimeout = time.Second
	maxReadHeaderTimeout = time.Minute
	// A token is renewed through the UI; an ID token older than this cannot
	// issue or renew one. It must stay above oauth2-proxy's cookie refresh,
	// which re-issues the ID token the UI forwards (1m by default).
	minIDTokenMaxAge = 2 * time.Minute
	maxIDTokenMaxAge = 24 * time.Hour
)

// Config parameterizes kubectl access through the hub.
type Config struct {
	// Enabled turns kubectl access on for this deployment: the hub serves
	// KubeAccessService and the kube-proxy process may start.
	// ENV: SCOUT_KUBE_ACCESS_ENABLED (default false).
	Enabled bool `json:"enabled"`
	// ListenAddress is the plain HTTP listener of the kube-proxy process; TLS
	// ends at the edge and the listener is reachable only from the internal
	// Envoy (NetworkPolicy). ENV: SCOUT_KUBE_ACCESS_LISTEN_ADDRESS
	// (default 0.0.0.0:8080).
	ListenAddress string `json:"listen_address"`
	// ReadHeaderTimeout bounds reading one request's headers.
	// ENV: SCOUT_KUBE_ACCESS_READ_HEADER_TIMEOUT (default 10s, 1s..1m).
	ReadHeaderTimeout time.Duration `json:"read_header_timeout"`
	// MaxRequestsPerUser bounds one user's concurrent requests on one replica.
	// ENV: SCOUT_KUBE_ACCESS_MAX_REQUESTS_PER_USER (default 256, 1..1024).
	MaxRequestsPerUser int `json:"max_requests_per_user"`
	// MaxStreamsPerUser bounds one user's long-lived streams (watch, logs -f,
	// exec, attach, port-forward) on one replica; a stream also holds one
	// request slot. Sized for GUI clients (Lens, Headlamp, k9s), which keep tens
	// of watches per open cluster. ENV: SCOUT_KUBE_ACCESS_MAX_STREAMS_PER_USER
	// (default 128, 1..MaxRequestsPerUser).
	MaxStreamsPerUser int `json:"max_streams_per_user"`
	// MaxStreams bounds the long-lived streams of one replica, all users
	// together; a stream costs about 125 KiB (measured on a watch).
	// ENV: SCOUT_KUBE_ACCESS_MAX_STREAMS (default 2048, 1..65536).
	MaxStreams int `json:"max_streams"`
	// TransportCacheSize bounds the cached cluster transports of one replica.
	// ENV: SCOUT_KUBE_ACCESS_TRANSPORT_CACHE_SIZE (default 256, 1..4096).
	TransportCacheSize int `json:"transport_cache_size"`
	// TrustedProxyHops is how many proxies of our own edge stand in front, each
	// adding the address it was called from to X-Forwarded-For: the entry this
	// far from the right end is the client address shown in the token list (1:
	// the last one). ENV: SCOUT_KUBE_ACCESS_TRUSTED_HOPS (default 1, 1..4).
	TrustedProxyHops int `json:"trusted_proxy_hops"`
	// LastUsedWriteInterval is the least time between two writes of a token's
	// last use: "Last used" in Settings lags kubectl by at most this much, and
	// an active token costs one status write per interval.
	// The hub counts kubectl's seat by these writes, so it keeps the seat for the
	// session window plus this long: the hub and the kube-proxy must have the
	// same value, and a long one holds seats for as long.
	// ENV: SCOUT_KUBE_ACCESS_LAST_USED_WRITE_INTERVAL (default 5m,
	// 1m..24h).
	LastUsedWriteInterval time.Duration `json:"last_used_write_interval"`
	// MissLookupQPS bounds the API reads made for a token or grant the local
	// cache does not hold yet (just issued); unknown ids beyond it are refused
	// without a read. ENV: SCOUT_KUBE_ACCESS_MISS_LOOKUP_QPS (default 5,
	// 1..100).
	MissLookupQPS int `json:"miss_lookup_qps"`
	// MaxTokensPerUser bounds the live tokens of one user.
	// ENV: SCOUT_KUBE_ACCESS_MAX_TOKENS_PER_USER (default 10, 1..100).
	MaxTokensPerUser int `json:"max_tokens_per_user"`
	// IDTokenMaxAge is the oldest ID token that may issue a token or renew a
	// lease. ENV: SCOUT_KUBE_ACCESS_ID_TOKEN_MAX_AGE (default 10m, 2m..24h).
	IDTokenMaxAge time.Duration `json:"id_token_max_age"`
	// GCInterval is how often the hub leader removes expired tokens and empty
	// grants. ENV: SCOUT_KUBE_ACCESS_GC_INTERVAL (default 10m, 1m..24h).
	GCInterval time.Duration `json:"gc_interval"`
	// EmptyGrantGrace is how long a grant without tokens is kept before GC
	// removes it; it covers a token a previous leader was issuing at a leader
	// change, whose grant this leader's GC would otherwise judge empty.
	// ENV: SCOUT_KUBE_ACCESS_EMPTY_GRANT_GRACE (default 15m, 1m..24h).
	EmptyGrantGrace time.Duration `json:"empty_grant_grace"`
	// DiagnosticLogInterval is the least time between two log lines of the same
	// kind: a refusal of one token (or one client without a token) for one
	// reason in the kube-proxy, a lease the UI could not renew for one user on
	// the hub. The ones in between are only counted.
	// ENV: SCOUT_KUBE_ACCESS_DIAGNOSTIC_LOG_INTERVAL (default 10m, 1m..24h).
	DiagnosticLogInterval time.Duration `json:"diagnostic_log_interval"`
	// CAFile is a PEM bundle the hub hands out in kubeconfigs when its edge
	// certificate is not publicly trusted; empty for a public certificate.
	// ENV: SCOUT_KUBE_ACCESS_CA_FILE.
	CAFile string `json:"ca_file"`
}

// Default returns the safe defaults: kubectl access off.
func Default() *Config {
	return &Config{
		ListenAddress:         "0.0.0.0:8080",
		ReadHeaderTimeout:     10 * time.Second,
		MaxRequestsPerUser:    256,
		MaxStreamsPerUser:     128,
		MaxStreams:            2048,
		TransportCacheSize:    256,
		TrustedProxyHops:      1,
		LastUsedWriteInterval: 5 * time.Minute,
		MissLookupQPS:         5,
		MaxTokensPerUser:      10,
		IDTokenMaxAge:         10 * time.Minute,
		GCInterval:            10 * time.Minute,
		EmptyGrantGrace:       15 * time.Minute,
		DiagnosticLogInterval: 10 * time.Minute,
	}
}

// Load strictly reads SCOUT_KUBE_ACCESS_* over the defaults: a malformed value
// is an error rather than a silent default. It does not validate.
func Load(env config.EnvSource) (*Config, error) {
	cfg := Default()
	enabled, err := env.Bool("SCOUT_KUBE_ACCESS_ENABLED", cfg.Enabled)
	if err != nil {
		return nil, err
	}
	cfg.Enabled = enabled
	cfg.ListenAddress = env.String("SCOUT_KUBE_ACCESS_LISTEN_ADDRESS", cfg.ListenAddress)
	cfg.CAFile = env.String("SCOUT_KUBE_ACCESS_CA_FILE", cfg.CAFile)
	durations := []struct {
		key    string
		target *time.Duration
	}{
		{"SCOUT_KUBE_ACCESS_READ_HEADER_TIMEOUT", &cfg.ReadHeaderTimeout},
		{"SCOUT_KUBE_ACCESS_LAST_USED_WRITE_INTERVAL", &cfg.LastUsedWriteInterval},
		{"SCOUT_KUBE_ACCESS_ID_TOKEN_MAX_AGE", &cfg.IDTokenMaxAge},
		{"SCOUT_KUBE_ACCESS_GC_INTERVAL", &cfg.GCInterval},
		{"SCOUT_KUBE_ACCESS_EMPTY_GRANT_GRACE", &cfg.EmptyGrantGrace},
		{"SCOUT_KUBE_ACCESS_DIAGNOSTIC_LOG_INTERVAL", &cfg.DiagnosticLogInterval},
	}
	for _, d := range durations {
		if *d.target, err = env.Duration(d.key, *d.target); err != nil {
			return nil, err
		}
	}
	ints := []struct {
		key    string
		target *int
	}{
		{"SCOUT_KUBE_ACCESS_MAX_REQUESTS_PER_USER", &cfg.MaxRequestsPerUser},
		{"SCOUT_KUBE_ACCESS_MAX_STREAMS_PER_USER", &cfg.MaxStreamsPerUser},
		{"SCOUT_KUBE_ACCESS_MAX_STREAMS", &cfg.MaxStreams},
		{"SCOUT_KUBE_ACCESS_TRANSPORT_CACHE_SIZE", &cfg.TransportCacheSize},
		{"SCOUT_KUBE_ACCESS_TRUSTED_HOPS", &cfg.TrustedProxyHops},
		{"SCOUT_KUBE_ACCESS_MISS_LOOKUP_QPS", &cfg.MissLookupQPS},
		{"SCOUT_KUBE_ACCESS_MAX_TOKENS_PER_USER", &cfg.MaxTokensPerUser},
	}
	for _, i := range ints {
		if *i.target, err = env.Int(i.key, *i.target); err != nil {
			return nil, err
		}
	}
	return cfg, nil
}

// Applies reports whether kubectl access may run in the process of core, so
// the settings must be valid there: a standalone Scout of VorPilot Server — the
// same processes that run the catalog and the visibility policy.
func Applies(core *config.Config) bool {
	return catalogconfig.Applies(core)
}

// Validate checks every bound; nil is rejected.
func (c *Config) Validate() error {
	if c == nil {
		return errors.New("kube access config is required")
	}
	if err := config.ValidateHostPort("SCOUT_KUBE_ACCESS_LISTEN_ADDRESS", c.ListenAddress); err != nil {
		return err
	}
	ints := []struct {
		key           string
		value, lo, hi int
	}{
		{"SCOUT_KUBE_ACCESS_MAX_REQUESTS_PER_USER", c.MaxRequestsPerUser, 1, 1024},
		// A stream also holds a request slot, so it cannot exceed them.
		{"SCOUT_KUBE_ACCESS_MAX_STREAMS_PER_USER", c.MaxStreamsPerUser, 1, c.MaxRequestsPerUser},
		{"SCOUT_KUBE_ACCESS_MAX_STREAMS", c.MaxStreams, 1, 65536},
		{"SCOUT_KUBE_ACCESS_TRANSPORT_CACHE_SIZE", c.TransportCacheSize, 1, 4096},
		{"SCOUT_KUBE_ACCESS_TRUSTED_HOPS", c.TrustedProxyHops, 1, 4},
		{"SCOUT_KUBE_ACCESS_MISS_LOOKUP_QPS", c.MissLookupQPS, 1, 100},
		{"SCOUT_KUBE_ACCESS_MAX_TOKENS_PER_USER", c.MaxTokensPerUser, 1, 100},
	}
	for _, b := range ints {
		if b.value < b.lo || b.value > b.hi {
			return fmt.Errorf("%s must be between %d and %d, got %d", b.key, b.lo, b.hi, b.value)
		}
	}
	durations := []struct {
		key           string
		value, lo, hi time.Duration
	}{
		{"SCOUT_KUBE_ACCESS_READ_HEADER_TIMEOUT", c.ReadHeaderTimeout, minReadHeaderTimeout, maxReadHeaderTimeout},
		{"SCOUT_KUBE_ACCESS_LAST_USED_WRITE_INTERVAL", c.LastUsedWriteInterval, time.Minute, 24 * time.Hour},
		{"SCOUT_KUBE_ACCESS_ID_TOKEN_MAX_AGE", c.IDTokenMaxAge, minIDTokenMaxAge, maxIDTokenMaxAge},
		{"SCOUT_KUBE_ACCESS_GC_INTERVAL", c.GCInterval, time.Minute, 24 * time.Hour},
		{"SCOUT_KUBE_ACCESS_EMPTY_GRANT_GRACE", c.EmptyGrantGrace, time.Minute, 24 * time.Hour},
		{"SCOUT_KUBE_ACCESS_DIAGNOSTIC_LOG_INTERVAL", c.DiagnosticLogInterval, time.Minute, 24 * time.Hour},
	}
	for _, b := range durations {
		if b.value < b.lo || b.value > b.hi {
			return fmt.Errorf("%s must be between %s and %s, got %s", b.key, b.lo, b.hi, b.value)
		}
	}
	return nil
}

// ValidateProxy refuses the kube-proxy process where it would serve the
// Kubernetes API without impersonation: the Scout of VorPilot Server CE never
// impersonates, and embedded Scout has no edge in front of it. Kubectl
// access must be enabled for the process to start at all; then every bound is
// checked.
func (c *Config) ValidateProxy(core *config.Config) error {
	if core == nil {
		return errors.New("the kube-proxy process needs its Scout configuration")
	}
	if core.Embedded {
		return errors.New("the kube-proxy process is not available in embedded Scout")
	}
	if !core.LicensingRequired {
		return errors.New("the kube-proxy process is a part of VorPilot Server (SCOUT_LICENSING_REQUIRED=true): VorPilot Server CE has no kubectl access")
	}
	if c == nil || !c.Enabled {
		return errors.New("the kube-proxy process requires SCOUT_KUBE_ACCESS_ENABLED=true")
	}
	return c.Validate()
}
