// Package oidcconfig holds the settings of the OIDC guard and its session
// registry: the verifier's
// issuer, audience, keys, claims, cache and bounds; the admin and viewer
// groups; introspection; the seat TTL; and the report-only perimeter flag.
// Load is lenient like the core's loader (a malformed value keeps the default) except
// for the verifier's bounds, which become an invalid zero that ValidateVerifier
// refuses; the extension's Prepare refuses invalid verifier settings, and none
// at all for the admin groups, where the guard runs, before it allocates
// anything.
//
// The impersonation group prefix is not here: it is impersonation's
// (impersonationconfig).
package oidcconfig

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/identity"
)

// Config is the OIDC guard's settings.
type Config struct {
	// Issuer is the exact expected OIDC issuer. Required when the verifier is
	// active. ENV: SCOUT_OIDC_ISSUER
	Issuer string
	// Audience is a comma-separated allow-list of accepted OIDC client IDs.
	// Required when the verifier is active. ENV: SCOUT_OIDC_AUDIENCE
	Audience string
	// JWKSURL overrides OIDC discovery for signing-key retrieval when
	// non-empty. ENV: SCOUT_OIDC_JWKS_URL
	JWKSURL string
	// EmailClaim names the verified claim used as the user identity.
	// ENV: SCOUT_OIDC_EMAIL_CLAIM
	EmailClaim string
	// GroupsClaim names the verified claim containing the user's groups.
	// ENV: SCOUT_OIDC_GROUPS_CLAIM
	GroupsClaim string
	// TokenCacheTTL limits how long a verified identity may remain cached.
	// ENV: SCOUT_OIDC_TOKEN_CACHE_TTL
	TokenCacheTTL time.Duration
	// TokenCacheSize is the maximum number of verified identities cached.
	// ENV: SCOUT_OIDC_TOKEN_CACHE_SIZE
	TokenCacheSize int
	// HTTPTimeout bounds discovery and JWKS HTTP operations.
	// ENV: SCOUT_OIDC_HTTP_TIMEOUT
	HTTPTimeout time.Duration
	// MaxResponseBytes bounds decompressed discovery and JWKS response bodies.
	// ENV: SCOUT_OIDC_MAX_RESPONSE_BYTES
	MaxResponseBytes int
	// MaxTokenBytes bounds an encoded ID token before parsing and caching.
	// ENV: SCOUT_OIDC_MAX_TOKEN_BYTES
	MaxTokenBytes int

	// AdminGroups is the list of group names that grant admin privileges. No
	// default: a guessed name would make whoever holds it in the identity
	// provider an admin (RequireAdminGroups).
	// ENV: SCOUT_ADMIN_GROUPS (comma-separated)
	AdminGroups []string
	// adminGroupsSet is AdminGroups as a set for O(1) admin lookups; rebuilt
	// by Default and Validate.
	adminGroupsSet map[string]bool
	// ViewerGroups are the groups the default cluster bindings give read-only
	// access (`view`). Scout grants them nothing itself: the list only travels
	// in the agent install parameters. Default: ["viewers"].
	// ENV: SCOUT_VIEWER_GROUPS (comma-separated; set but empty = none)
	ViewerGroups []string

	// IntrospectionURL is the RFC 7662 token introspection endpoint. Empty =
	// introspection disabled. ENV: SCOUT_INTROSPECTION_URL
	IntrospectionURL string
	// IntrospectionTimeout is the HTTP timeout for a single introspection
	// request. ENV: SCOUT_INTROSPECTION_TIMEOUT
	IntrospectionTimeout time.Duration
	// AccessTokenHeader is the header carrying the OAuth2 access token (set by
	// oauth2-proxy via ext_authz --set-xauthrequest=true).
	// ENV: SCOUT_OIDC_ACCESS_TOKEN_HEADER
	AccessTokenHeader string

	// SessionTTL is the inactivity timeout before a user's seat is freed.
	// ENV: SCOUT_SESSION_TTL
	SessionTTL time.Duration

	// Enabled reports whether an OIDC perimeter (oauth2-proxy) fronts this
	// Scout. REPORT-ONLY: surfaced verbatim in the
	// diagnostics `oidc` field. It MUST NOT gate any enforcement path: the
	// guard is required where app.AuthenticationRequired says.
	// ENV: SCOUT_OIDC_ENABLED (default false)
	Enabled bool
}

const defaultAccessTokenHeader = "x-auth-request-access-token"

// Default returns the default settings: with them nobody is an admin.
func Default() *Config {
	return &Config{
		EmailClaim:           "email",
		GroupsClaim:          "groups",
		TokenCacheTTL:        2 * time.Minute,
		TokenCacheSize:       10000,
		HTTPTimeout:          5 * time.Second,
		MaxResponseBytes:     1048576,
		MaxTokenBytes:        65536,
		ViewerGroups:         []string{"viewers"},
		IntrospectionTimeout: 5 * time.Second,
		AccessTokenHeader:    defaultAccessTokenHeader,
		SessionTTL:           5 * time.Minute,
	}
}

// ForAdminGroups is Default with groups as the admin groups — for a caller
// that only decides who is an admin.
func ForAdminGroups(groups ...string) *Config {
	c := Default()
	c.AdminGroups = groups
	c.Validate()
	return c
}

// Load reads the settings from env and clamps them (Validate).
func Load(env config.EnvSource) *Config {
	c := Default()
	read := reader{env}
	c.Issuer = read.text("SCOUT_OIDC_ISSUER", c.Issuer)
	c.Audience = read.text("SCOUT_OIDC_AUDIENCE", c.Audience)
	c.JWKSURL = read.text("SCOUT_OIDC_JWKS_URL", c.JWKSURL)
	c.EmailClaim = read.text("SCOUT_OIDC_EMAIL_CLAIM", c.EmailClaim)
	c.GroupsClaim = read.text("SCOUT_OIDC_GROUPS_CLAIM", c.GroupsClaim)
	c.TokenCacheTTL = read.verifierDuration("SCOUT_OIDC_TOKEN_CACHE_TTL", c.TokenCacheTTL)
	c.TokenCacheSize = read.verifierInt("SCOUT_OIDC_TOKEN_CACHE_SIZE", c.TokenCacheSize)
	c.HTTPTimeout = read.verifierDuration("SCOUT_OIDC_HTTP_TIMEOUT", c.HTTPTimeout)
	c.MaxResponseBytes = read.verifierInt("SCOUT_OIDC_MAX_RESPONSE_BYTES", c.MaxResponseBytes)
	c.MaxTokenBytes = read.verifierInt("SCOUT_OIDC_MAX_TOKEN_BYTES", c.MaxTokenBytes)

	c.AdminGroups = splitGroups(read.text("SCOUT_ADMIN_GROUPS", ""))
	// Set-but-empty means "no viewer groups", so it is looked up.
	if v, ok := env("SCOUT_VIEWER_GROUPS"); ok {
		c.ViewerGroups = splitGroups(v)
	}

	c.IntrospectionURL = read.text("SCOUT_INTROSPECTION_URL", c.IntrospectionURL)
	c.IntrospectionTimeout = read.duration("SCOUT_INTROSPECTION_TIMEOUT", c.IntrospectionTimeout)
	c.AccessTokenHeader = read.text("SCOUT_OIDC_ACCESS_TOKEN_HEADER", c.AccessTokenHeader)

	c.SessionTTL = read.duration("SCOUT_SESSION_TTL", c.SessionTTL)

	// Report-only: loaded unconditionally, not touched by Validate.
	c.Enabled = read.boolean("SCOUT_OIDC_ENABLED", false)

	c.Validate()
	return c
}

// Validate clamps the settings to safe values; the verifier's own bounds are
// left alone (ValidateVerifier refuses them instead).
func (c *Config) Validate() {
	if c.IntrospectionTimeout < time.Second {
		c.IntrospectionTimeout = time.Second
	}
	if c.AccessTokenHeader == "" {
		c.AccessTokenHeader = defaultAccessTokenHeader
	}
	// Seats: floor against overly aggressive cleanup, cap against stale seats.
	c.SessionTTL = min(max(c.SessionTTL, time.Minute), 30*time.Minute)
	c.buildAdminGroupsSet()
}

// RequireAdminGroups refuses settings that name no admin group: such a hub
// would run with nobody to manage it.
func (c *Config) RequireAdminGroups() error {
	if len(c.AdminGroups) == 0 {
		return errors.New("SCOUT_ADMIN_GROUPS names no group: list the identity provider's groups of VorPilot administrators, separated by commas")
	}
	return nil
}

// IsAdmin reports whether the caller in ctx belongs to an admin group; false
// for a nil config, a caller without groups, or no match.
func (c *Config) IsAdmin(ctx context.Context) bool {
	return c.IsAdminGroups(identity.GroupsFromContext(ctx))
}

// IsAdminGroups reports whether groups hold an admin group; false for a nil
// config.
func (c *Config) IsAdminGroups(groups []string) bool {
	if c == nil {
		return false
	}
	for _, g := range groups {
		if c.adminGroupsSet[g] {
			return true
		}
	}
	return false
}

func (c *Config) buildAdminGroupsSet() {
	c.adminGroupsSet = make(map[string]bool, len(c.AdminGroups))
	for _, g := range c.AdminGroups {
		c.adminGroupsSet[g] = true
	}
}

// splitGroups parses a comma-separated group list, dropping blank entries.
// Always returns a non-nil slice.
func splitGroups(value string) []string {
	groups := []string{}
	for _, part := range strings.Split(value, ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			groups = append(groups, trimmed)
		}
	}
	return groups
}

// reader reads the environment the way the core's loaders did: an empty value
// is unset, a malformed one keeps the default — except the verifier's bounds.
type reader struct{ env config.EnvSource }

func (r reader) value(key string) string {
	v, _ := r.env(key)
	return v
}

func (r reader) text(key, defaultValue string) string {
	if v := r.value(key); v != "" {
		return v
	}
	return defaultValue
}

func (r reader) duration(key string, defaultValue time.Duration) time.Duration {
	if d, err := time.ParseDuration(r.value(key)); err == nil {
		return d
	}
	return defaultValue
}

func (r reader) boolean(key string, defaultValue bool) bool {
	if b, err := strconv.ParseBool(r.value(key)); err == nil {
		return b
	}
	return defaultValue
}

// verifierDuration and verifierInt keep the unset default but turn a
// malformed value into an invalid zero, so the strict ValidateVerifier refuses
// it instead of the loader silently repairing it.
func (r reader) verifierDuration(key string, defaultValue time.Duration) time.Duration {
	v := r.value(key)
	if v == "" {
		return defaultValue
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0
	}
	return d
}

func (r reader) verifierInt(key string, defaultValue int) int {
	v := r.value(key)
	if v == "" {
		return defaultValue
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0
	}
	return n
}
