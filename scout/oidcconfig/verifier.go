// verifier.go is the strict check of the settings the active ID-token verifier
// needs, and of the introspection URL beside them: unlike Validate it never
// repairs a value, and its errors never echo a configured URL.
package oidcconfig

import (
	"fmt"
	"net/url"
	"strings"
)

// ValidateVerifier validates the settings required by the active OIDC
// ID-token verifier.
func (c *Config) ValidateVerifier() error {
	if c == nil {
		return fmt.Errorf("OIDC verifier config is required")
	}
	if err := validateURL("issuer", c.Issuer, true); err != nil {
		return err
	}
	if err := validateAudience(c.Audience); err != nil {
		return err
	}
	if err := validateURL("JWKS URL", c.JWKSURL, false); err != nil {
		return err
	}
	if err := validateURL("introspection URL", c.IntrospectionURL, false); err != nil {
		return err
	}
	if strings.TrimSpace(c.EmailClaim) == "" {
		return fmt.Errorf("OIDC email claim name is required")
	}
	if strings.TrimSpace(c.GroupsClaim) == "" {
		return fmt.Errorf("OIDC groups claim name is required")
	}
	if c.TokenCacheTTL <= 0 {
		return fmt.Errorf("OIDC token cache TTL must be positive")
	}
	if c.TokenCacheSize <= 0 {
		return fmt.Errorf("OIDC token cache size must be positive")
	}
	if c.HTTPTimeout <= 0 {
		return fmt.Errorf("OIDC HTTP timeout must be positive")
	}
	if c.MaxResponseBytes <= 0 {
		return fmt.Errorf("OIDC maximum response size must be positive")
	}
	if c.MaxTokenBytes <= 0 {
		return fmt.Errorf("OIDC maximum token size must be positive")
	}
	return nil
}

func validateURL(name, raw string, required bool) error {
	if raw == "" {
		if required {
			return fmt.Errorf("OIDC %s is required", name)
		}
		return nil
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Hostname() == "" || parsed.Opaque != "" ||
		(parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.User != nil ||
		parsed.RawQuery != "" || parsed.ForceQuery || strings.Contains(raw, "#") {
		return fmt.Errorf("OIDC %s must be an absolute HTTP(S) URL without credentials, query, or fragment", name)
	}
	return nil
}

func validateAudience(raw string) error {
	if strings.TrimSpace(raw) == "" {
		return fmt.Errorf("OIDC audience is required")
	}
	for _, audience := range strings.Split(raw, ",") {
		if strings.TrimSpace(audience) == "" {
			return fmt.Errorf("OIDC audience must not contain empty client IDs")
		}
	}
	return nil
}
