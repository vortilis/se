// introspect.go implements RFC 7662 OAuth 2.0 Token Introspection.
// Stateless HTTP client: POST token to introspection endpoint, check active field.
// Asked on GetSession (SessionRegistry.CheckAndCancel), about once a minute per
// open browser, to notice a revoked token.
package oidc

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// IntrospectionResult contains the relevant fields from RFC 7662 response.
type IntrospectionResult struct {
	Active bool `json:"active"` // The only field we check (RFC 7662 Section 2.2)
}

// IntrospectionClient performs OAuth2 token introspection (RFC 7662).
type IntrospectionClient struct {
	httpClient *http.Client
	url        string
	log        *logpkg.Logger
}

// NewIntrospectionClient creates a client for the given introspection endpoint.
// Returns nil if url is empty (introspection disabled).
func NewIntrospectionClient(endpointURL string, timeout time.Duration, log *logpkg.Logger) *IntrospectionClient {
	if endpointURL == "" {
		return nil
	}
	return &IntrospectionClient{
		httpClient: &http.Client{Timeout: timeout},
		url:        endpointURL,
		log:        log,
	}
}

// Introspect checks if the given access token is still active.
// Returns (result, error). On HTTP/parse error, returns error (caller decides policy).
// Request: POST with application/x-www-form-urlencoded body: token=<token>
// Response: JSON with at least {"active": bool} per RFC 7662.
func (c *IntrospectionClient) Introspect(ctx context.Context, token string) (*IntrospectionResult, error) {
	// Build form-encoded body using url.Values for proper encoding
	form := url.Values{}
	form.Set("token", token)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("introspection request: %w", err)
	}
	defer func() {
		_ = resp.Body.Close() // Response-body close errors do not change the introspection result.
	}()

	// Check HTTP status before JSON parse
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("introspection endpoint returned HTTP %d", resp.StatusCode)
	}

	var result IntrospectionResult
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("parse introspection response: %w", err)
	}

	return &result, nil
}
