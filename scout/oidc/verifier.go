// verifier.go validates OIDC ID tokens and caches only verified identity claims.
package oidc

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	coreosoidc "github.com/coreos/go-oidc/v3/oidc"
	lru "github.com/hashicorp/golang-lru/v2"

	"vortilis.com/vorpilot/internal/enterprise/oidcconfig"
)

var (
	errInvalidIDToken = errors.New("OIDC ID token is invalid")
	// errKeysUnavailable: the token could not be checked at all. Another sign-in
	// does not help, the same one passes once the provider answers.
	errKeysUnavailable = fmt.Errorf("%w: the signing keys of the identity provider cannot be read", errInvalidIDToken)
)

// unusableTokenError refuses a token whose signature and validity are right and
// whose claims are not what the hub needs: another sign-in brings the same claims,
// only the provider's or the hub's configuration helps. reason names the claim,
// never its value.
type unusableTokenError struct{ reason string }

func (e *unusableTokenError) Error() string { return "OIDC ID token cannot be used: " + e.reason }
func (e *unusableTokenError) Unwrap() error { return errInvalidIDToken }

func unusable(format string, args ...any) error {
	return &unusableTokenError{reason: fmt.Sprintf(format, args...)}
}

// keyFetchFailure begins the library's error of a verification that could not
// read the keys; it keeps no error value to test for.
const keyFetchFailure = "failed to verify signature: fetching keys"

var supportedSigningAlgorithms = []string{
	coreosoidc.RS256, coreosoidc.RS384, coreosoidc.RS512,
	coreosoidc.PS256, coreosoidc.PS384, coreosoidc.PS512,
	coreosoidc.ES256, coreosoidc.ES384, coreosoidc.ES512,
	coreosoidc.EdDSA,
}

// Claims is the verified identity propagated to protected RPC handlers.
type Claims struct {
	Email     string
	Groups    []string
	ExpiresAt time.Time
	// IssuedAt is the token's iat. oauth2-proxy re-issues the ID token on each
	// cookie refresh, so iat tells how fresh the groups are; auth_time would
	// not (it stays at the original sign-in). Zero when the token has no iat.
	IssuedAt time.Time
}

type cachedClaims struct {
	claims   Claims
	deadline time.Time
}

type verifierConfig struct {
	issuer       string
	audiences    map[string]struct{}
	emailClaim   string
	groupsClaim  string
	cacheTTL     time.Duration
	maxTokenSize int
}

// Verifier validates OIDC ID tokens and owns its HTTP and identity-cache resources.
type Verifier struct {
	config    verifierConfig
	verifier  *coreosoidc.IDTokenVerifier
	cache     *lru.Cache[[sha256.Size]byte, cachedClaims]
	transport *verifierTransport

	closeOnce sync.Once
	stateMu   sync.Mutex
	closed    bool
	verifyWG  sync.WaitGroup
	now       func() time.Time
}

// NewVerifier constructs one shared verifier. Discovery is eager when no explicit
// JWKS URL is configured; signing keys remain lazy and rotate on unknown key IDs.
func NewVerifier(ctx context.Context, cfg *oidcconfig.Config) (*Verifier, error) {
	if err := cfg.ValidateVerifier(); err != nil {
		return nil, err
	}

	cache, err := lru.New[[sha256.Size]byte, cachedClaims](cfg.TokenCacheSize)
	if err != nil {
		return nil, fmt.Errorf("initialize OIDC verifier cache: %w", err)
	}
	transport, err := newVerifierTransport(cfg.HTTPTimeout, cfg.MaxResponseBytes)
	if err != nil {
		return nil, err
	}
	client := &http.Client{Transport: transport, Timeout: cfg.HTTPTimeout}
	v := &Verifier{
		config:    snapshotVerifierConfig(cfg),
		cache:     cache,
		transport: transport,
		now:       time.Now,
	}

	remoteCtx := coreosoidc.ClientContext(context.Background(), client)
	verifierConfig := &coreosoidc.Config{
		SkipClientIDCheck:    true,
		SupportedSigningAlgs: append([]string(nil), supportedSigningAlgorithms...),
		Now:                  func() time.Time { return v.now() },
	}
	if cfg.JWKSURL != "" {
		keySet := coreosoidc.NewRemoteKeySet(remoteCtx, cfg.JWKSURL)
		v.verifier = coreosoidc.NewVerifier(cfg.Issuer, keySet, verifierConfig)
		return v, nil
	}

	discoveryCtx := coreosoidc.ClientContext(ctx, client)
	provider, err := coreosoidc.NewProvider(discoveryCtx, cfg.Issuer)
	if err != nil {
		transport.Close()
		return nil, errors.New("OIDC provider discovery failed")
	}
	v.verifier = provider.VerifierContext(remoteCtx, verifierConfig)
	return v, nil
}

func snapshotVerifierConfig(cfg *oidcconfig.Config) verifierConfig {
	audiences := make(map[string]struct{})
	for _, audience := range strings.Split(cfg.Audience, ",") {
		audiences[strings.TrimSpace(audience)] = struct{}{}
	}
	return verifierConfig{
		issuer:       cfg.Issuer,
		audiences:    audiences,
		emailClaim:   cfg.EmailClaim,
		groupsClaim:  cfg.GroupsClaim,
		cacheTTL:     cfg.TokenCacheTTL,
		maxTokenSize: cfg.MaxTokenBytes,
	}
}

// Verify validates a compact signed ID token and returns only verified claims.
func (v *Verifier) Verify(ctx context.Context, rawIDToken string) (Claims, error) {
	if v == nil || !v.beginVerify() {
		return Claims{}, errInvalidIDToken
	}
	defer v.verifyWG.Done()
	if !isCompactJWS(rawIDToken, v.config.maxTokenSize) {
		return Claims{}, errInvalidIDToken
	}

	credentialKey := sha256.Sum256([]byte(rawIDToken))
	now := v.now()
	if cached, ok := v.cache.Get(credentialKey); ok {
		if now.Before(cached.deadline) {
			return copyClaims(cached.claims), nil
		}
		v.cache.Remove(credentialKey)
	}

	token, err := v.verifier.Verify(ctx, rawIDToken)
	verifiedAt := v.now()
	if err != nil && strings.HasPrefix(err.Error(), keyFetchFailure) {
		return Claims{}, errKeysUnavailable
	}
	if err != nil || token.Issuer != v.config.issuer || !verifiedAt.Before(token.Expiry) {
		return Claims{}, errInvalidIDToken
	}
	if !hasAllowedAudience(token.Audience, v.config.audiences) {
		return Claims{}, unusable("it was issued for another client, not for this hub")
	}

	claims, err := v.extractClaims(token, token.Expiry)
	if err != nil {
		return Claims{}, err
	}
	deadline := verifiedAt.Add(v.config.cacheTTL)
	if token.Expiry.Before(deadline) {
		deadline = token.Expiry
	}
	v.cache.Add(credentialKey, cachedClaims{claims: copyClaims(claims), deadline: deadline})
	return copyClaims(claims), nil
}

func (v *Verifier) extractClaims(token *coreosoidc.IDToken, expiresAt time.Time) (Claims, error) {
	rawClaims := make(map[string]json.RawMessage)
	if err := token.Claims(&rawClaims); err != nil {
		return Claims{}, errInvalidIDToken
	}

	email, err := requiredStringClaim(rawClaims, v.config.emailClaim, true)
	if err != nil {
		return Claims{}, unusable("the claim %q with the user's name is missing or is not text", v.config.emailClaim)
	}
	if v.config.emailClaim == "email" {
		if err := validateEmailVerified(rawClaims); err != nil {
			return Claims{}, unusable("the identity provider says that the email address is not verified")
		}
	}
	groups, err := optionalStringArrayClaim(rawClaims, v.config.groupsClaim)
	if err != nil {
		return Claims{}, unusable("the claim %q is not a list of group names", v.config.groupsClaim)
	}
	if rawAZP, present := rawClaims["azp"]; present {
		azp, claimErr := decodeStringClaim(rawAZP)
		if _, allowed := v.config.audiences[azp]; claimErr != nil || !allowed {
			return Claims{}, unusable("it was issued to another client, not to this hub")
		}
	}
	return Claims{Email: strings.ToLower(email), Groups: groups, ExpiresAt: expiresAt, IssuedAt: token.IssuedAt}, nil
}

func requiredStringClaim(claims map[string]json.RawMessage, name string, rejectWhitespace bool) (string, error) {
	raw, present := claims[name]
	if !present {
		return "", errInvalidIDToken
	}
	value, err := decodeStringClaim(raw)
	if err != nil || value == "" || (rejectWhitespace && strings.TrimSpace(value) == "") {
		return "", errInvalidIDToken
	}
	return value, nil
}

func decodeStringClaim(raw json.RawMessage) (string, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return "", errInvalidIDToken
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return "", err
	}
	return value, nil
}

func optionalStringArrayClaim(claims map[string]json.RawMessage, name string) ([]string, error) {
	raw, present := claims[name]
	if !present {
		return nil, nil
	}
	if len(raw) == 0 || string(raw) == "null" {
		return nil, errInvalidIDToken
	}
	var elements []json.RawMessage
	if err := json.Unmarshal(raw, &elements); err != nil || elements == nil {
		return nil, errInvalidIDToken
	}
	groups := make([]string, 0, len(elements))
	for _, element := range elements {
		group, err := decodeStringClaim(element)
		if err != nil {
			return nil, errInvalidIDToken
		}
		// An empty name is no group: kept, it would impersonate the bare prefix
		// ("vorpilot:") and hash like the empty set, sharing the informer of
		// users without groups. Other names stay verbatim.
		if group == "" {
			continue
		}
		groups = append(groups, group)
	}
	return groups, nil
}

func validateEmailVerified(claims map[string]json.RawMessage) error {
	raw, present := claims["email_verified"]
	if !present {
		return nil
	}
	if len(raw) == 0 || string(raw) == "null" {
		return errInvalidIDToken
	}
	var verified bool
	if err := json.Unmarshal(raw, &verified); err != nil || !verified {
		return errInvalidIDToken
	}
	return nil
}

func hasAllowedAudience(tokenAudiences []string, allowed map[string]struct{}) bool {
	for _, audience := range tokenAudiences {
		if _, ok := allowed[audience]; ok {
			return true
		}
	}
	return false
}

func isCompactJWS(raw string, maxSize int) bool {
	if raw == "" || len(raw) > maxSize || strings.Count(raw, ".") != 2 ||
		strings.ContainsAny(raw, " \t\r\n,") {
		return false
	}
	parts := strings.Split(raw, ".")
	return len(parts) == 3 && parts[0] != "" && parts[1] != "" && parts[2] != ""
}

func copyClaims(claims Claims) Claims {
	claims.Groups = append([]string(nil), claims.Groups...)
	return claims
}

// Close cancels owned HTTP work, drains response bodies, closes idle resources,
// and clears cached identities. It is safe to call more than once.
func (v *Verifier) Close() {
	if v == nil {
		return
	}
	v.closeOnce.Do(func() {
		v.stateMu.Lock()
		v.closed = true
		v.stateMu.Unlock()
		v.transport.Close()
		v.verifyWG.Wait()
		v.cache.Purge()
	})
}

func (v *Verifier) beginVerify() bool {
	v.stateMu.Lock()
	defer v.stateMu.Unlock()
	if v.closed {
		return false
	}
	v.verifyWG.Add(1)
	return true
}
