// verifier_test.go covers strict token, claims, algorithm, and cache validation.
package oidc

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestVerifier_AcceptsVerifiedRS256AndStrictClaims(t *testing.T) {
	f := newVerifierFixture(t)
	now := time.Unix(2_000_000_000, 0)
	v := f.newVerifier(t)
	v.now = func() time.Time { return now }
	raw := signTestToken(t, jwt.SigningMethodRS256, f.rsaKey, "rsa-1", f.claims(now))

	claims, err := v.Verify(t.Context(), raw)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if claims.Email != "user@example.com" {
		t.Fatalf("email = %q", claims.Email)
	}
	if len(claims.Groups) != 2 || claims.Groups[0] != " Admin " || claims.Groups[1] != "developers" {
		t.Fatalf("groups were normalized: %#v", claims.Groups)
	}
	if !claims.ExpiresAt.Equal(now.Add(time.Hour)) {
		t.Fatalf("expiry = %v", claims.ExpiresAt)
	}
	if !claims.IssuedAt.IsZero() {
		t.Fatalf("token without iat reported issued at %v", claims.IssuedAt)
	}
}

// TestVerifier_ReportsIssuedAt pins the iat that kubectl access
// uses to refuse issuing or renewing from a stale ID token.
func TestVerifier_ReportsIssuedAt(t *testing.T) {
	f := newVerifierFixture(t)
	now := time.Unix(2_000_000_000, 0)
	v := f.newVerifier(t)
	v.now = func() time.Time { return now }
	claimsIn := f.claims(now)
	claimsIn["iat"] = now.Add(-3 * time.Minute).Unix()
	raw := signTestToken(t, jwt.SigningMethodRS256, f.rsaKey, "rsa-1", claimsIn)

	claims, err := v.Verify(t.Context(), raw)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !claims.IssuedAt.Equal(now.Add(-3 * time.Minute)) {
		t.Fatalf("issued at = %v", claims.IssuedAt)
	}
}

func TestVerifier_AcceptsES256WithSameAlgorithmPolicy(t *testing.T) {
	f := newVerifierFixture(t)
	f.jwks.Store(marshalJWKS(t, "ec-1", &f.ecdsaKey.PublicKey))
	v := f.newVerifier(t)
	raw := signTestToken(t, jwt.SigningMethodES256, f.ecdsaKey, "ec-1", f.claims(time.Now()))
	if _, err := v.Verify(t.Context(), raw); err != nil {
		t.Fatalf("Verify ES256: %v", err)
	}
}

func TestVerifier_RejectsInvalidTokenFormsAndAlgorithms(t *testing.T) {
	f := newVerifierFixture(t)
	v := f.newVerifier(t)
	claims := f.claims(time.Now())
	otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"malformed": "not-a-jwt",
		"jwe":       "one.two.three.four.five",
		"wrong key": signTestToken(t, jwt.SigningMethodRS256, otherKey, "rsa-1", claims),
		"HMAC":      signTestToken(t, jwt.SigningMethodHS256, []byte("secret"), "rsa-1", claims),
		"none":      signTestToken(t, jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType, "", claims),
		"too large": strings.Repeat("x", f.config.MaxTokenBytes+1),
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := v.Verify(t.Context(), raw); !errors.Is(err, errInvalidIDToken) {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

func TestVerifier_EnforcesIssuerExpiryAudienceAndAZP(t *testing.T) {
	f := newVerifierFixture(t)
	now := time.Unix(2_000_000_000, 0)
	v := f.newVerifier(t)
	v.now = func() time.Time { return now }
	tests := []struct {
		name   string
		mutate func(jwt.MapClaims)
	}{
		{name: "issuer", mutate: func(c jwt.MapClaims) { c["iss"] = f.config.Issuer + "/" }},
		{name: "expiry equal now", mutate: func(c jwt.MapClaims) { c["exp"] = now.Unix() }},
		{name: "audience missing", mutate: func(c jwt.MapClaims) { delete(c, "aud") }},
		{name: "audience wrong", mutate: func(c jwt.MapClaims) { c["aud"] = []string{"unknown"} }},
		{name: "audience null", mutate: func(c jwt.MapClaims) { c["aud"] = nil }},
		{name: "audience scalar type", mutate: func(c jwt.MapClaims) { c["aud"] = 7 }},
		{name: "audience mixed", mutate: func(c jwt.MapClaims) { c["aud"] = []any{"scout", 7} }},
		{name: "azp wrong", mutate: func(c jwt.MapClaims) { c["azp"] = "unknown" }},
		{name: "azp empty", mutate: func(c jwt.MapClaims) { c["azp"] = "" }},
		{name: "azp null", mutate: func(c jwt.MapClaims) { c["azp"] = nil }},
		{name: "azp wrong type", mutate: func(c jwt.MapClaims) { c["azp"] = []string{"scout"} }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			claims := f.claims(now)
			test.mutate(claims)
			raw := signTestToken(t, jwt.SigningMethodRS256, f.rsaKey, "rsa-1", claims)
			if _, err := v.Verify(t.Context(), raw); !errors.Is(err, errInvalidIDToken) {
				t.Fatalf("error = %v", err)
			}
		})
	}
	for _, audience := range []any{"scout", []string{"unknown", "other-client"}} {
		claims := f.claims(now)
		claims["aud"] = audience
		claims["azp"] = "scout"
		raw := signTestToken(t, jwt.SigningMethodRS256, f.rsaKey, "rsa-1", claims)
		if _, err := v.Verify(t.Context(), raw); err != nil {
			t.Fatalf("valid aud %#v: %v", audience, err)
		}
	}
}

func TestVerifier_EnforcesIdentityClaimTypes(t *testing.T) {
	f := newVerifierFixture(t)
	v := f.newVerifier(t)
	tests := []struct {
		name   string
		mutate func(jwt.MapClaims)
	}{
		{name: "email missing", mutate: func(c jwt.MapClaims) { delete(c, "email") }},
		{name: "email null", mutate: func(c jwt.MapClaims) { c["email"] = nil }},
		{name: "email scalar", mutate: func(c jwt.MapClaims) { c["email"] = 3 }},
		{name: "email whitespace", mutate: func(c jwt.MapClaims) { c["email"] = "  " }},
		{name: "verified false", mutate: func(c jwt.MapClaims) { c["email_verified"] = false }},
		{name: "verified null", mutate: func(c jwt.MapClaims) { c["email_verified"] = nil }},
		{name: "verified string", mutate: func(c jwt.MapClaims) { c["email_verified"] = "true" }},
		{name: "groups null", mutate: func(c jwt.MapClaims) { c["groups"] = nil }},
		{name: "groups scalar", mutate: func(c jwt.MapClaims) { c["groups"] = "admins" }},
		{name: "groups mixed", mutate: func(c jwt.MapClaims) { c["groups"] = []any{"admins", 2} }},
		{name: "groups null element", mutate: func(c jwt.MapClaims) { c["groups"] = []any{"admins", nil} }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			claims := f.claims(time.Now())
			test.mutate(claims)
			raw := signTestToken(t, jwt.SigningMethodRS256, f.rsaKey, "rsa-1", claims)
			if _, err := v.Verify(t.Context(), raw); !errors.Is(err, errInvalidIDToken) {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

func TestVerifier_AllowsMissingAndEmptyGroupsAndOptionalEmailVerified(t *testing.T) {
	f := newVerifierFixture(t)
	v := f.newVerifier(t)
	for _, name := range []string{"missing", "empty"} {
		t.Run(name, func(t *testing.T) {
			claims := f.claims(time.Now())
			delete(claims, "email_verified")
			if name == "missing" {
				delete(claims, "groups")
			} else {
				claims["groups"] = []string{}
			}
			raw := signTestToken(t, jwt.SigningMethodRS256, f.rsaKey, "rsa-1", claims)
			if _, err := v.Verify(t.Context(), raw); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// An empty group name is dropped: [""] is no group at all, so it
// neither impersonates the bare prefix nor shares the empty set's informer
// under a different identity.
func TestVerifier_DropsEmptyGroupNames(t *testing.T) {
	f := newVerifierFixture(t)
	v := f.newVerifier(t)
	tests := []struct {
		name   string
		groups []string
		want   []string
	}{
		{name: "only empty", groups: []string{""}, want: []string{}},
		{name: "empty among others", groups: []string{"", " Admin ", ""}, want: []string{" Admin "}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			claims := f.claims(time.Now())
			claims["groups"] = test.groups
			raw := signTestToken(t, jwt.SigningMethodRS256, f.rsaKey, "rsa-1", claims)
			got, err := v.Verify(t.Context(), raw)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(got.Groups, test.want) {
				t.Fatalf("groups = %#v, want %#v", got.Groups, test.want)
			}
		})
	}
}

func TestVerifier_CustomEmailClaimDoesNotRequireEmailVerified(t *testing.T) {
	f := newVerifierFixture(t)
	f.config.EmailClaim = "preferred_username"
	v := f.newVerifier(t)
	claims := f.claims(time.Now())
	claims["preferred_username"] = "ALICE"
	claims["email_verified"] = false
	raw := signTestToken(t, jwt.SigningMethodRS256, f.rsaKey, "rsa-1", claims)
	verified, err := v.Verify(t.Context(), raw)
	if err != nil || verified.Email != "alice" {
		t.Fatalf("claims=%#v err=%v", verified, err)
	}
}

func TestVerifier_CacheDeadlineEvictionAliasingAndNoErrorCaching(t *testing.T) {
	f := newVerifierFixture(t)
	f.config.TokenCacheSize = 1
	f.config.TokenCacheTTL = 10 * time.Minute
	now := time.Unix(2_000_000_000, 0)
	v := f.newVerifier(t)
	v.now = func() time.Time { return now }
	firstClaims := f.claims(now)
	firstClaims["exp"] = now.Add(time.Minute).Unix()
	first := signTestToken(t, jwt.SigningMethodRS256, f.rsaKey, "rsa-1", firstClaims)
	got, err := v.Verify(t.Context(), first)
	if err != nil {
		t.Fatal(err)
	}
	requestsAfterFirst := f.requests.Load()
	got.Groups[0] = "mutated"
	again, err := v.Verify(t.Context(), first)
	if err != nil || again.Groups[0] != " Admin " || f.requests.Load() != requestsAfterFirst {
		t.Fatalf("cache alias/hit: claims=%#v requests=%d err=%v", again, f.requests.Load(), err)
	}
	now = now.Add(2 * time.Minute)
	if _, err := v.Verify(context.Background(), first); !errors.Is(err, errInvalidIDToken) {
		t.Fatalf("expired cache/token error = %v", err)
	}
	if v.cache.Contains(sha256.Sum256([]byte(first))) {
		t.Fatal("expired cache entry was retained")
	}
	now = now.Add(-2 * time.Minute)
	if _, err := v.Verify(t.Context(), first); err != nil {
		t.Fatalf("reverify first token: %v", err)
	}

	second := signTestToken(t, jwt.SigningMethodRS256, f.rsaKey, "rsa-1", f.claims(now))
	if _, err := v.Verify(t.Context(), second); err != nil {
		t.Fatal(err)
	}
	if v.cache.Len() != 1 {
		t.Fatalf("cache size = %d", v.cache.Len())
	}
	if v.cache.Contains(sha256.Sum256([]byte(first))) || !v.cache.Contains(sha256.Sum256([]byte(second))) {
		t.Fatal("LRU did not evict the oldest credential hash")
	}
	bad := first + "x"
	if _, err := v.Verify(t.Context(), bad); err == nil {
		t.Fatal("bad token accepted")
	}
	if _, err := v.Verify(t.Context(), bad); err == nil || v.cache.Len() != 1 {
		t.Fatalf("errors cached or cache changed: %v size=%d", err, v.cache.Len())
	}
}

func TestVerifier_CloseIsIdempotentAndFailsClosed(t *testing.T) {
	f := newVerifierFixture(t)
	v := f.newVerifier(t)
	v.Close()
	v.Close()
	raw := signTestToken(t, jwt.SigningMethodRS256, f.rsaKey, "rsa-1", f.claims(time.Now()))
	if _, err := v.Verify(t.Context(), raw); !errors.Is(err, errInvalidIDToken) {
		t.Fatalf("error = %v", err)
	}
}
