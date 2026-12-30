// verifier_fixture_test.go provides local signing keys and JWKS fixtures.
package oidc

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v5"

	"vortilis.com/vorpilot/internal/enterprise/oidcconfig"
)

type verifierFixture struct {
	server   *httptest.Server
	config   *oidcconfig.Config
	rsaKey   *rsa.PrivateKey
	ecdsaKey *ecdsa.PrivateKey
	requests atomic.Int64
	outage   atomic.Bool
	jwks     atomic.Value
}

func newVerifierFixture(t *testing.T) *verifierFixture {
	t.Helper()
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := &verifierFixture{rsaKey: rsaKey, ecdsaKey: ecdsaKey}
	f.jwks.Store(marshalJWKS(t, "rsa-1", &rsaKey.PublicKey))
	f.server = httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		f.requests.Add(1)
		switch request.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(response).Encode(map[string]any{
				"issuer":                                f.server.URL,
				"jwks_uri":                              f.server.URL + "/jwks",
				"id_token_signing_alg_values_supported": supportedSigningAlgorithms,
			})
		case "/jwks":
			if f.outage.Load() {
				http.Error(response, "provider unavailable", http.StatusServiceUnavailable)
				return
			}
			response.Header().Set("Content-Type", "application/json")
			_, _ = response.Write(f.jwks.Load().([]byte))
		default:
			http.NotFound(response, request)
		}
	}))
	t.Cleanup(f.server.Close)
	f.config = oidcconfig.ForAdminGroups("cluster-admins")
	f.config.Issuer = f.server.URL
	f.config.Audience = "scout,other-client"
	f.config.JWKSURL = f.server.URL + "/jwks"
	return f
}

func (f *verifierFixture) newVerifier(t *testing.T) *Verifier {
	t.Helper()
	verifier, err := NewVerifier(t.Context(), f.config)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	t.Cleanup(verifier.Close)
	return verifier
}

func (f *verifierFixture) claims(now time.Time) jwt.MapClaims {
	return jwt.MapClaims{
		"iss":            f.config.Issuer,
		"aud":            []string{"scout"},
		"exp":            now.Add(time.Hour).Unix(),
		"email":          "User@Example.COM",
		"email_verified": true,
		"groups":         []string{" Admin ", "developers"},
	}
}

func signTestToken(t *testing.T, method jwt.SigningMethod, key any, kid string, claims jwt.MapClaims) string {
	t.Helper()
	token := jwt.NewWithClaims(method, claims)
	if kid != "" {
		token.Header["kid"] = kid
	}
	raw, err := token.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func marshalJWKS(t *testing.T, kid string, publicKey any) []byte {
	t.Helper()
	data, err := json.Marshal(map[string]any{
		"keys": []jose.JSONWebKey{{Key: publicKey, KeyID: kid, Use: "sig"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return data
}
