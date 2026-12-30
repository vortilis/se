// verifier_http_test.go covers owned HTTP limits, cancellation, discovery, and key rotation.
package oidc

import (
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"vortilis.com/vorpilot/internal/enterprise/oidcconfig"
)

func TestVerifier_ExplicitJWKSIsLazyAndDiscoveryIsEager(t *testing.T) {
	f := newVerifierFixture(t)
	v := f.newVerifier(t)
	if f.requests.Load() != 0 {
		t.Fatalf("explicit JWKS constructor made %d requests", f.requests.Load())
	}
	v.Close()

	f.requests.Store(0)
	f.config.JWKSURL = ""
	f.jwks.Store(marshalJWKS(t, "ec-1", &f.ecdsaKey.PublicKey))
	discovered := f.newVerifier(t)
	if f.requests.Load() != 1 {
		t.Fatalf("discovery requests = %d", f.requests.Load())
	}
	raw := signTestToken(t, jwt.SigningMethodES256, f.ecdsaKey, "ec-1", f.claims(time.Now()))
	if _, err := discovered.Verify(t.Context(), raw); err != nil {
		t.Fatal(err)
	}
	if f.requests.Load() != 2 {
		t.Fatalf("discovery plus JWKS requests = %d", f.requests.Load())
	}
}

func TestVerifier_ConfigSnapshotIsImmutable(t *testing.T) {
	f := newVerifierFixture(t)
	v := f.newVerifier(t)
	claims := f.claims(time.Now())
	raw := signTestToken(t, jwt.SigningMethodRS256, f.rsaKey, "rsa-1", claims)
	f.config.Issuer = "https://changed.invalid"
	f.config.Audience = "changed"
	f.config.EmailClaim = "changed"
	f.config.GroupsClaim = "changed"
	if _, err := v.Verify(t.Context(), raw); err != nil {
		t.Fatalf("mutable caller config affected verifier: %v", err)
	}
}

func TestVerifier_UnknownKeyRefreshAndWarmKeyOutage(t *testing.T) {
	f := newVerifierFixture(t)
	v := f.newVerifier(t)
	firstClaims := f.claims(time.Now())
	first := signTestToken(t, jwt.SigningMethodRS256, f.rsaKey, "rsa-1", firstClaims)
	if _, err := v.Verify(t.Context(), first); err != nil {
		t.Fatal(err)
	}
	initialRequests := f.requests.Load()
	f.outage.Store(true)
	warmClaims := f.claims(time.Now())
	warmClaims["email"] = "warm@example.com"
	warm := signTestToken(t, jwt.SigningMethodRS256, f.rsaKey, "rsa-1", warmClaims)
	if _, err := v.Verify(t.Context(), warm); err != nil {
		t.Fatalf("warm known key failed during outage: %v", err)
	}
	if f.requests.Load() != initialRequests {
		t.Fatal("known cached signing key triggered remote fetch")
	}

	rotated, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	unknown := signTestToken(t, jwt.SigningMethodRS256, rotated, "rsa-2", f.claims(time.Now()))
	if _, err := v.Verify(t.Context(), unknown); !errors.Is(err, errInvalidIDToken) {
		t.Fatalf("unknown key outage error = %v", err)
	}
	f.outage.Store(false)
	f.jwks.Store(marshalJWKS(t, "rsa-2", &rotated.PublicKey))
	if _, err := v.Verify(t.Context(), unknown); err != nil {
		t.Fatalf("rotated key was not refreshed: %v", err)
	}
}

func TestVerifier_CloseCancelsAndDrainsJWKSFetch(t *testing.T) {
	started := make(chan struct{})
	requestDone := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, request *http.Request) {
		close(started)
		<-request.Context().Done()
		close(requestDone)
	}))
	t.Cleanup(server.Close)
	cfg := oidcconfig.Default()
	cfg.Issuer = server.URL
	cfg.Audience = "scout"
	cfg.JWKSURL = server.URL
	cfg.HTTPTimeout = time.Minute
	v, err := NewVerifier(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}

	verifyDone := make(chan error, 1)
	go func() {
		_, verifyErr := v.Verify(context.Background(), "eyJhbGciOiJSUzI1NiIsImtpZCI6ImsifQ.e30.c2ln")
		verifyDone <- verifyErr
	}()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("JWKS request did not start")
	}
	v.Close()
	select {
	case <-requestDone:
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not cancel request")
	}
	select {
	case err := <-verifyDone:
		if !errors.Is(err, errInvalidIDToken) {
			t.Fatalf("verify error = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not release verifier")
	}
}

func TestVerifier_CallerCancellationReturnsWhileSharedFetchRemainsOwned(t *testing.T) {
	started := make(chan struct{})
	requestDone := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, request *http.Request) {
		close(started)
		<-request.Context().Done()
		close(requestDone)
	}))
	t.Cleanup(server.Close)
	cfg := oidcconfig.Default()
	cfg.Issuer = server.URL
	cfg.Audience = "scout"
	cfg.JWKSURL = server.URL
	cfg.HTTPTimeout = time.Minute
	v, err := NewVerifier(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	verifyDone := make(chan error, 1)
	go func() {
		_, verifyErr := v.Verify(ctx, "eyJhbGciOiJSUzI1NiIsImtpZCI6ImsifQ.e30.c2ln")
		verifyDone <- verifyErr
	}()
	<-started
	cancel()
	select {
	case err := <-verifyDone:
		if !errors.Is(err, errInvalidIDToken) {
			t.Fatalf("verify error = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("caller cancellation did not release Verify")
	}
	select {
	case <-requestDone:
		t.Fatal("one caller canceled the shared refresh")
	case <-time.After(100 * time.Millisecond): // a cancellation takes a moment to reach the server
	}
	v.Close()
	select {
	case <-requestDone:
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not cancel the owned refresh")
	}
}

func TestVerifier_DiscoveryCancellationCleansConstructorTransport(t *testing.T) {
	started := make(chan struct{})
	requestDone := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, request *http.Request) {
		close(started)
		<-request.Context().Done()
		close(requestDone)
	}))
	t.Cleanup(server.Close)
	cfg := oidcconfig.Default()
	cfg.Issuer = server.URL
	cfg.Audience = "scout"
	cfg.HTTPTimeout = time.Minute
	ctx, cancel := context.WithCancel(context.Background())
	constructorDone := make(chan error, 1)
	go func() {
		_, err := NewVerifier(ctx, cfg)
		constructorDone <- err
	}()
	<-started
	cancel()
	select {
	case err := <-constructorDone:
		if err == nil || strings.Contains(err.Error(), server.URL) {
			t.Fatalf("constructor error = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("constructor cancellation did not return")
	}
	select {
	case <-requestDone:
	case <-time.After(2 * time.Second):
		t.Fatal("failed constructor left request alive")
	}
}

func TestVerifierTransport_CloseDrainsUnreadBodyAndRejectsNewRequests(t *testing.T) {
	requestDone := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		response.WriteHeader(http.StatusOK)
		response.(http.Flusher).Flush()
		<-request.Context().Done()
		close(requestDone)
	}))
	t.Cleanup(server.Close)
	transport, err := newVerifierTransport(time.Minute, 1024)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: transport}
	response, err := client.Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	_ = response
	transport.Close()
	select {
	case <-requestDone:
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not drain unread response body")
	}
	if _, err := client.Get(server.URL); err == nil {
		t.Fatal("closed transport accepted a new request")
	}
}

func TestVerifier_HTTPTimeoutBoundsFetch(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, request *http.Request) {
		<-request.Context().Done()
	}))
	t.Cleanup(server.Close)
	cfg := oidcconfig.Default()
	cfg.Issuer = server.URL
	cfg.Audience = "scout"
	cfg.JWKSURL = server.URL
	cfg.HTTPTimeout = 20 * time.Millisecond
	v, err := NewVerifier(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(v.Close)
	started := time.Now()
	_, err = v.Verify(t.Context(), "eyJhbGciOiJSUzI1NiIsImtpZCI6ImsifQ.e30.c2ln")
	if !errors.Is(err, errInvalidIDToken) || time.Since(started) > time.Second {
		t.Fatalf("error=%v duration=%v", err, time.Since(started))
	}
}

func TestVerifier_BoundsDecompressedDiscoveryAndJWKSResponses(t *testing.T) {
	for _, mode := range []string{"discovery", "jwks"} {
		t.Run(mode, func(t *testing.T) {
			var server *httptest.Server
			server = httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
				response.Header().Set("Content-Encoding", "gzip")
				writer := gzip.NewWriter(response)
				if mode == "discovery" {
					_ = json.NewEncoder(writer).Encode(map[string]any{"issuer": server.URL, "jwks_uri": server.URL + "/secret?token=value", "padding": strings.Repeat("x", 512)})
				} else {
					_, _ = io.WriteString(writer, `{"keys":[],"secret":"`+strings.Repeat("x", 512)+`"}`)
				}
				_ = writer.Close()
			}))
			t.Cleanup(server.Close)
			cfg := oidcconfig.Default()
			cfg.Issuer = server.URL
			cfg.Audience = "scout"
			cfg.MaxResponseBytes = 64
			if mode == "jwks" {
				cfg.JWKSURL = server.URL
			}
			v, err := NewVerifier(t.Context(), cfg)
			if mode == "discovery" {
				if err == nil || strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "token=value") {
					t.Fatalf("discovery error leaked data: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(v.Close)
			_, err = v.Verify(t.Context(), "eyJhbGciOiJSUzI1NiIsImtpZCI6ImsifQ.e30.c2ln")
			// Not merely an invalid token: that is what the empty key list would give.
			if !errors.Is(err, errKeysUnavailable) || strings.Contains(err.Error(), "secret") {
				t.Fatalf("a key list over the limit: %v", err)
			}
		})
	}
}

func TestVerifier_DiscoveryErrorsDoNotLeakProviderBody(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		http.Error(response, "secret-provider-diagnostic", http.StatusInternalServerError)
	}))
	t.Cleanup(server.Close)
	cfg := oidcconfig.Default()
	cfg.Issuer = server.URL
	cfg.Audience = "scout"
	_, err := NewVerifier(t.Context(), cfg)
	if err == nil || strings.Contains(err.Error(), "secret-provider-diagnostic") || strings.Contains(err.Error(), server.URL) {
		t.Fatalf("discovery error leaked provider data: %v", err)
	}
}

func TestVerifier_UntrustedTLSAndHostnameFailClosed(t *testing.T) {
	tlsServer := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(response, `{"keys":[]}`)
	}))
	t.Cleanup(tlsServer.Close)
	for name, rawURL := range map[string]string{
		"untrusted CA": tlsServer.URL,
		"hostname":     strings.Replace(tlsServer.URL, "127.0.0.1", "localhost", 1),
	} {
		t.Run(name, func(t *testing.T) {
			cfg := oidcconfig.Default()
			cfg.Issuer = rawURL
			cfg.Audience = "scout"
			cfg.JWKSURL = rawURL
			v, err := NewVerifier(t.Context(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(v.Close)
			_, err = v.Verify(t.Context(), "eyJhbGciOiJSUzI1NiIsImtpZCI6ImsifQ.e30.c2ln")
			// The keys were not read. Were the certificate let through, the empty
			// key list would make the token merely invalid.
			if !errors.Is(err, errKeysUnavailable) {
				t.Fatalf("TLS failure = %v", err)
			}
		})
	}
}

func TestVerifier_SSL_CERT_FILESubprocess(t *testing.T) {
	if rawURL := os.Getenv("SCOUT_TEST_OIDC_TLS_URL"); rawURL != "" {
		cfg := oidcconfig.Default()
		cfg.Issuer = rawURL
		cfg.Audience = "scout"
		cfg.JWKSURL = rawURL
		v, err := NewVerifier(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer v.Close()
		_, err = v.Verify(t.Context(), os.Getenv("SCOUT_TEST_OIDC_TLS_TOKEN"))
		wantFailure := os.Getenv("SCOUT_TEST_OIDC_TLS_FAIL") == "1"
		if wantFailure && !errors.Is(err, errInvalidIDToken) {
			t.Fatalf("expected TLS verification failure, got %v", err)
		}
		if !wantFailure && err != nil {
			t.Fatalf("SSL_CERT_FILE was not honored: %v", err)
		}
		return
	}

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	jwks := marshalJWKS(t, "tls-key", &key.PublicKey)
	var requests atomic.Int32
	server, caCertificate := newTestCATLSServer(t, http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		_, _ = response.Write(jwks)
	}))
	certificateFile := t.TempDir() + "/ca.pem"
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caCertificate})
	if err := os.WriteFile(certificateFile, certificate, 0o600); err != nil {
		t.Fatal(err)
	}
	claims := jwt.MapClaims{
		"iss": server.URL, "aud": "scout", "exp": time.Now().Add(time.Hour).Unix(),
		"email": "tls@example.com", "groups": []string{},
	}
	token := signTestToken(t, jwt.SigningMethodRS256, key, "tls-key", claims)
	for _, test := range []struct {
		name        string
		rawURL      string
		wantFailure bool
	}{
		{name: "trusted custom root", rawURL: server.URL},
		{name: "hostname mismatch", rawURL: strings.Replace(server.URL, "127.0.0.1", "localhost", 1), wantFailure: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			before := requests.Load()
			command := exec.Command(os.Args[0], "-test.run=^TestVerifier_SSL_CERT_FILESubprocess$")
			command.Env = append(os.Environ(),
				"SSL_CERT_FILE="+certificateFile,
				"SCOUT_TEST_OIDC_TLS_URL="+test.rawURL,
				"SCOUT_TEST_OIDC_TLS_TOKEN="+token,
			)
			if test.wantFailure {
				command.Env = append(command.Env, "SCOUT_TEST_OIDC_TLS_FAIL=1")
			}
			if output, err := command.CombinedOutput(); err != nil {
				t.Fatalf("subprocess: %v\n%s", err, output)
			}
			if test.wantFailure && requests.Load() != before {
				t.Fatal("hostname-mismatched TLS request reached the HTTP handler")
			}
		})
	}
}

func newTestCATLSServer(t *testing.T, handler http.Handler) (*httptest.Server, []byte) {
	t.Helper()
	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	caTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Scout OIDC test CA"},
		NotBefore:    now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		IsCA:     true, BasicConstraintsValid: true,
	}
	caCertificate, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	serverKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	serverTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "127.0.0.1"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}
	serverCertificate, err := x509.CreateCertificate(rand.Reader, serverTemplate, caTemplate, &serverKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serverCertificate}),
		pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(serverKey)}),
	)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server, caCertificate
}

func TestVerifier_RejectsExpiryAfterLibraryCheck(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	jwks := marshalJWKS(t, "delayed-key", &key.PublicKey)
	fetchStarted := make(chan struct{})
	releaseFetch := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		close(fetchStarted)
		<-releaseFetch
		_, _ = response.Write(jwks)
	}))
	t.Cleanup(server.Close)
	cfg := oidcconfig.Default()
	cfg.Issuer = server.URL
	cfg.Audience = "scout"
	cfg.JWKSURL = server.URL
	v, err := NewVerifier(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(v.Close)
	base := time.Unix(2_000_000_000, 0)
	claims := jwt.MapClaims{
		"iss": server.URL, "aud": "scout", "exp": base.Add(time.Minute).Unix(),
		"email": "clock@example.com", "groups": []string{},
	}
	raw := signTestToken(t, jwt.SigningMethodRS256, key, "delayed-key", claims)
	var clockUnix atomic.Int64
	clockUnix.Store(base.Unix())
	var clockCalls atomic.Int32
	libraryChecked := make(chan struct{})
	advanceClock := make(chan struct{})
	v.now = func() time.Time {
		observed := time.Unix(clockUnix.Load(), 0)
		if clockCalls.Add(1) == 2 {
			close(libraryChecked)
			<-advanceClock
		}
		return observed
	}
	result := make(chan error, 1)
	go func() {
		_, verifyErr := v.Verify(context.Background(), raw)
		result <- verifyErr
	}()
	<-fetchStarted
	close(releaseFetch)
	<-libraryChecked
	clockUnix.Store(base.Add(time.Minute).Unix())
	close(advanceClock)
	if err := <-result; !errors.Is(err, errInvalidIDToken) || v.cache.Len() != 0 {
		t.Fatalf("expired-after-library-check error=%v cache=%d", err, v.cache.Len())
	}
}

func TestVerifier_CacheDeadlineStartsAfterVerification(t *testing.T) {
	f := newVerifierFixture(t)
	f.config.TokenCacheTTL = 10 * time.Minute
	v := f.newVerifier(t)
	base := time.Unix(2_000_000_000, 0)
	var calls atomic.Int32
	v.now = func() time.Time {
		if calls.Add(1) >= 3 {
			return base.Add(time.Minute)
		}
		return base
	}
	claims := f.claims(base)
	raw := signTestToken(t, jwt.SigningMethodRS256, f.rsaKey, "rsa-1", claims)
	if _, err := v.Verify(t.Context(), raw); err != nil {
		t.Fatal(err)
	}
	entry, ok := v.cache.Peek(sha256.Sum256([]byte(raw)))
	if !ok || !entry.deadline.Equal(base.Add(11*time.Minute)) {
		t.Fatalf("cache deadline=%v ok=%v", entry.deadline, ok)
	}

	v.now = func() time.Time { return base }
	shortClaims := f.claims(base)
	shortClaims["exp"] = base.Add(time.Minute).Unix()
	shortRaw := signTestToken(t, jwt.SigningMethodRS256, f.rsaKey, "rsa-1", shortClaims)
	if _, err := v.Verify(t.Context(), shortRaw); err != nil {
		t.Fatal(err)
	}
	shortEntry, ok := v.cache.Peek(sha256.Sum256([]byte(shortRaw)))
	if !ok || !shortEntry.deadline.Equal(base.Add(time.Minute)) {
		t.Fatalf("expiry-limited deadline=%v ok=%v", shortEntry.deadline, ok)
	}
}
