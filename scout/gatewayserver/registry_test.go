// registry_test.go verifies that the gateway's mTLS listener exposes only the
// private remote-cluster registry service.
package gatewayserver

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vortilis.com/vorpilot/internal/enterprise/agentconfig"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
)

type registryTestService struct {
	controlv1.UnimplementedRemoteClusterRegistryServiceServer
}

func TestRegistryServer_StartStopsOnCancellation(t *testing.T) {
	certFile, keyFile := writeAuthorityTestCertificate(t)
	cfg := *agentconfig.DefaultGatewayConfig()
	cfg.RegistryNamespace = "vorp-agent-registry"
	cfg.ListenAddress = "127.0.0.1:0"
	cfg.TLSCertFile = certFile
	cfg.TLSKeyFile = keyFile
	cfg.ClientCAFile = certFile
	cfg.ShutdownTimeout = time.Second
	registryServer, err := NewRegistryServer(cfg, &registryTestService{}, testServerLogger(t))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- registryServer.Start(ctx) }()
	time.Sleep(25 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Start() = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("registry server did not stop after cancellation")
	}
}

func TestVerifyRegistryClientIdentity_RequiresOneExactURI(t *testing.T) {
	allowed := "spiffe://vortilis.com/scout/registry-client"
	allowedURL, err := url.Parse(allowed)
	if err != nil {
		t.Fatal(err)
	}
	wrongURL, err := url.Parse("spiffe://vortilis.com/scout/wrong-client")
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name  string
		state tls.ConnectionState
		ok    bool
	}{
		{name: "missing certificate", state: tls.ConnectionState{}},
		{name: "missing URI", state: tls.ConnectionState{PeerCertificates: []*x509.Certificate{{}}}},
		{name: "wrong URI", state: tls.ConnectionState{PeerCertificates: []*x509.Certificate{{URIs: []*url.URL{wrongURL}}}}},
		{name: "multiple URIs", state: tls.ConnectionState{PeerCertificates: []*x509.Certificate{{URIs: []*url.URL{allowedURL, wrongURL}}}}},
		{name: "exact URI", state: tls.ConnectionState{PeerCertificates: []*x509.Certificate{{URIs: []*url.URL{allowedURL}}}}, ok: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := verifyRegistryClientIdentity(tc.state, allowed)
			if tc.ok && err != nil {
				t.Fatalf("verifyRegistryClientIdentity() = %v", err)
			}
			if !tc.ok && (err == nil || !strings.Contains(err.Error(), "registry client")) {
				t.Fatalf("verifyRegistryClientIdentity() = %v", err)
			}
		})
	}
}

func TestNewRegistryServer_SeparateMTLSServiceSurface(t *testing.T) {
	certFile, keyFile := writeAuthorityTestCertificate(t)
	cfg := *agentconfig.DefaultGatewayConfig()
	cfg.RegistryNamespace = "vorp-system"
	cfg.TLSCertFile = certFile
	cfg.TLSKeyFile = keyFile
	cfg.ClientCAFile = certFile

	registryServer, err := NewRegistryServer(cfg, &registryTestService{}, testServerLogger(t))
	if err != nil {
		t.Fatal(err)
	}
	services := registryServer.server.GetServiceInfo()
	if len(services) != 1 {
		t.Fatalf("private service count = %d (%v)", len(services), services)
	}
	if _, ok := services["scout.internal.v1.RemoteClusterRegistryService"]; !ok {
		t.Fatalf("private registry service missing: %v", services)
	}
	for name := range services {
		if name == "scout.v1.ClusterService" {
			t.Fatal("public ClusterService leaked onto private listener")
		}
	}
}

func TestRegistryServerTLSConfig_ReloadsProjectedCertificateAndClientCA(t *testing.T) {
	certFile, keyFile := writeAuthorityTestCertificateNamed(t, "initial.test")
	cfg := *agentconfig.DefaultGatewayConfig()
	cfg.TLSCertFile = certFile
	cfg.TLSKeyFile = keyFile
	cfg.ClientCAFile = certFile
	tlsConfig, err := registryServerTLSConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	initial, err := tlsConfig.GetConfigForClient(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatal(err)
	}

	rotatedCertFile, rotatedKeyFile := writeAuthorityTestCertificateNamed(t, "rotated.test")
	rotatedCert, err := os.ReadFile(rotatedCertFile)
	if err != nil {
		t.Fatal(err)
	}
	rotatedKey, err := os.ReadFile(rotatedKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certFile, rotatedCert, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, rotatedKey, 0o600); err != nil {
		t.Fatal(err)
	}
	rotated, err := tlsConfig.GetConfigForClient(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatal(err)
	}

	if bytes.Equal(initial.Certificates[0].Certificate[0], rotated.Certificates[0].Certificate[0]) {
		t.Fatal("server certificate did not reload after projected Secret rotation")
	}
	if bytes.Equal(bytes.Join(initial.ClientCAs.Subjects(), nil), bytes.Join(rotated.ClientCAs.Subjects(), nil)) {
		t.Fatal("client CA pool did not reload after projected Secret rotation")
	}
}

func TestRegistryServerTLSConfig_RotationRejectsOldTLSIdentity(t *testing.T) {
	directory := t.TempDir()
	certFile := filepath.Join(directory, "tls.crt")
	keyFile := filepath.Join(directory, "tls.key")
	caFile := filepath.Join(directory, "ca.crt")
	initial := newRegistryTestPKI(t, "initial")
	writeRegistryTestServerMaterial(t, certFile, keyFile, caFile, initial)

	cfg := *agentconfig.DefaultGatewayConfig()
	cfg.TLSCertFile = certFile
	cfg.TLSKeyFile = keyFile
	cfg.ClientCAFile = caFile
	serverConfig, err := registryServerTLSConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !serverConfig.SessionTicketsDisabled {
		t.Fatal("private registry listener must disable TLS resumption across trust rotation")
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	tlsListener := tls.NewListener(listener, serverConfig)
	serverResults := make(chan error, 4)
	go func() {
		for range 4 {
			connection, acceptErr := tlsListener.Accept()
			if acceptErr != nil {
				serverResults <- acceptErr
				continue
			}
			_ = connection.SetDeadline(time.Now().Add(2 * time.Second))
			handshakeErr := connection.(*tls.Conn).Handshake()
			if handshakeErr == nil {
				_, handshakeErr = connection.Write([]byte{1})
			}
			_ = connection.Close()
			serverResults <- handshakeErr
		}
	}()

	clientRoundTrip := func(clientConfig *tls.Config) (error, error) {
		connection, clientErr := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", listener.Addr().String(), clientConfig)
		if clientErr == nil {
			_ = connection.SetDeadline(time.Now().Add(2 * time.Second))
			_, clientErr = io.ReadFull(connection, make([]byte, 1))
			_ = connection.Close()
		}
		serverErr := <-serverResults
		return clientErr, serverErr
	}

	oldClient := initial.clientConfig()
	oldClient.ClientSessionCache = tls.NewLRUClientSessionCache(4)
	if clientErr, serverErr := clientRoundTrip(oldClient); clientErr != nil || serverErr != nil {
		t.Fatalf("initial mTLS handshake failed: client=%v server=%v", clientErr, serverErr)
	}

	rotated := newRegistryTestPKI(t, "rotated")
	writeRegistryTestServerMaterial(t, certFile, keyFile, caFile, registryTestPKI{
		caPEM:         rotated.caPEM,
		serverCertPEM: initial.serverCertPEM,
		serverKeyPEM:  initial.serverKeyPEM,
	})
	if _, serverErr := clientRoundTrip(oldClient); serverErr == nil {
		t.Fatal("server accepted old client identity after client CA rotation")
	}
	newClient := rotated.clientConfig()
	newClient.RootCAs = initial.roots
	newClient.ClientSessionCache = tls.NewLRUClientSessionCache(4)
	if clientErr, serverErr := clientRoundTrip(newClient); clientErr != nil || serverErr != nil {
		t.Fatalf("rotated client mTLS handshake failed: client=%v server=%v", clientErr, serverErr)
	}

	writeRegistryTestServerMaterial(t, certFile, keyFile, caFile, rotated)
	if clientErr, serverErr := clientRoundTrip(rotated.clientConfig()); clientErr != nil || serverErr != nil {
		t.Fatalf("rotated server mTLS handshake failed: client=%v server=%v", clientErr, serverErr)
	}
}

type registryTestPKI struct {
	caPEM         []byte
	serverCertPEM []byte
	serverKeyPEM  []byte
	clientCert    tls.Certificate
	roots         *x509.CertPool
}

func newRegistryTestPKI(t *testing.T, name string) registryTestPKI {
	t.Helper()
	now := time.Now()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: name + "-ca"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	issue := func(serial int64, template *x509.Certificate) ([]byte, []byte) {
		key, keyErr := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if keyErr != nil {
			t.Fatal(keyErr)
		}
		template.SerialNumber = big.NewInt(serial)
		template.NotBefore = now.Add(-time.Minute)
		template.NotAfter = now.Add(time.Hour)
		der, createErr := x509.CreateCertificate(rand.Reader, template, caTemplate, &key.PublicKey, caKey)
		if createErr != nil {
			t.Fatal(createErr)
		}
		keyDER, marshalErr := x509.MarshalECPrivateKey(key)
		if marshalErr != nil {
			t.Fatal(marshalErr)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	}
	serverCertPEM, serverKeyPEM := issue(2, &x509.Certificate{
		Subject:     pkix.Name{CommonName: "registry.test"},
		DNSNames:    []string{"registry.test"},
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	allowedURI, err := url.Parse("spiffe://vortilis.com/scout/registry-client")
	if err != nil {
		t.Fatal(err)
	}
	clientCertPEM, clientKeyPEM := issue(3, &x509.Certificate{
		Subject:     pkix.Name{CommonName: name + "-client"},
		URIs:        []*url.URL{allowedURI},
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	clientCert, err := tls.X509KeyPair(clientCertPEM, clientKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		t.Fatal("test CA PEM was rejected")
	}
	return registryTestPKI{caPEM: caPEM, serverCertPEM: serverCertPEM, serverKeyPEM: serverKeyPEM, clientCert: clientCert, roots: roots}
}

func (p registryTestPKI) clientConfig() *tls.Config {
	return &tls.Config{
		Certificates: []tls.Certificate{p.clientCert},
		RootCAs:      p.roots,
		ServerName:   "registry.test",
		MinVersion:   tls.VersionTLS13,
	}
}

func writeRegistryTestServerMaterial(t *testing.T, certFile, keyFile, caFile string, pki registryTestPKI) {
	t.Helper()
	for path, contents := range map[string][]byte{certFile: pki.serverCertPEM, keyFile: pki.serverKeyPEM, caFile: pki.caPEM} {
		if err := os.WriteFile(path, contents, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}
