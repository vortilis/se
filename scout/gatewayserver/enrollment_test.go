// enrollment_test.go verifies the isolated bootstrap TLS server lifecycle.
package gatewayserver

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/credentials"
	"vortilis.com/vorpilot/internal/enterprise/agentconfig"
	agentv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/agent/v1"
	"vortilis.com/vorpilot/internal/enterprise/netlimit"
)

type enrollmentTestService struct {
	agentv1.UnimplementedAgentEnrollmentServiceServer
}

func (*enrollmentTestService) RenewExpiredCertificate(context.Context, *agentv1.RenewExpiredCertificateRequest) (*agentv1.RenewExpiredCertificateResponse, error) {
	return &agentv1.RenewExpiredCertificateResponse{ClusterId: "reached"}, nil
}

// An agent whose certificate expired cannot present it — the TLS handshake
// would fail — so the renewal after expiry must reach its handler
// on a connection without a client certificate, like Bootstrap.
func TestAgentEnrollmentServer_RenewalAfterExpiryNeedsNoClientCertificate(t *testing.T) {
	certFile, keyFile := writeAuthorityTestCertificateNamed(t, "bootstrap.test")
	cfg := *agentconfig.DefaultAgentEnrollmentConfig()
	cfg.Enabled = true
	cfg.BootstrapTLSCertFile = certFile
	cfg.BootstrapTLSKeyFile = keyFile
	cfg.AgentCACertFile = certFile
	address := startLimitedEnrollmentServer(t, cfg, 4)
	client := agentv1.NewAgentEnrollmentServiceClient(dialEnrollmentServer(t, address, certFile, nil))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	response, err := client.RenewExpiredCertificate(ctx, &agentv1.RenewExpiredCertificateRequest{ClusterId: "rc-expired"})
	if err != nil || response.GetClusterId() != "reached" {
		t.Fatalf("renewal after expiry without a client certificate = %v, %v", response, err)
	}
}

func TestAgentEnrollmentServer_SeparateBootstrapSurface(t *testing.T) {
	certFile, keyFile := writeAuthorityTestCertificateNamed(t, "bootstrap.test")
	cfg := *agentconfig.DefaultAgentEnrollmentConfig()
	cfg.Enabled = true
	cfg.BootstrapListenAddress = "127.0.0.1:0"
	cfg.BootstrapTLSCertFile = certFile
	cfg.BootstrapTLSKeyFile = keyFile
	cfg.AgentCACertFile = certFile
	cfg.BootstrapShutdownTimeout = time.Second
	server, err := NewAgentEnrollmentServer(cfg, &enrollmentTestService{}, testServerLogger(t))
	if err != nil {
		t.Fatal(err)
	}
	if server.maxConnections != cfg.MaxControlConnections {
		t.Fatalf("control listener limit = %d, want %d", server.maxConnections, cfg.MaxControlConnections)
	}
	services := server.server.GetServiceInfo()
	if len(services) != 1 {
		t.Fatalf("bootstrap service count = %d (%v)", len(services), services)
	}
	if _, ok := services["scout.agent.v1.AgentEnrollmentService"]; !ok {
		t.Fatalf("bootstrap service missing: %v", services)
	}
	if _, ok := services["scout.internal.v1.RemoteClusterRegistryService"]; ok {
		t.Fatal("internal registry leaked onto bootstrap listener")
	}
	server.Stop(context.Background())
}

// The control listener is reachable straight from the network in the
// loadBalancer agent ingress mode: a connection that never
// completes its handshake must not hold a connection slot for gRPC's default
// two minutes, and one that completes TLS but carries no call must not hold it
// for ever.
func TestAgentEnrollmentServer_DropsSilentAndIdleConnections(t *testing.T) {
	certFile, keyFile := writeAuthorityTestCertificateNamed(t, "bootstrap.test")
	cfg := *agentconfig.DefaultAgentEnrollmentConfig()
	cfg.Enabled = true
	cfg.BootstrapTLSCertFile = certFile
	cfg.BootstrapTLSKeyFile = keyFile
	cfg.AgentCACertFile = certFile
	cfg.AgentHandshakeTimeout = 200 * time.Millisecond
	cfg.AgentControlMaxIdle = 300 * time.Millisecond
	server, err := NewAgentEnrollmentServer(cfg, &enrollmentTestService{}, testServerLogger(t))
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = server.server.Serve(listener) }()
	t.Cleanup(server.server.Stop)

	silent, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = silent.Close() })
	_ = silent.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := silent.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("a connection without a handshake was kept: %v", err)
	}

	pem, err := os.ReadFile(certFile)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(pem)
	client, err := grpc.NewClient(listener.Addr().String(), grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
		RootCAs: roots, ServerName: "bootstrap.test", MinVersion: tls.VersionTLS13,
	})))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client.Connect()
	for state := client.GetState(); state != connectivity.Ready; state = client.GetState() {
		if !client.WaitForStateChange(ctx, state) {
			t.Fatalf("client never connected (state %s)", state)
		}
	}
	if !client.WaitForStateChange(ctx, connectivity.Ready) {
		t.Fatal("an idle control connection was kept")
	}
}

// startLimitedEnrollmentServer serves the control surface on a listener
// bounded to `limit` connections, as Start does, and returns its address.
func startLimitedEnrollmentServer(t *testing.T, cfg agentconfig.AgentEnrollmentConfig, limit int) string {
	t.Helper()
	server, err := NewAgentEnrollmentServer(cfg, &enrollmentTestService{}, testServerLogger(t))
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = server.server.Serve(netlimit.NewListener(listener, limit, netlimit.Options{})) }()
	t.Cleanup(server.server.Stop)
	return listener.Addr().String()
}

func dialEnrollmentServer(t *testing.T, address, serverCertFile string, clientCert *tls.Certificate) *grpc.ClientConn {
	t.Helper()
	serverPEM, err := os.ReadFile(serverCertFile)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(serverPEM)
	tlsConfig := &tls.Config{RootCAs: roots, ServerName: "bootstrap.test", MinVersion: tls.VersionTLS13}
	if clientCert != nil {
		tlsConfig.Certificates = []tls.Certificate{*clientCert}
	}
	client, err := grpc.NewClient(address, grpc.WithTransportCredentials(credentials.NewTLS(tlsConfig)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client
}

// hangingBootstrap opens a Bootstrap call and never sends its body; the result
// channel receives the stream's error once the connection goes away.
func hangingBootstrap(t *testing.T, ctx context.Context, client *grpc.ClientConn) <-chan error {
	t.Helper()
	stream, err := client.NewStream(ctx, &grpc.StreamDesc{ClientStreams: true, ServerStreams: true}, agentv1.AgentEnrollmentService_Bootstrap_FullMethodName)
	if err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() { result <- stream.RecvMsg(&agentv1.BootstrapResponse{}) }()
	return result
}

// writeAgentTestCA writes a CA certificate file and returns a client
// certificate it issued, as an agent with an identity presents.
func writeAgentTestCA(t *testing.T) (string, tls.Certificate) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "agent-ca.test"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "agent.test"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caFile := filepath.Join(t.TempDir(), "agent-ca.crt")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return caFile, tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}
}

// A client without a certificate may open a Bootstrap call and never send
// its body: the stream keeps the connection out of MaxConnectionIdle and the
// server has no deadline, so only the age limit for certificate-less
// connections gives the connection slot back.
func TestAgentEnrollmentServer_BoundsConnectionsWithoutClientCertificate(t *testing.T) {
	certFile, keyFile := writeAuthorityTestCertificateNamed(t, "bootstrap.test")
	cfg := *agentconfig.DefaultAgentEnrollmentConfig()
	cfg.Enabled = true
	cfg.BootstrapTLSCertFile = certFile
	cfg.BootstrapTLSKeyFile = keyFile
	cfg.AgentCACertFile = certFile
	cfg.AgentUnauthenticatedMaxAge = 300 * time.Millisecond
	address := startLimitedEnrollmentServer(t, cfg, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	first := hangingBootstrap(t, ctx, dialEnrollmentServer(t, address, certFile, nil))
	if err := <-first; err == nil || ctx.Err() != nil {
		t.Fatalf("a hanging call without a client certificate kept its connection: %v (context %v)", err, ctx.Err())
	}
	// The one connection slot is free again: a second client gets in.
	second := dialEnrollmentServer(t, address, certFile, nil)
	second.Connect()
	for state := second.GetState(); state != connectivity.Ready; state = second.GetState() {
		if !second.WaitForStateChange(ctx, state) {
			t.Fatalf("the connection slot was not given back (state %s)", state)
		}
	}
}

// An agent with an identity presents its certificate: its connection is not
// subject to the age limit, even with a call still waiting.
func TestAgentEnrollmentServer_SparesConnectionsWithClientCertificate(t *testing.T) {
	certFile, keyFile := writeAuthorityTestCertificateNamed(t, "bootstrap.test")
	caFile, clientCert := writeAgentTestCA(t)
	cfg := *agentconfig.DefaultAgentEnrollmentConfig()
	cfg.Enabled = true
	cfg.BootstrapTLSCertFile = certFile
	cfg.BootstrapTLSKeyFile = keyFile
	cfg.AgentCACertFile = caFile
	cfg.AgentUnauthenticatedMaxAge = 200 * time.Millisecond
	address := startLimitedEnrollmentServer(t, cfg, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	call := hangingBootstrap(t, ctx, dialEnrollmentServer(t, address, certFile, &clientCert))
	select {
	case err := <-call:
		t.Fatalf("a connection with a client certificate was closed: %v", err)
	case <-time.After(time.Second):
	}
}

type fixedHandshake struct {
	credentials.TransportCredentials
	info credentials.AuthInfo
}

// ServerHandshake returns a TLS layer whose Close never reaches the raw
// connection — as crypto/tls's Close can block on a peer that stopped
// reading — so the age limit must close the raw connection itself.
func (c fixedHandshake) ServerHandshake(raw net.Conn) (net.Conn, credentials.AuthInfo, error) {
	return stuckClose{Conn: raw}, c.info, nil
}

func (c fixedHandshake) Clone() credentials.TransportCredentials { return c }

type stuckClose struct{ net.Conn }

func (stuckClose) Close() error { return nil }

func TestUnauthenticatedAgeLimit_ClosesTheRawConnection(t *testing.T) {
	for _, tc := range []struct {
		name   string
		peers  []*x509.Certificate
		closed bool
	}{
		{"no client certificate", nil, true},
		{"client certificate", []*x509.Certificate{{Raw: []byte("leaf")}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			serverSide, clientSide := net.Pipe()
			t.Cleanup(func() { _ = clientSide.Close(); _ = serverSide.Close() })
			creds := boundUnauthenticatedConnections(fixedHandshake{
				info: credentials.TLSInfo{State: tls.ConnectionState{PeerCertificates: tc.peers}},
			}, 100*time.Millisecond, 1)
			conn, _, err := creds.ServerHandshake(serverSide)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = conn.Close() })
			_ = clientSide.SetReadDeadline(time.Now().Add(time.Second))
			_, err = clientSide.Read(make([]byte, 1))
			if closed := err != nil && !errors.Is(err, os.ErrDeadlineExceeded); closed != tc.closed {
				t.Fatalf("raw connection closed = %v (read error %v), want %v", closed, err, tc.closed)
			}
		})
	}
	if _, ok := boundUnauthenticatedConnections(fixedHandshake{}, time.Second, 1).Clone().(unauthenticatedAgeCredentials); !ok {
		t.Fatal("Clone dropped the age limit")
	}
}

func TestAgentServerTLS_AllowsBootstrapAndVerifiesPresentedCertificates(t *testing.T) {
	certFile, keyFile := writeAuthorityTestCertificateNamed(t, "bootstrap.test")
	cfg := *agentconfig.DefaultAgentEnrollmentConfig()
	cfg.BootstrapTLSCertFile = certFile
	cfg.BootstrapTLSKeyFile = keyFile
	cfg.AgentCACertFile = certFile
	tlsConfig, err := agentServerTLSConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if tlsConfig.ClientAuth != tls.VerifyClientCertIfGiven {
		t.Fatalf("ClientAuth = %v", tlsConfig.ClientAuth)
	}
	if tlsConfig.MinVersion != tls.VersionTLS13 || !tlsConfig.SessionTicketsDisabled || tlsConfig.ClientCAs == nil {
		t.Fatalf("unexpected agent TLS policy: %#v", tlsConfig)
	}
}
