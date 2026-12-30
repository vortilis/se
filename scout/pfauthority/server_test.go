// server_test.go verifies the private TLS server registers only the internal
// service and serves its current projected identity without a restart. Whom it
// lets in is server_authentication_test.go's.
package pfauthority

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	authenticationv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
	"vortilis.com/vorpilot/internal/enterprise/netlimit"
	"vortilis.com/vorpilot/internal/enterprise/pfconfig"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

type authorityTestService struct {
	controlv1.UnimplementedPortForwardAuthorityServiceServer
}

type authorityTestEpoch struct{}

func (authorityTestEpoch) CurrentEpoch() (string, context.Context, bool) {
	return "epoch", context.Background(), true
}

type authorityTestReviewer struct{}

func (authorityTestReviewer) Create(context.Context, *authenticationv1.TokenReview, metav1.CreateOptions) (*authenticationv1.TokenReview, error) {
	return &authenticationv1.TokenReview{}, nil
}

type authorityAcceptingReviewer struct{}

func (authorityAcceptingReviewer) Create(_ context.Context, review *authenticationv1.TokenReview, _ metav1.CreateOptions) (*authenticationv1.TokenReview, error) {
	return &authenticationv1.TokenReview{Status: authenticationv1.TokenReviewStatus{
		Authenticated: true,
		User:          authenticationv1.UserInfo{Username: "system:serviceaccount:vorp:pf"},
		Audiences:     review.Spec.Audiences,
	}}, nil
}

type authorityCapacityService struct {
	controlv1.UnimplementedPortForwardAuthorityServiceServer
}

func (authorityCapacityService) WatchPortForwardPolicy(_ *controlv1.WatchPortForwardPolicyRequest, stream controlv1.PortForwardAuthorityService_WatchPortForwardPolicyServer) error {
	if err := stream.Send(&controlv1.WatchPortForwardPolicyResponse{}); err != nil {
		return err
	}
	<-stream.Context().Done()
	return stream.Context().Err()
}

func (authorityCapacityService) ReconcilePortForwards(context.Context, *controlv1.ReconcilePortForwardsRequest) (*controlv1.ReconcilePortForwardsResponse, error) {
	return &controlv1.ReconcilePortForwardsResponse{}, nil
}

func testServerLogger(t *testing.T) *logpkg.Logger {
	t.Helper()
	log, err := logpkg.New(&logpkg.Config{Level: logpkg.LevelWarn, Format: "text", Output: "stdout", Component: "authority-server-test"})
	if err != nil {
		t.Fatalf("logger: %v", err)
	}
	t.Cleanup(func() { _ = log.Close() })
	return log
}

func writeAuthorityTestCertificate(t *testing.T) (string, string) {
	t.Helper()
	const commonName = "authority.test"
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: commonName}, DNSNames: []string{commonName}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile := filepath.Join(dir, "tls.crt")
	keyFile := filepath.Join(dir, "tls.key")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}

func TestNewPortForwardAuthorityServer_SeparateTLSServiceSurface(t *testing.T) {
	certFile, keyFile := writeAuthorityTestCertificate(t)
	runtime := pfconfig.Default()
	runtime.Authority.Enabled = true
	runtime.Authority.TLSCertFile = certFile
	runtime.Authority.TLSKeyFile = keyFile
	runtime.Authority.AllowedNamespace = "vorp"
	runtime.Authority.AllowedServiceAccount = "pf"
	server, err := NewServer(*runtime, &authorityTestService{}, authorityTestEpoch{}, authorityTestReviewer{}, testServerLogger(t))
	if err != nil {
		t.Fatal(err)
	}
	services := server.server.GetServiceInfo()
	if len(services) != 1 {
		t.Fatalf("private service count = %d (%v)", len(services), services)
	}
	if _, ok := services["scout.internal.v1.PortForwardAuthorityService"]; !ok {
		t.Fatalf("private authority service missing: %v", services)
	}
	for name := range services {
		if name == "scout.v1.SessionService" {
			t.Fatal("public SessionService leaked onto private listener")
		}
	}
	server.Stop()
}

func TestPortForwardAuthorityServer_MinimumSessionCapKeepsPolicyWatchAndReconcileLive(t *testing.T) {
	certFile, keyFile := writeAuthorityTestCertificate(t)
	runtime := pfconfig.Default()
	runtime.DataPlane.MaxRemoteSessions = 1
	runtime.DataPlane.MaxSessionsPerOwner = 1
	runtime.Authority.Enabled = true
	runtime.Authority.TLSCertFile = certFile
	runtime.Authority.TLSKeyFile = keyFile
	runtime.Authority.AllowedNamespace = "vorp"
	runtime.Authority.AllowedServiceAccount = "pf"
	server, err := NewServer(*runtime, authorityCapacityService{}, authorityTestEpoch{}, authorityAcceptingReviewer{}, testServerLogger(t))
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listener = netlimit.NewListener(listener, server.maxConnections, netlimit.Options{})
	served := make(chan struct{})
	go func() {
		_ = server.server.Serve(listener)
		close(served)
	}()
	t.Cleanup(func() {
		server.Stop()
		_ = listener.Close()
		<-served
	})
	certPEM, err := os.ReadFile(certFile)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(certPEM) {
		t.Fatal("test authority certificate was not added to trust roots")
	}
	conn, err := grpc.NewClient(listener.Addr().String(), grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
		RootCAs: roots, ServerName: "authority.test", MinVersion: tls.VersionTLS12,
	})))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	ctx = metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer test-token")
	client := controlv1.NewPortForwardAuthorityServiceClient(conn)
	stream, err := client.WatchPortForwardPolicy(ctx, &controlv1.WatchPortForwardPolicyRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Recv(); err != nil {
		t.Fatalf("receive policy snapshot: %v", err)
	}
	if _, err := client.ReconcilePortForwards(ctx, &controlv1.ReconcilePortForwardsRequest{}); err != nil {
		t.Fatalf("reconcile with policy watch still open: %v", err)
	}
}

// rotateAuthorityTestIdentity writes a new identity over the projected files,
// as kubelet does after cert-manager renews the Secret.
func rotateAuthorityTestIdentity(t *testing.T, certFile, keyFile string) {
	t.Helper()
	rotatedCertFile, rotatedKeyFile := writeAuthorityTestCertificate(t)
	for source, target := range map[string]string{rotatedCertFile: certFile, rotatedKeyFile: keyFile} {
		data, err := os.ReadFile(source)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func authorityTestConfig(certFile, keyFile string) pfconfig.AuthorityConfig {
	return pfconfig.AuthorityConfig{TLSCertFile: certFile, TLSKeyFile: keyFile}
}

func TestAuthorityServerTLSConfig_ReloadsRenewedIdentity(t *testing.T) {
	certFile, keyFile := writeAuthorityTestCertificate(t)
	tlsConfig, err := authorityServerTLSConfig(authorityTestConfig(certFile, keyFile))
	if err != nil {
		t.Fatal(err)
	}
	if !tlsConfig.SessionTicketsDisabled {
		t.Fatal("session resumption would skip the renewed identity")
	}
	initial, err := tlsConfig.GetConfigForClient(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatal(err)
	}
	rotateAuthorityTestIdentity(t, certFile, keyFile)
	renewed, err := tlsConfig.GetConfigForClient(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(initial.Certificates[0].Certificate[0], renewed.Certificates[0].Certificate[0]) {
		t.Fatal("server certificate did not reload after the projected Secret was renewed")
	}
}

func TestAuthorityServerTLSConfig_BrokenIdentityFailsHandshake(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "tls.crt")
	if _, err := authorityServerTLSConfig(authorityTestConfig(missing, missing)); err == nil {
		t.Fatal("a missing identity was accepted at startup")
	}
	certFile, keyFile := writeAuthorityTestCertificate(t)
	tlsConfig, err := authorityServerTLSConfig(authorityTestConfig(certFile, keyFile))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := tlsConfig.GetConfigForClient(&tls.ClientHelloInfo{}); err == nil {
		t.Fatal("a broken identity fell back to the one loaded at startup")
	}
}

// The gRPC listener itself presents the renewed leaf to a new connection: the
// path through credentials.NewTLS, which wraps GetConfigForClient for ALPN h2.
func TestNewPortForwardAuthorityServer_ServesRenewedCertificateWithoutRestart(t *testing.T) {
	certFile, keyFile := writeAuthorityTestCertificate(t)
	runtime := pfconfig.Default()
	runtime.Authority.Enabled = true
	runtime.Authority.TLSCertFile = certFile
	runtime.Authority.TLSKeyFile = keyFile
	runtime.Authority.AllowedNamespace = "vorp"
	runtime.Authority.AllowedServiceAccount = "pf"
	server, err := NewServer(*runtime, &authorityTestService{}, authorityTestEpoch{}, authorityTestReviewer{}, testServerLogger(t))
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan struct{})
	go func() {
		_ = server.server.Serve(listener)
		close(served)
	}()
	t.Cleanup(func() {
		server.Stop()
		_ = listener.Close()
		<-served
	})
	servedLeaf := func() []byte {
		t.Helper()
		// Only the presented leaf is compared here; trust is covered by the
		// authority client tests.
		conn, err := tls.Dial("tcp", listener.Addr().String(), &tls.Config{
			InsecureSkipVerify: true, NextProtos: []string{"h2"}, //nolint:gosec
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()
		return conn.ConnectionState().PeerCertificates[0].Raw
	}
	fileLeaf := func() []byte {
		t.Helper()
		certificate, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			t.Fatal(err)
		}
		return certificate.Certificate[0]
	}

	if !bytes.Equal(servedLeaf(), fileLeaf()) {
		t.Fatal("listener does not present the projected leaf")
	}
	before := fileLeaf()
	rotateAuthorityTestIdentity(t, certFile, keyFile)
	after := servedLeaf()
	if bytes.Equal(after, before) {
		t.Fatal("listener still presents the leaf loaded at startup")
	}
	if !bytes.Equal(after, fileLeaf()) {
		t.Fatal("listener does not present the renewed leaf")
	}
}
