// portforward_app_test.go runs hub port-forward's control plane in a real App,
// through the extension with an active test license in place of
// the licensing one:
//   - scout-pf: against a TLS authority, the consumer reconciles and touches
//     and /readyz/port-forward turns READY on the health server while the
//     debug server stays off (the chart's shape); methods outside its allowlist are
//     refused on the real gRPC server; shutdown stops the workers;
//   - main Scout: remote port-forward is enabled — without an identity
//     CreatePortForward(REMOTE) is Unauthenticated, with one it answers a
//     remote session carrying the public server address.
package hub

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"k8s.io/client-go/rest"
	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/app"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
	"vortilis.com/vorpilot/internal/enterprise/pfconfig"
	"vortilis.com/vorpilot/internal/identity"
	"vortilis.com/vorpilot/internal/kubernetes"
	"vortilis.com/vorpilot/internal/service"
)

// activeLicense is an app.License that is always in force (and grants hub
// port-forward), so the tests do not depend on licensing.
type activeLicense struct{ otherLicense }

func (activeLicense) PortForwardAllowed() bool { return true }
func (activeLicense) Blocked() bool            { return false }
func (activeLicense) MaxUsers() int            { return 0 }

// portForwardAppExtension is the Server extension with activeLicense, recording
// the port-forward deps and runtime the App was given.
type portForwardAppExtension struct {
	Extension
	deps    app.PortForwardDeps
	runtime app.PortForwardRuntime
}

func (e *portForwardAppExtension) License(app.LicenseDeps) (app.License, error) {
	return activeLicense{}, nil
}

func (e *portForwardAppExtension) PortForward(deps app.PortForwardDeps) (app.PortForwardRuntime, error) {
	e.deps = deps
	runtime, err := e.Extension.PortForward(deps)
	e.runtime = runtime
	return runtime, err
}

type lifecycleAuthority struct {
	controlv1.UnimplementedPortForwardAuthorityServiceServer
	reconciled chan struct{}
	touched    chan struct{}
}

func (a *lifecycleAuthority) WatchPortForwardPolicy(_ *controlv1.WatchPortForwardPolicyRequest, stream controlv1.PortForwardAuthorityService_WatchPortForwardPolicyServer) error {
	if err := stream.Send(&controlv1.WatchPortForwardPolicyResponse{
		AuthorityEpoch: "lifecycle-epoch", Sequence: 1,
		EventType: &controlv1.WatchPortForwardPolicyResponse_Snapshot{Snapshot: &controlv1.PortForwardPolicySnapshot{DeploymentAllowed: true}},
	}); err != nil {
		return err
	}
	<-stream.Context().Done()
	return stream.Context().Err()
}

func (a *lifecycleAuthority) ReconcilePortForwards(context.Context, *controlv1.ReconcilePortForwardsRequest) (*controlv1.ReconcilePortForwardsResponse, error) {
	select {
	case a.reconciled <- struct{}{}:
	default:
	}
	return &controlv1.ReconcilePortForwardsResponse{AuthorityEpoch: "lifecycle-epoch", SnapshotSequence: 1, DeploymentAllowed: true}, nil
}

func (a *lifecycleAuthority) TouchPortForwards(context.Context, *controlv1.TouchPortForwardsRequest) (*controlv1.TouchPortForwardsResponse, error) {
	select {
	case a.touched <- struct{}{}:
	default:
	}
	return &controlv1.TouchPortForwardsResponse{AuthorityEpoch: "lifecycle-epoch", Sequence: 1}, nil
}

func TestRealApp_PortForwardRoleCompleteLifecycle(t *testing.T) {
	authority := &lifecycleAuthority{reconciled: make(chan struct{}, 1), touched: make(chan struct{}, 1)}
	address, caFile, tokenFile := startLifecycleAuthority(t, authority)

	cfg := app.DefaultConfig()
	cfg.ProcessRole = pfconfig.Role
	cfg.Server.Host, cfg.Server.Port = "127.0.0.1", freePort(t)
	// The chart's shape: readiness on the health server, no debug server.
	cfg.Health.Port = freePort(t)
	cfg.Debug.Enabled, cfg.Debug.Port = false, freePort(t)
	cfg.LicensingRequired = false
	cfg.Lifecycle.ClusterManager.InitialValidationOnDemand = true
	// SCOUT_PF_* is read by the provider from the environment.
	for key, value := range map[string]string{
		"SCOUT_PF_AUTHORITY_ADDRESS":            address,
		"SCOUT_PF_AUTHORITY_CA_FILE":            caFile,
		"SCOUT_PF_AUTHORITY_TLS_SERVER_NAME":    "localhost",
		"SCOUT_PF_AUTHORITY_TOKEN_FILE":         tokenFile,
		"SCOUT_PF_AUTHORITY_RPC_TIMEOUT":        "250ms",
		"SCOUT_PF_AUTHORITY_HEARTBEAT_INTERVAL": "20ms",
		"SCOUT_PF_AUTHORITY_TOUCH_INTERVAL":     "20ms",
		"SCOUT_PF_AUTHORITY_FRESHNESS_TIMEOUT":  "1s",
		"SCOUT_PF_AUTHORITY_DISCONNECT_GRACE":   "1s",
		"SCOUT_PF_AUTHORITY_LEASE_DURATION":     "1s",
	} {
		t.Setenv(key, value)
	}

	log := quietLogger(t)
	ext := &portForwardAppExtension{}
	clusterManager := newTestClusterManager(t, log, cfg)
	application, err := app.NewWithConfigAndExtension(cfg, clusterManager, ext)
	if err != nil {
		t.Fatal(err)
	}
	runtime, ok := ext.runtime.(*portForwardRuntime)
	if !ok || runtime.consumer == nil || runtime.client == nil {
		t.Fatalf("scout-pf runtime = %#v, want the consumer and the authority client", ext.runtime)
	}

	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() { runDone <- application.RunWithContext(ctx) }()
	waitSignal(t, authority.reconciled, "authority reconcile")
	waitSignal(t, authority.touched, "authority touch")
	readyz := fmt.Sprintf("http://127.0.0.1:%d/readyz/port-forward", cfg.Health.Port)
	waitUntil(t, "/readyz/port-forward READY", func() bool { return readiness(readyz) == "READY" })
	if clusterManager.Started() {
		t.Fatal("scout-pf started ClusterManager: its readiness and data path need none")
	}
	if conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", cfg.Debug.Port), time.Second); err == nil {
		_ = conn.Close()
		t.Fatal("the debug port answers with the debug server off")
	}
	requireOnlyPortForwardServed(t, fmt.Sprintf("127.0.0.1:%d", cfg.Server.Port))

	cancel()
	select {
	case err := <-runDone:
		if err != nil {
			t.Fatalf("RunWithContext: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("PF App did not stop after context cancellation")
	}
	if err := application.Shutdown(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-runtime.done:
	default:
		t.Fatal("PF authority consumer did not stop")
	}
}

// requireOnlyPortForwardServed calls methods outside scout-pf's allowlist on
// its real gRPC server: the allowlist the extension puts first in the chain
// refuses them before any other link.
func requireOnlyPortForwardServed(t *testing.T, address string) {
	t.Helper()
	connection, err := grpc.NewClient(address, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = connection.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := pbv1.NewClusterServiceClient(connection).ListClusters(ctx, &pbv1.ListClustersRequest{}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("ListClusters on scout-pf = %v, want FailedPrecondition", err)
	}
	if _, err := pbv1.NewMetaServiceClient(connection).SyncDiagnostics(ctx, &pbv1.DiagnosticsRequest{Nonce: make([]byte, 16)}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("SyncDiagnostics on scout-pf = %v, want FailedPrecondition", err)
	}
}

// newMainScoutApp builds a main Scout (default role) App over one cluster that
// is never contacted, and returns its SessionService.
func newMainScoutApp(t *testing.T) *service.SessionService {
	t.Helper()
	cfg := app.DefaultConfig()
	cfg.LicensingRequired = false
	cm, err := kubernetes.NewClusterManagerWithConfig(&rest.Config{Host: "https://127.0.0.1:1"}, "ctx-a")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cm.Stop() })
	ext := &portForwardAppExtension{}
	application, err := app.NewWithConfigAndExtension(cfg, cm, ext)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = application.Shutdown() })
	if ext.deps.SessionService == nil {
		t.Fatal("the App did not ask for port-forward")
	}
	return ext.deps.SessionService
}

func remoteForward() *pbv1.PortForwardRequest {
	return &pbv1.PortForwardRequest{
		ClusterName: "ctx-a", Namespace: "default", Port: 8080, LocalPort: 18080,
		Target: &pbv1.PortForwardRequest_PodName{PodName: "web"}, ForceMode: pbv1.PortForwardMode_REMOTE,
	}
}

func TestRealApp_MainScoutServesRemotePortForward(t *testing.T) {
	sessions := newMainScoutApp(t)

	_, err := sessions.CreatePortForward(context.Background(), remoteForward())
	if status.Code(err) != codes.Unauthenticated || !strings.Contains(status.Convert(err).Message(), "verified OIDC owner is required") {
		t.Fatalf("remote Create without an identity = %v, want Unauthenticated", err)
	}

	ctx := identity.ContextWithIdentity(context.Background(), "alice@example.test", nil)
	response, err := sessions.CreatePortForward(ctx, remoteForward())
	if err != nil {
		t.Fatalf("remote Create with an identity: %v", err)
	}
	remote := response.GetRemote()
	if remote == nil || remote.GetToken() == "" || remote.GetServerAddress() == "" {
		t.Fatalf("remote Create answered %v, want a remote session with a token and the server address", response)
	}
	if _, err := sessions.CloseSession(ctx, &pbv1.CloseSessionRequest{SessionId: response.GetSessionId()}); err != nil {
		t.Fatalf("close the remote session: %v", err)
	}
}

func readiness(url string) string {
	response, err := http.Get(url) //nolint:gosec,noctx // a test URL on loopback
	if err != nil {
		return ""
	}
	defer func() { _ = response.Body.Close() }()
	body, _ := io.ReadAll(response.Body)
	return strings.TrimSpace(string(body))
}

func freePort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	return listener.Addr().(*net.TCPAddr).Port
}

func waitSignal(t *testing.T, signal <-chan struct{}, name string) {
	t.Helper()
	select {
	case <-signal:
	case <-time.After(10 * time.Second):
		t.Fatalf("timed out waiting for %s", name)
	}
}

// startLifecycleAuthority serves authority over TLS for the test's lifetime
// and returns its address, CA file and a projected-token file.
func startLifecycleAuthority(t *testing.T, authority controlv1.PortForwardAuthorityServiceServer) (string, string, string) {
	t.Helper()
	certFile, keyFile, caFile := writeLifecycleTLS(t)
	certificate, err := credentials.NewServerTLSFromFile(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer(grpc.Creds(certificate))
	controlv1.RegisterPortForwardAuthorityServiceServer(server, authority)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() {
		server.Stop()
		_ = listener.Close()
	})
	tokenFile := filepath.Join(t.TempDir(), "authority.token")
	if err := os.WriteFile(tokenFile, []byte("test-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return listener.Addr().String(), caFile, tokenFile
}

func writeLifecycleTLS(t *testing.T) (string, string, string) {
	t.Helper()
	now := time.Now()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "lifecycle CA"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serverTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	serverDER, err := x509.CreateCertificate(rand.Reader, serverTemplate, caTemplate, &serverKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.pem")
	certFile := filepath.Join(dir, "server.pem")
	keyFile := filepath.Join(dir, "server-key.pem")
	keyDER, err := x509.MarshalECPrivateKey(serverKey)
	if err != nil {
		t.Fatal(err)
	}
	for path, block := range map[string]*pem.Block{
		caFile:   {Type: "CERTIFICATE", Bytes: caDER},
		certFile: {Type: "CERTIFICATE", Bytes: serverDER},
		keyFile:  {Type: "EC PRIVATE KEY", Bytes: keyDER},
	} {
		if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return certFile, keyFile, caFile
}
