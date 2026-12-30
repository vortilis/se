// Package agenttunneltest runs one tunnel-gateway replica in a test process:
// real TLS on loopback listeners, a test PKI (agent CA, gateway CA, Scout's
// registry client identity), a real session coordinator and live registry,
// and a fake identity store that authenticates the agent certificates it
// issued. Tests of the gateway, of the agent's tunnel client and of Scout's
// dialer connect to it as the real components do.
package agenttunneltest

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	"vortilis.com/vorpilot/internal/enterprise/agentconfig"
	"vortilis.com/vorpilot/internal/enterprise/agenttunnel"
	"vortilis.com/vorpilot/internal/enterprise/registry"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

const (
	// ClusterID and RouteHost name the one registration of the hub.
	ClusterID = "rc-11111111-2222-3333-4444-555555555555"
	RouteHost = "r-1.vorp-agent.svc.cluster.local"
	// ServerName is the gateway's TLS name on both listeners.
	ServerName = "scout-tunnel-gateway.vorp-system.svc"
	// ClientURI is Scout's registry client identity.
	ClientURI = "spiffe://vortilis.com/scout/registry-client"
	// caKeyHash is the agent CA key hash the fake store reports.
	caKeyHash = "ca-key"
)

// CA issues certificates.
type CA struct {
	t      testing.TB
	key    *ecdsa.PrivateKey
	Cert   *x509.Certificate
	PEM    []byte
	mu     sync.Mutex
	serial int64
}

// NewCA makes a self-signed CA valid around now.
func NewCA(t testing.TB, name string) *CA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &CA{t: t, key: key, Cert: cert, PEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), serial: 1}
}

// Issued is a leaf certificate and its key.
type Issued struct {
	Cert    *x509.Certificate
	CertPEM []byte
	KeyPEM  []byte
}

// Issue makes a leaf; uri and dnsName may be empty.
func (ca *CA) Issue(uri, dnsName string, notBefore, notAfter time.Time, usage x509.ExtKeyUsage) Issued {
	ca.t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		ca.t.Fatal(err)
	}
	ca.mu.Lock()
	ca.serial++
	serial := ca.serial
	ca.mu.Unlock()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "leaf"},
		NotBefore: notBefore, NotAfter: notAfter, ExtKeyUsage: []x509.ExtKeyUsage{usage},
		KeyUsage: x509.KeyUsageDigitalSignature,
	}
	if uri != "" {
		parsed, err := url.Parse(uri)
		if err != nil {
			ca.t.Fatal(err)
		}
		template.URIs = []*url.URL{parsed}
	}
	if dnsName != "" {
		template.DNSNames = []string{dnsName}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.Cert, &key.PublicKey, ca.key)
	if err != nil {
		ca.t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		ca.t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		ca.t.Fatal(err)
	}
	return Issued{
		Cert:    cert,
		CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		KeyPEM:  pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
	}
}

// IdentityStore authenticates the agent certificates the hub issued.
type IdentityStore struct {
	mu           sync.Mutex
	principals   map[string]registry.AgentPrincipal // by serial
	registration registry.Registration
	// Marks records the "agent upgrade required" writes.
	Marks []bool
	// names records the agent display name writes.
	names []string
	// authErr fails and authDelay slows every authentication (SetAuth).
	authErr   error
	authDelay time.Duration
}

// SetAuth makes every authentication take delay and then fail with err (nil:
// succeed as usual), as a slow or failing API would.
func (s *IdentityStore) SetAuth(delay time.Duration, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.authDelay, s.authErr = delay, err
}

func (s *IdentityStore) AuthenticateAgentCertificate(ctx context.Context, certificate *x509.Certificate) (registry.AgentPrincipal, registry.Registration, error) {
	s.mu.Lock()
	delay, failure := s.authDelay, s.authErr
	s.mu.Unlock()
	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return registry.AgentPrincipal{}, registry.Registration{}, ctx.Err()
		}
	}
	if failure != nil {
		return registry.AgentPrincipal{}, registry.Registration{}, failure
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	principal, ok := s.principals[strings.ToLower(certificate.SerialNumber.Text(16))]
	if !ok {
		return registry.AgentPrincipal{}, registry.Registration{}, registry.ErrInvalidAgentCertificate
	}
	return principal, s.registration, nil
}

func (s *IdentityStore) ActivateAgentTunnel(context.Context, registry.AgentPrincipal, string, string) (registry.Registration, error) {
	return s.registration, nil
}

func (s *IdentityStore) SetAgentUpgradeRequired(_ context.Context, _ string, required bool) (bool, error) {
	s.mu.Lock()
	s.Marks = append(s.Marks, required)
	s.mu.Unlock()
	return false, nil
}

func (s *IdentityStore) SetAgentDisplayName(_ context.Context, _ string, name string, _ int64) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.names = append(s.names, name)
	return true, nil
}

// DisplayNames returns the agent display name writes so far.
func (s *IdentityStore) DisplayNames() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.names)
}

// SetAgentDisplayNameRecorded sets the agent's name the registration carries
// and the start time of the process that reported it.
func (s *IdentityStore) SetAgentDisplayNameRecorded(name string, startedAt int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.registration.AgentDisplayName, s.registration.AgentDisplayNameStartedAt = name, startedAt
}

// SetRouteHost sets the route host the registration carries now.
func (s *IdentityStore) SetRouteHost(host string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.registration.RouteHost = host
}

// SetExpiry sets when every issued identity expires by the store's record.
func (s *IdentityStore) SetExpiry(at time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for serial, principal := range s.principals {
		principal.ExpiresAt = at
		s.principals[serial] = principal
	}
}

// MarkCount reports how many mark writes there were and the last value.
func (s *IdentityStore) MarkCount() (int, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.Marks) == 0 {
		return 0, false
	}
	return len(s.Marks), s.Marks[len(s.Marks)-1]
}

// registryStore is the coordinator's view of the durable registry: one
// snapshot, no watch events.
type registryStore struct {
	registration registry.Registration
}

func (s *registryStore) Check(context.Context) error { return nil }
func (s *registryStore) Resolve(context.Context, registry.ResolveRequest) (registry.Registration, bool, error) {
	return registry.Registration{}, false, nil
}
func (s *registryStore) Get(context.Context, string) (registry.Registration, error) {
	return s.registration, nil
}
func (s *registryStore) List(context.Context, registry.ListOptions) (registry.Snapshot, error) {
	return registry.Snapshot{ResourceVersion: "1", Registrations: []registry.Registration{s.registration}}, nil
}
func (s *registryStore) Watch(ctx context.Context, _ string) (watch.Interface, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}
func (s *registryStore) Decode(runtime.Object) (registry.Registration, error) {
	return s.registration, nil
}
func (s *registryStore) Delete(context.Context, string) error { return nil }

// Hub is one gateway replica serving on loopback.
type Hub struct {
	t          testing.TB
	Gateway    *agenttunnel.Gateway
	Store      *IdentityStore
	Sessions   *registry.AgentSessionCoordinator
	Live       *registry.LiveRegistry
	AgentCA    *CA
	GatewayCA  *CA
	AgentAddr  string
	ScoutAddr  string
	GatewayCfg agentconfig.GatewayConfig
	Enrollment agentconfig.AgentEnrollmentConfig
	// CAFile trusts the gateway on both listeners; ScoutCertFile and
	// ScoutKeyFile are Scout's registry client identity.
	CAFile        string
	ScoutCertFile string
	ScoutKeyFile  string
	ScoutCert     Issued
	Dir           string
}

// Option adjusts the hub's settings before it starts.
type Option func(*agentconfig.GatewayConfig, *agentconfig.AgentEnrollmentConfig)

// NewHub starts a gateway replica; t.Cleanup stops it.
func NewHub(t testing.TB, options ...Option) *Hub {
	t.Helper()
	dir := t.TempDir()
	agentCA, gatewayCA := NewCA(t, "agent-ca"), NewCA(t, "gateway-ca")
	now := time.Now()
	agentServer := gatewayCA.Issue("", ServerName, now.Add(-time.Hour), now.Add(24*time.Hour), x509.ExtKeyUsageServerAuth)
	scoutServer := gatewayCA.Issue("", ServerName, now.Add(-time.Hour), now.Add(24*time.Hour), x509.ExtKeyUsageServerAuth)
	scoutClient := gatewayCA.Issue(ClientURI, "", now.Add(-time.Hour), now.Add(24*time.Hour), x509.ExtKeyUsageClientAuth)
	h := &Hub{t: t, AgentCA: agentCA, GatewayCA: gatewayCA, Dir: dir, ScoutCert: scoutClient}
	h.CAFile = h.write("gateway-ca.crt", gatewayCA.PEM)
	h.ScoutCertFile = h.write("scout-client.crt", scoutClient.CertPEM)
	h.ScoutKeyFile = h.write("scout-client.key", scoutClient.KeyPEM)

	gatewayCfg := *agentconfig.DefaultGatewayConfig()
	gatewayCfg.RegistryNamespace = "vorp-system"
	gatewayCfg.TLSCertFile = h.write("scout-server.crt", scoutServer.CertPEM)
	gatewayCfg.TLSKeyFile = h.write("scout-server.key", scoutServer.KeyPEM)
	gatewayCfg.ClientCAFile = h.CAFile
	gatewayCfg.AllowedClientURI = ClientURI
	gatewayCfg.MaxLiveClusters = 16
	gatewayCfg.Tunnel.Enabled = true
	gatewayCfg.Tunnel.AgentAddress = FreeAddress(t)
	gatewayCfg.Tunnel.ScoutAddress = FreeAddress(t)
	gatewayCfg.Tunnel.MaxAgentConnections = 64
	gatewayCfg.Tunnel.ConnectTimeout = 3 * time.Second
	gatewayCfg.Tunnel.DialAckTimeout = time.Second
	enrollment := *agentconfig.DefaultAgentEnrollmentConfig()
	enrollment.BootstrapTLSCertFile = h.write("agent-server.crt", agentServer.CertPEM)
	enrollment.BootstrapTLSKeyFile = h.write("agent-server.key", agentServer.KeyPEM)
	enrollment.AgentCACertFile = h.write("agent-ca.crt", agentCA.PEM)
	for _, option := range options {
		option(&gatewayCfg, &enrollment)
	}
	h.GatewayCfg, h.Enrollment = gatewayCfg, enrollment

	registration := registry.Registration{
		ClusterID: ClusterID, UID: "uid-1", RouteHost: RouteHost, IdentityRevision: 1, LifecycleGeneration: 1,
		Phase: registry.RegistrationPhaseActive,
	}
	h.Store = &IdentityStore{principals: map[string]registry.AgentPrincipal{}, registration: registration}
	sessions, err := registry.NewAgentSessionCoordinator(&registryStore{registration: registration}, 10*time.Millisecond, 16, 16, 16)
	if err != nil {
		t.Fatal(err)
	}
	if err := sessions.Initialize(context.Background()); err != nil {
		t.Fatal(err)
	}
	sessions.ApplyAgentCAKeyHash(caKeyHash)
	h.Sessions = sessions
	if h.Live, err = registry.NewLiveRegistry(16, 16); err != nil {
		t.Fatal(err)
	}
	logger, err := logpkg.New(&logpkg.Config{Level: logpkg.LogLevel("ERROR"), Format: "json", Output: "discard"})
	if err != nil {
		t.Fatal(err)
	}
	if h.Gateway, err = agenttunnel.New(gatewayCfg, enrollment, h.Store, sessions, h.Live, logger); err != nil {
		t.Fatal(err)
	}
	h.start()
	return h
}

func (h *Hub) write(name string, contents []byte) string {
	h.t.Helper()
	path := filepath.Join(h.Dir, name)
	if err := os.WriteFile(path, contents, 0o600); err != nil {
		h.t.Fatal(err)
	}
	return path
}

// IssueAgent issues an agent certificate of the hub's cluster and teaches
// the store its principal.
func (h *Hub) IssueAgent(notBefore, notAfter time.Time) Issued {
	h.t.Helper()
	cert := h.AgentCA.Issue("spiffe://vortilis.com/agent/"+ClusterID, RouteHost, notBefore, notAfter, x509.ExtKeyUsageClientAuth)
	clusterID, publicKeyHash, serial, err := registry.AgentCertificateKey(cert.Cert, time.Now())
	if err != nil {
		h.t.Fatal(err)
	}
	h.Store.mu.Lock()
	h.Store.principals[serial] = registry.AgentPrincipal{
		ClusterID: clusterID, IdentityRevision: 1, LifecycleGeneration: 1, CertificateSerial: serial,
		PublicKeyHash: publicKeyHash, CAKeyHash: caKeyHash, IssuedAt: cert.Cert.NotBefore, ExpiresAt: cert.Cert.NotAfter,
	}
	h.Store.mu.Unlock()
	return cert
}

func (h *Hub) start() {
	h.t.Helper()
	agentServer, err := h.Gateway.AgentServer()
	if err != nil {
		h.t.Fatal(err)
	}
	scoutServer, err := h.Gateway.ScoutServer()
	if err != nil {
		h.t.Fatal(err)
	}
	agentListener, err := h.Gateway.ListenAgents()
	if err != nil {
		h.t.Fatal(err)
	}
	scoutListener, err := h.Gateway.ListenScout()
	if err != nil {
		h.t.Fatal(err)
	}
	h.AgentAddr, h.ScoutAddr = agentListener.Addr().String(), scoutListener.Addr().String()
	go func() { _ = agentServer.Serve(agentListener) }()
	go func() { _ = scoutServer.Serve(scoutListener) }()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.Gateway.RunBackground(ctx)
	}()
	h.t.Cleanup(func() {
		cancel()
		<-done
		h.Gateway.CloseConnections()
		agentServer.Stop()
		scoutServer.Stop()
	})
}

// FreeAddress is a loopback address with a port nothing listens on now.
func FreeAddress(t testing.TB) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	_ = listener.Close()
	return address
}
