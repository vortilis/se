// tunnel_client_e2e_test.go runs the agent's real tunnel client and Scout's
// real dialer through a gateway replica in the test process: the agent
// connects and becomes ready (its Hello carries the configured name), a
// Kubernetes client's connection is dialed
// through it to a stand-in API, data flows both ways with half-close, a
// renewed certificate hands the connection over without breaking an open
// stream, and SIGTERM refuses new dials while the open stream finishes.
package remoteagent

import (
	"context"
	"errors"
	"io"
	"net"
	"slices"
	"testing"
	"time"

	"vortilis.com/vorpilot/internal/enterprise/agentconfig"
	"vortilis.com/vorpilot/internal/enterprise/agenttunnel/agenttunneltest"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
	"vortilis.com/vorpilot/internal/enterprise/registry"
	"vortilis.com/vorpilot/internal/enterprise/remotecluster"
	"vortilis.com/vorpilot/internal/enterprise/tunnelwire"
	"vortilis.com/vorpilot/internal/kubernetes"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// admitAllTunnels stands in for the access-credential cache that admits a
// hub's tunnel dials: these tests exercise the tunnel itself.
type admitAllTunnels struct{}

func (admitAllTunnels) AuthorizeTunnel(_ string, version registry.AccessCredentialVersion, generation uint64) (registry.AccessCredentialVersion, uint64, error) {
	return version, generation, nil
}

// echoAPI answers every connection with what it reads, then half-closes.
func echoAPI(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
				_ = conn.(*net.TCPConn).CloseWrite()
				_, _ = io.Copy(io.Discard, conn)
			}()
		}
	}()
	return listener.Addr().String()
}

type tunnelE2E struct {
	t       *testing.T
	hub     *agenttunneltest.Hub
	manager *tunnelManager
	dialer  remotecluster.ContextDialer
	stop    context.CancelFunc
	done    chan struct{}
}

func agentIdentity(cert agenttunneltest.Issued) identity {
	return identity{
		InstallationID: "installation", PrivateKeyPEM: cert.KeyPEM, CertificatePEM: cert.CertPEM, AgentCAPEM: []byte("unused"),
		ClusterID: agenttunneltest.ClusterID, RouteHost: agenttunneltest.RouteHost,
		CertificateExpires: cert.Cert.NotAfter, CertificateRenewAfter: cert.Cert.NotAfter.Add(-time.Minute),
		IdentityRevision: 1, LifecycleGeneration: 1,
	}
}

// sinkAPI counts what every connection sends until EOF and reports it.
func sinkAPI(t *testing.T) (string, <-chan int64) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	received := make(chan int64, 4)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				n, _ := io.Copy(io.Discard, conn)
				received <- n
			}()
		}
	}()
	return listener.Addr().String(), received
}

func newTunnelE2E(t *testing.T) *tunnelE2E {
	t.Helper()
	return newTunnelE2EWithAPI(t, echoAPI(t))
}

func newTunnelE2EWithAPI(t *testing.T, apiAddress string) *tunnelE2E {
	t.Helper()
	hub := agenttunneltest.NewHub(t)
	logger, err := logpkg.New(&logpkg.Config{Level: logpkg.LogLevel("ERROR"), Format: "json", Output: "discard"})
	if err != nil {
		t.Fatal(err)
	}
	cfg := *agentconfig.DefaultAgentRuntimeConfig()
	cfg.TunnelEnabled = true
	cfg.TunnelGatewayAddress = hub.AgentAddr
	cfg.TunnelServerName = agenttunneltest.ServerName
	cfg.TunnelCAFile = hub.CAFile
	cfg.RetryInitialDelay = 50 * time.Millisecond
	cfg.RetryMaxDelay = 200 * time.Millisecond
	manager := newTunnelManager(cfg, "instance-1", apiAddress, nil, logger)
	ctx, cancel := context.WithCancel(context.Background())
	e := &tunnelE2E{t: t, hub: hub, manager: manager, stop: cancel, done: make(chan struct{})}
	go func() {
		defer close(e.done)
		manager.run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-e.done
		manager.drain(time.Second)
	})

	scout := *agentconfig.DefaultAgentEnrollmentConfig()
	scout.TunnelEnabled = true
	scout.TunnelAddress = hub.ScoutAddr
	scout.TunnelServerName = agenttunneltest.ServerName
	scout.RegistryClientCertFile, scout.RegistryClientKeyFile, scout.RegistryCAFile = hub.ScoutCertFile, hub.ScoutKeyFile, hub.CAFile
	resolver, err := remotecluster.NewGatewayDialerResolver(scout, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = resolver.Close() })
	resolver.Bind(admitAllTunnels{})
	snapshot := registry.CachedAccessCredential{
		RegistrationUID: "uid-1", AuthorizationGeneration: 1,
		Credential: &controlv1.AgentAccessCredential{
			ClusterId: agenttunneltest.ClusterID, RouteHost: agenttunneltest.RouteHost, ApiPort: 443, AccessRevision: 1,
			IdentityRevision: 1, LifecycleGeneration: 1,
		},
	}
	if e.dialer, err = resolver.ResolveDialer(context.Background(), snapshot, kubernetes.RemoteRestConfigProfileRequest); err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *tunnelE2E) dial() (net.Conn, error) {
	return e.dialer.DialContext(context.Background(), "tcp", net.JoinHostPort(agenttunneltest.RouteHost, "443"))
}

func (e *tunnelE2E) echo(conn net.Conn, message string) {
	e.t.Helper()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte(message)); err != nil {
		e.t.Fatal(err)
	}
	buffer := make([]byte, len(message))
	if _, err := io.ReadFull(conn, buffer); err != nil || string(buffer) != message {
		e.t.Fatalf("echo = %q, %v", buffer, err)
	}
	_ = conn.SetDeadline(time.Time{})
}

func waitUntil(t *testing.T, what string, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestTunnelE2E_DialThroughTheAgent(t *testing.T) {
	e := newTunnelE2E(t)
	if e.manager.ready() {
		t.Fatal("ready before any connection")
	}
	e.manager.adopt(agentIdentity(e.hub.IssueAgent(time.Now().Add(-time.Minute), time.Now().Add(time.Hour))))
	waitUntil(t, "readiness", e.manager.ready)
	conn, err := e.dial()
	if err != nil {
		t.Fatal(err)
	}
	e.echo(conn, "GET /readyz")
	// Half-close: the API sees EOF, finishes its answer and closes too.
	if err := conn.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if rest, err := io.ReadAll(conn); err != nil || len(rest) != 0 {
		t.Fatalf("after close_write = %q, %v; want a clean EOF", rest, err)
	}
	_ = conn.Close()
}

// The agent's configured name travels in Hello, and the hub records it.
func TestTunnelE2E_HelloCarriesTheDisplayName(t *testing.T) {
	e := newTunnelE2E(t)
	// Before adopt: the manager makes no connection without an identity.
	e.manager.cfg.DisplayName = "prod-east"
	e.manager.adopt(agentIdentity(e.hub.IssueAgent(time.Now().Add(-time.Minute), time.Now().Add(time.Hour))))
	waitUntil(t, "readiness", e.manager.ready)
	waitUntil(t, "the name recorded", func() bool { return slices.Contains(e.hub.Store.DisplayNames(), "prod-east") })
}

// A renewed certificate brings a new connection; the stream opened before
// the renewal keeps working, and the old connection closes once it is empty.
func TestTunnelE2E_RenewalHandsOverWithoutBreakingAStream(t *testing.T) {
	e := newTunnelE2E(t)
	e.manager.adopt(agentIdentity(e.hub.IssueAgent(time.Now().Add(-time.Minute), time.Now().Add(time.Hour))))
	waitUntil(t, "readiness", e.manager.ready)
	before, err := e.dial()
	if err != nil {
		t.Fatal(err)
	}
	e.echo(before, "opened before the renewal")
	e.manager.adopt(agentIdentity(e.hub.IssueAgent(time.Now(), time.Now().Add(2*time.Hour))))
	waitUntil(t, "two connections (current and retiring)", func() bool {
		e.manager.mu.Lock()
		defer e.manager.mu.Unlock()
		retiring := 0
		for conn := range e.manager.conns {
			if conn.retiring {
				retiring++
			}
		}
		return len(e.manager.conns) == 2 && retiring == 1
	})
	e.echo(before, "still flowing after the handover")
	after, err := e.dial()
	if err != nil {
		t.Fatal(err)
	}
	e.echo(after, "through the renewed certificate")
	_ = before.Close()
	waitUntil(t, "the retiring connection closed once empty", func() bool {
		e.manager.mu.Lock()
		defer e.manager.mu.Unlock()
		return len(e.manager.conns) == 1
	})
	e.echo(after, "unaffected")
	_ = after.Close()
}

// Close right after the last Write still delivers everything written: the
// stream is cancelled only after the gateway ended it.
func TestTunnelE2E_CloseDeliversWhatWasWritten(t *testing.T) {
	apiAddress, received := sinkAPI(t)
	e := newTunnelE2EWithAPI(t, apiAddress)
	e.manager.adopt(agentIdentity(e.hub.IssueAgent(time.Now().Add(-time.Minute), time.Now().Add(time.Hour))))
	waitUntil(t, "readiness", e.manager.ready)
	conn, err := e.dial()
	if err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, 32*1024)
	const writes = 16
	for range writes {
		if _, err := conn.Write(payload); err != nil {
			t.Fatal(err)
		}
	}
	_ = conn.Close()
	select {
	case n := <-received:
		if n != writes*int64(len(payload)) {
			t.Fatalf("the API received %d of %d bytes", n, writes*len(payload))
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the API never saw the end of the connection")
	}
}

// The gateway's name may resolve to several addresses (dual stack, a load
// balancer in several zones). The one-shot dialer must still try them all:
// "localhost" resolves to ::1 and 127.0.0.1, and the hub listens on IPv4
// only.
func TestTunnelE2E_ConnectsThroughANameWithSeveralAddresses(t *testing.T) {
	hub := agenttunneltest.NewHub(t)
	_, port, err := net.SplitHostPort(hub.AgentAddr)
	if err != nil {
		t.Fatal(err)
	}
	cfg := *agentconfig.DefaultAgentRuntimeConfig()
	cfg.TunnelGatewayAddress = net.JoinHostPort("localhost", port)
	cfg.TunnelServerName = agenttunneltest.ServerName
	cfg.TunnelCAFile = hub.CAFile
	m := newTunnelManager(cfg, "instance-1", echoAPI(t), nil, testLogger(t))
	cert := hub.IssueAgent(time.Now().Add(-time.Minute), time.Now().Add(time.Hour))
	conn, err := m.openConnection(context.Background(), agentIdentity(cert), nil)
	if err != nil {
		t.Fatalf("connect through localhost: %v", err)
	}
	conn.close(errShutdown)
}

// SIGTERM: the agent retires its connections — the gateway refuses new dials
// with NO_AGENT — while an open stream finishes within the drain window.
func TestTunnelE2E_ShutdownDrains(t *testing.T) {
	e := newTunnelE2E(t)
	e.manager.adopt(agentIdentity(e.hub.IssueAgent(time.Now().Add(-time.Minute), time.Now().Add(time.Hour))))
	waitUntil(t, "readiness", e.manager.ready)
	open, err := e.dial()
	if err != nil {
		t.Fatal(err)
	}
	e.stop()
	<-e.done
	drained := make(chan struct{})
	go func() {
		e.manager.drain(5 * time.Second)
		close(drained)
	}()
	waitUntil(t, "the gateway to see the shutdown", func() bool {
		_, err := e.dial()
		return tunnelwire.ReasonOf(err) == tunnelwire.ReasonNoAgent
	})
	if e.manager.ready() {
		t.Fatal("ready while shutting down")
	}
	e.echo(open, "finishing during the drain")
	_ = open.Close()
	select {
	case <-drained:
	case <-time.After(5 * time.Second):
		t.Fatal("the drain did not end once the stream closed")
	}
	if _, err := e.dial(); err == nil {
		t.Fatal("a dial went through after the drain")
	} else if !errors.Is(err, remotecluster.ErrTunnelGatewayUnreachable) && tunnelwire.ReasonOf(err) != tunnelwire.ReasonNoAgent {
		t.Fatalf("dial after the drain = %v", err)
	}
}
