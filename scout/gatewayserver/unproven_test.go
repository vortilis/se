// unproven_test.go tests what peers without a client certificate may take from
// the agent port, and that an agent with a certificate is served meanwhile.
package gatewayserver

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"os"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"vortilis.com/vorpilot/internal/enterprise/agentconfig"
	agentv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/agent/v1"
)

func peerContext(certificates ...*x509.Certificate) context.Context {
	return peer.NewContext(context.Background(), &peer.Peer{
		AuthInfo: credentials.TLSInfo{State: tls.ConnectionState{PeerCertificates: certificates}},
	})
}

func TestBoundUnprovenCalls_RefusesBeyondTheLimitAndServesAgents(t *testing.T) {
	intercept := boundUnprovenCalls(2, time.Minute)
	entered, release := make(chan struct{}), make(chan struct{})
	finished := make(chan error, 2)
	for range 2 {
		go func() {
			_, err := intercept(peerContext(), nil, nil, func(context.Context, any) (any, error) {
				entered <- struct{}{}
				<-release
				return nil, nil
			})
			finished <- err
		}()
	}
	<-entered
	<-entered

	served := false
	serve := func(context.Context, any) (any, error) { served = true; return "served", nil }
	if _, err := intercept(peerContext(), nil, nil, serve); status.Code(err) != codes.ResourceExhausted || served {
		t.Fatalf("a third call without a certificate: %v (served %v), want ResourceExhausted", err, served)
	}
	if _, err := intercept(context.Background(), nil, nil, serve); status.Code(err) != codes.ResourceExhausted || served {
		t.Fatalf("a call of an unknown peer: %v (served %v), want ResourceExhausted", err, served)
	}
	if response, err := intercept(peerContext(&x509.Certificate{}), nil, nil, serve); err != nil || response != "served" {
		t.Fatalf("a call with a certificate while the limit is reached: %v, %v", response, err)
	}

	close(release)
	for range 2 {
		if err := <-finished; err != nil {
			t.Fatal(err)
		}
	}
	if _, err := intercept(peerContext(), nil, nil, serve); err != nil {
		t.Fatalf("a call after the others ended: %v", err)
	}
}

func TestBoundUnprovenCalls_SetsADeadlineForUnprovenPeersOnly(t *testing.T) {
	intercept := boundUnprovenCalls(1, time.Minute)
	for name, tc := range map[string]struct {
		ctx      context.Context
		deadline bool
	}{
		"no certificate": {peerContext(), true},
		"certificate":    {peerContext(&x509.Certificate{}), false},
	} {
		_, err := intercept(tc.ctx, nil, nil, func(ctx context.Context, _ any) (any, error) {
			if _, ok := ctx.Deadline(); ok != tc.deadline {
				t.Errorf("%s: deadline = %v, want %v", name, ok, tc.deadline)
			}
			return nil, nil
		})
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestUnprovenConnections_AreClosedBeyondTheLimit(t *testing.T) {
	noCertificate := fixedHandshake{info: credentials.TLSInfo{}}
	creds := boundUnauthenticatedConnections(noCertificate, time.Minute, 1)
	handshake := func(creds credentials.TransportCredentials) (net.Conn, net.Conn, error) {
		serverSide, clientSide := net.Pipe()
		t.Cleanup(func() { _ = clientSide.Close(); _ = serverSide.Close() })
		conn, _, err := creds.ServerHandshake(serverSide)
		return conn, clientSide, err
	}
	first, _, err := handshake(creds)
	if err != nil {
		t.Fatal(err)
	}
	// A copy of the credentials shares the limit.
	_, refused, err := handshake(creds.Clone())
	if !errors.Is(err, errTooManyUnprovenConnections) {
		t.Fatalf("a second connection without a certificate: %v", err)
	}
	_ = refused.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := refused.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("the refused connection was left open: %v", err)
	}
	// Closing twice, as gRPC may, gives one slot back.
	_ = first.Close()
	_ = first.Close()
	if _, _, err := handshake(creds); err != nil {
		t.Fatalf("a connection after the first one closed: %v", err)
	}
	if _, _, err := handshake(creds); !errors.Is(err, errTooManyUnprovenConnections) {
		t.Fatalf("closing twice gave two slots back: %v", err)
	}
}

// One connection may not hold many calls whose message never comes, and a peer
// without a certificate gets no stream at all.
func TestAgentEnrollmentServer_BoundsOneConnectionWithoutACertificate(t *testing.T) {
	certFile, keyFile := writeAuthorityTestCertificateNamed(t, "bootstrap.test")
	cfg := *agentconfig.DefaultAgentEnrollmentConfig()
	cfg.Enabled = true
	cfg.BootstrapTLSCertFile = certFile
	cfg.BootstrapTLSKeyFile = keyFile
	cfg.AgentCACertFile = certFile
	address := startLimitedEnrollmentServer(t, cfg, 4)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	watch, err := agentv1.NewAgentEnrollmentServiceClient(dialEnrollmentServer(t, address, certFile, nil)).
		WatchLifecycle(ctx, &agentv1.WatchLifecycleRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := watch.Recv(); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("a stream without a certificate: %v, want Unauthenticated", err)
	}

	client := dialEnrollmentServer(t, address, certFile, nil)
	for range maxStreamsPerConnection {
		hangingBootstrap(t, ctx, client)
	}
	// The client learns the limit from the server's settings and holds the next
	// call back until one of the others ends.
	beyond, stop := context.WithTimeout(ctx, 300*time.Millisecond)
	defer stop()
	_, err = client.NewStream(beyond, &grpc.StreamDesc{ClientStreams: true, ServerStreams: true}, agentv1.AgentEnrollmentService_Bootstrap_FullMethodName)
	if status.Code(err) != codes.DeadlineExceeded {
		t.Fatalf("a call beyond the connection's limit: %v, want it held back", err)
	}
}
