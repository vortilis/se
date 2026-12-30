// listener.go builds the two gRPC servers of the tunnel: agents on one
// listener, Scout on the other.
//
// AGENTS. TLS 1.3 with a current agent certificate; the server certificate and
// the agent CA are read again for every handshake, so a renewed certificate
// or CA bundle applies to new connections without a restart, and established
// ones are untouched. Every accepted connection is tagged with a transport
// handle carried in its AuthInfo: a Data stream is accepted only on the
// transport whose Control stream the dial went out on, and a connection whose
// Hello does not arrive within the hello bound is closed (it holds a slot of
// the connection bound). Agents older than this protocol dial the method of an
// earlier one on this port until they are upgraded; they get Unimplemented with
// no log line per attempt.
//
// SCOUT. The registry listener's TLS: the gateway server identity and the one
// allowed registry client URI.
package agenttunnel

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"vortilis.com/vorpilot/internal/enterprise/gatewayserver"
	agentv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/agent/v1"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
	"vortilis.com/vorpilot/internal/enterprise/netlimit"
	"vortilis.com/vorpilot/internal/enterprise/tunnelwire"
	"vortilis.com/vorpilot/internal/observability/ops"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// transport is one accepted agent connection.
type transport struct {
	raw       net.Conn
	closeOnce sync.Once
	hello     *time.Timer
}

// close ends the connection under gRPC: its streams fail and the slot is
// given back. Closing the raw connection, not the TLS layer, cannot block on
// a peer that stopped reading.
func (t *transport) close() {
	t.closeOnce.Do(func() { _ = t.raw.Close() })
}

// helloReceived disarms the hello bound: it covers only the arrival of Hello;
// admission has a bound of its own.
func (t *transport) helloReceived() { t.hello.Stop() }

// transportInfo is the AuthInfo of an agent connection.
type transportInfo struct {
	credentials.TLSInfo
	transport *transport
}

// transportCredentials tags every accepted agent connection with a transport.
type transportCredentials struct {
	credentials.TransportCredentials
	helloTimeout time.Duration
}

func (c transportCredentials) ServerHandshake(raw net.Conn) (net.Conn, credentials.AuthInfo, error) {
	conn, info, err := c.TransportCredentials.ServerHandshake(raw)
	if err != nil {
		return conn, info, err
	}
	tlsInfo, ok := info.(credentials.TLSInfo)
	if !ok {
		_ = conn.Close()
		return nil, nil, errors.New("agent tunnel connection is not TLS")
	}
	tr := &transport{raw: raw}
	tr.hello = time.AfterFunc(c.helloTimeout, tr.close)
	return &transportConn{Conn: conn, transport: tr}, transportInfo{TLSInfo: tlsInfo, transport: tr}, nil
}

func (c transportCredentials) Clone() credentials.TransportCredentials {
	return transportCredentials{TransportCredentials: c.TransportCredentials.Clone(), helloTimeout: c.helloTimeout}
}

// transportConn stops the hello timer when gRPC closes the connection, so a
// finished connection is not kept reachable until it fires.
type transportConn struct {
	net.Conn
	transport *transport
}

func (c *transportConn) Close() error {
	c.transport.hello.Stop()
	return c.Conn.Close()
}

// transportPeer returns a stream's transport and its verified agent leaf.
func transportPeer(ctx context.Context) (*transport, *x509.Certificate, error) {
	connection, ok := peer.FromContext(ctx)
	if !ok {
		return nil, nil, status.Error(codes.Unauthenticated, "agent TLS identity is required")
	}
	info, ok := connection.AuthInfo.(transportInfo)
	if !ok || len(info.State.VerifiedChains) == 0 || len(info.State.VerifiedChains[0]) == 0 {
		return nil, nil, status.Error(codes.Unauthenticated, "verified agent TLS identity is required")
	}
	return info.transport, info.State.VerifiedChains[0][0], nil
}

// AgentServer builds the agent listener's server.
func (g *Gateway) AgentServer() (*grpc.Server, error) {
	tlsConfig, err := g.agentServerTLSConfig()
	if err != nil {
		return nil, err
	}
	options := append([]grpc.ServerOption{
		grpc.Creds(transportCredentials{TransportCredentials: credentials.NewTLS(tlsConfig), helloTimeout: g.cfg.HelloTimeout}),
		// The listener takes a slot before the handshake.
		grpc.ConnectionTimeout(g.enrollment.AgentHandshakeTimeout),
		grpc.KeepaliveParams(keepalive.ServerParameters{Time: g.enrollment.AgentKeepaliveTime, Timeout: g.enrollment.AgentKeepaliveTimeout}),
		grpc.UnknownServiceHandler(g.refuseUnknownMethod),
		grpc.ChainUnaryInterceptor(ops.UnaryMetricsInterceptor()),
		grpc.ChainStreamInterceptor(ops.StreamMetricsInterceptor()),
	}, tunnelwire.ServerOptions(g.cfg.StreamWindow, uint32(g.cfg.MaxStreamsPerAgentConnection+streamHeadroom))...) //nolint:gosec // validated
	srv := grpc.NewServer(options...)
	agentv1.RegisterAgentTunnelServiceServer(srv, agentService{g: g})
	return srv, nil
}

// ScoutServer builds the Scout listener's server.
func (g *Gateway) ScoutServer() (*grpc.Server, error) {
	tlsConfig, err := gatewayserver.RegistryServerTLSConfig(g.gateway)
	if err != nil {
		return nil, err
	}
	options := append([]grpc.ServerOption{
		grpc.Creds(credentials.NewTLS(tlsConfig)),
		grpc.ConnectionTimeout(g.enrollment.AgentHandshakeTimeout),
		grpc.KeepaliveParams(keepalive.ServerParameters{Time: g.enrollment.AgentKeepaliveTime, Timeout: g.enrollment.AgentKeepaliveTimeout}),
		grpc.ChainUnaryInterceptor(ops.UnaryMetricsInterceptor()),
		grpc.ChainStreamInterceptor(ops.StreamMetricsInterceptor()),
	}, tunnelwire.ServerOptions(g.cfg.StreamWindow, uint32(g.cfg.MaxStreamsPerReplica+streamHeadroom))...) //nolint:gosec // validated
	srv := grpc.NewServer(options...)
	controlv1.RegisterAgentTunnelDialServiceServer(srv, dialService{g: g})
	return srv, nil
}

// streamHeadroom keeps gRPC's own stream bound above the gateway's budgets:
// the Control stream, and Data streams of dials that are being refused.
const streamHeadroom = 64

// ListenAgents opens the agent listener, bounded like the control listener.
func (g *Gateway) ListenAgents() (net.Listener, error) {
	return g.listen(g.cfg.AgentAddress, g.cfg.MaxAgentConnections, "agent")
}

// ListenScout opens the Scout listener.
func (g *Gateway) ListenScout() (net.Listener, error) {
	return g.listen(g.cfg.ScoutAddress, g.gateway.MaxLiveClusters, "Scout")
}

func (g *Gateway) listen(address string, limit int, side string) (net.Listener, error) {
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return nil, fmt.Errorf("listen on the agent tunnel %s address %s: %w", side, address, err)
	}
	g.logger.TypedWithFields(logpkg.LogTypeGRPC, map[string]any{"address": address}).Infof("Agent tunnel %s listener started", side)
	return netlimit.NewListener(listener, limit, netlimit.Options{
		UserTimeout: g.enrollment.AgentKeepaliveTimeout, NotSentLowat: tunnelwire.NotSentLowat,
	}), nil
}

// refuseUnknownMethod answers anything but the tunnel service — in practice
// agents older than this protocol, which retry every few seconds until they
// are upgraded — without a log line per attempt.
func (g *Gateway) refuseUnknownMethod(_ any, stream grpc.ServerStream) error {
	method, _ := grpc.MethodFromServerStream(stream)
	g.logger.TypedWithFields(logpkg.LogTypeGRPC, map[string]any{"method": method}).Debug("Agent tunnel method refused: the agent is older than this hub's tunnel protocol")
	return status.Error(codes.Unimplemented, "this hub's agent tunnel protocol is newer than the agent: upgrade the agent")
}

// agentServerTLSConfig requires a current agent certificate and reloads the
// server identity and the agent CA for every handshake.
func (g *Gateway) agentServerTLSConfig() (*tls.Config, error) {
	configuration := &tls.Config{
		ClientAuth:             tls.RequireAndVerifyClientCert,
		MinVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: true,
	}
	if err := g.loadAgentTLSMaterial(configuration); err != nil {
		return nil, err
	}
	configuration.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		rotated := configuration.Clone()
		rotated.GetConfigForClient = nil
		if err := g.loadAgentTLSMaterial(rotated); err != nil {
			return nil, err
		}
		return rotated, nil
	}
	return configuration, nil
}

func (g *Gateway) loadAgentTLSMaterial(configuration *tls.Config) error {
	certificate, err := tls.LoadX509KeyPair(g.enrollment.BootstrapTLSCertFile, g.enrollment.BootstrapTLSKeyFile)
	if err != nil {
		return fmt.Errorf("load agent tunnel TLS identity: %w", err)
	}
	caPEM, err := os.ReadFile(g.enrollment.AgentCACertFile)
	if err != nil {
		return fmt.Errorf("read agent tunnel client CA: %w", err)
	}
	clientCAs := x509.NewCertPool()
	if !clientCAs.AppendCertsFromPEM(caPEM) {
		return errors.New("agent tunnel client CA contains no certificates")
	}
	configuration.Certificates = []tls.Certificate{certificate}
	configuration.ClientCAs = clientCAs
	return nil
}
