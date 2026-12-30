// Package gatewayserver holds the tunnel gateway's private listeners:
// the agent enrollment bootstrap and the remote-cluster registry, each apart from the public
// Scout chain, with their panic recovery.
//
// enrollment.go owns the isolated server-auth TLS bootstrap listener. It is
// separate from both public Scout/OIDC and the internal registry mTLS surface.
package gatewayserver

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"os"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"vortilis.com/vorpilot/internal/enterprise/agentconfig"
	agentv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/agent/v1"
	"vortilis.com/vorpilot/internal/enterprise/netlimit"
	"vortilis.com/vorpilot/internal/observability/ops"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// AgentEnrollmentServer serves bootstrap and the renewal after expiry (no
// client certificate) plus certificate-authenticated agent identity RPCs on one
// isolated TLS surface.
type AgentEnrollmentServer struct {
	server          *grpc.Server
	address         string
	shutdownTimeout time.Duration
	maxConnections  int
	// keepaliveTimeout becomes the sockets' TCP_USER_TIMEOUT.
	keepaliveTimeout time.Duration
	logger           *logpkg.Logger
}

// NewAgentEnrollmentServer builds the separate agent identity TLS surface.
func NewAgentEnrollmentServer(cfg agentconfig.AgentEnrollmentConfig, service agentv1.AgentEnrollmentServiceServer, logger *logpkg.Logger) (*AgentEnrollmentServer, error) {
	if service == nil || logger == nil {
		return nil, fmt.Errorf("agent enrollment service and logger are required")
	}
	tlsConfig, err := agentServerTLSConfig(cfg)
	if err != nil {
		return nil, err
	}
	grpcServer := grpc.NewServer(
		grpc.Creds(boundUnauthenticatedConnections(credentials.NewTLS(tlsConfig), cfg.AgentUnauthenticatedMaxAge, maxUnprovenConnections)),
		grpc.MaxRecvMsgSize(cfg.BootstrapMaxMessageBytes),
		grpc.MaxSendMsgSize(cfg.BootstrapMaxMessageBytes),
		grpc.MaxConcurrentStreams(maxStreamsPerConnection),
		// The listener takes a connection slot before the handshake and may face
		// the network directly: a peer that does not finish the
		// handshake, or carries no call, gives its slot back.
		grpc.ConnectionTimeout(cfg.AgentHandshakeTimeout),
		// A half-open agent control stream leaves within Time+Timeout instead of
		// holding its control-connection slot until TCP gives up.
		grpc.KeepaliveParams(keepalive.ServerParameters{
			Time: cfg.AgentKeepaliveTime, Timeout: cfg.AgentKeepaliveTimeout, MaxConnectionIdle: cfg.AgentControlMaxIdle,
		}),
		// The shared unary logger serializes request objects and would expose the
		// bearer token. The enrollment service emits explicit redacted events.
		grpc.ChainUnaryInterceptor(ops.UnaryMetricsInterceptor(), boundUnprovenCalls(maxUnprovenCalls, unprovenCallTimeout), privateRecoveryUnary(logger)),
		grpc.ChainStreamInterceptor(ops.StreamMetricsInterceptor(), refuseUnprovenStreams, privateRecoveryStream(logger)),
	)
	agentv1.RegisterAgentEnrollmentServiceServer(grpcServer, service)
	return &AgentEnrollmentServer{
		server: grpcServer, address: cfg.BootstrapListenAddress,
		shutdownTimeout: cfg.BootstrapShutdownTimeout,
		maxConnections:  cfg.MaxControlConnections, keepaliveTimeout: cfg.AgentKeepaliveTimeout, logger: logger,
	}, nil
}

// unauthenticatedAgeCredentials closes a control connection whose peer
// presented no client certificate maxAge after the handshake. Such
// a peer may open a call and never send its body: the stream keeps the
// connection out of MaxConnectionIdle and the server sets no deadline, so the
// connection slot would be held for ever. Bootstrap, recovery and the renewal
// after expiry — the only certificate-less callers — make one short
// call each; an agent with a current identity presents its certificate and is
// never cut off. Beyond the capacity of slots a connection without a certificate
// is closed right after its handshake (unproven.go).
type unauthenticatedAgeCredentials struct {
	credentials.TransportCredentials
	maxAge time.Duration
	// slots holds one entry for each open connection without a certificate.
	slots chan struct{}
}

func boundUnauthenticatedConnections(creds credentials.TransportCredentials, maxAge time.Duration, limit int) credentials.TransportCredentials {
	return unauthenticatedAgeCredentials{TransportCredentials: creds, maxAge: maxAge, slots: make(chan struct{}, limit)}
}

// ServerHandshake runs the TLS handshake; a connection without a client
// certificate takes a slot and gets the age limit.
func (c unauthenticatedAgeCredentials) ServerHandshake(raw net.Conn) (net.Conn, credentials.AuthInfo, error) {
	conn, info, err := c.TransportCredentials.ServerHandshake(raw)
	if err != nil || presentedCertificate(info) {
		return conn, info, err
	}
	select {
	case c.slots <- struct{}{}:
	default:
		_ = raw.Close()
		return nil, nil, errTooManyUnprovenConnections
	}
	return newAgedConn(conn, raw, c.maxAge, func() { <-c.slots }), info, nil
}

// Clone keeps the age limit and the slots on a copy of the credentials.
func (c unauthenticatedAgeCredentials) Clone() credentials.TransportCredentials {
	return unauthenticatedAgeCredentials{TransportCredentials: c.TransportCredentials.Clone(), maxAge: c.maxAge, slots: c.slots}
}

// agedConn closes the raw connection under conn after its age; an earlier
// Close stops the timer so a finished connection is not kept reachable until
// then. The timer closes raw, not the TLS layer: crypto/tls's Close first sends
// close_notify under the record write lock, which a peer that stopped reading
// can hold for ever (a pending KeyUpdate reply), while closing raw fails that
// write, ends the transport and frees the connection slot. gRPC closes conn
// itself once its reader fails; closing raw twice is harmless. The first Close
// gives the connection's slot back, before the TLS layer may wait.
type agedConn struct {
	net.Conn
	timer   *time.Timer
	release func()
}

func newAgedConn(conn, raw net.Conn, maxAge time.Duration, release func()) *agedConn {
	aged := &agedConn{Conn: conn, release: sync.OnceFunc(release)}
	aged.timer = time.AfterFunc(maxAge, func() { _ = raw.Close() })
	return aged
}

func (c *agedConn) Close() error {
	c.timer.Stop()
	c.release()
	return c.Conn.Close()
}

func agentServerTLSConfig(cfg agentconfig.AgentEnrollmentConfig) (*tls.Config, error) {
	tlsConfig := &tls.Config{
		ClientAuth:             tls.VerifyClientCertIfGiven,
		MinVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: true,
	}
	if err := loadBootstrapTLSIdentity(cfg, tlsConfig); err != nil {
		return nil, err
	}
	tlsConfig.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		rotated := tlsConfig.Clone()
		rotated.GetConfigForClient = nil
		if err := loadBootstrapTLSIdentity(cfg, rotated); err != nil {
			return nil, err
		}
		return rotated, nil
	}
	return tlsConfig, nil
}

// Listen opens the bounded listener Serve takes; split from Start so the
// tunnel gateway can run its own staged shutdown (package gateway).
func (s *AgentEnrollmentServer) Listen() (net.Listener, error) {
	listener, err := net.Listen("tcp", s.address)
	if err != nil {
		return nil, fmt.Errorf("listen on agent bootstrap address %s: %w", s.address, err)
	}
	s.logger.TypedInfof(logpkg.LogTypeGRPC, "Agent identity listener started on %s", s.address)
	return netlimit.NewListener(listener, s.maxConnections, netlimit.Options{UserTimeout: s.keepaliveTimeout}), nil
}

// GRPC is the underlying server, for a caller that stages its own shutdown.
func (s *AgentEnrollmentServer) GRPC() *grpc.Server { return s.server }

// Start serves until cancellation or listener failure, then drains boundedly.
func (s *AgentEnrollmentServer) Start(ctx context.Context) error {
	listener, err := s.Listen()
	if err != nil {
		return err
	}
	errCh := make(chan error, 1)
	go func() { errCh <- s.server.Serve(listener) }()
	select {
	case <-ctx.Done():
		stopCtx, cancel := context.WithTimeout(context.Background(), s.shutdownTimeout)
		s.Stop(stopCtx)
		cancel()
		_ = listener.Close()
		<-errCh
		return ctx.Err()
	case serveErr := <-errCh:
		return serveErr
	}
}

// Stop drains bootstrap calls until the configured deadline.
func (s *AgentEnrollmentServer) Stop(ctx context.Context) {
	if s == nil || s.server == nil {
		return
	}
	done := make(chan struct{})
	go func() {
		s.server.GracefulStop()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
		s.server.Stop()
		<-done
	}
}

func loadBootstrapTLSIdentity(cfg agentconfig.AgentEnrollmentConfig, tlsConfig *tls.Config) error {
	var lastErr error
	for range 2 {
		certificate, err := tls.LoadX509KeyPair(cfg.BootstrapTLSCertFile, cfg.BootstrapTLSKeyFile)
		if err != nil {
			lastErr = fmt.Errorf("load agent identity TLS certificate: %w", err)
			continue
		}
		caPEM, err := os.ReadFile(cfg.AgentCACertFile)
		if err != nil {
			lastErr = fmt.Errorf("read agent client CA: %w", err)
			continue
		}
		clientCAs := x509.NewCertPool()
		if !clientCAs.AppendCertsFromPEM(caPEM) {
			lastErr = fmt.Errorf("agent client CA contains no certificates")
			continue
		}
		tlsConfig.Certificates = []tls.Certificate{certificate}
		tlsConfig.ClientCAs = clientCAs
		return nil
	}
	return lastErr
}
