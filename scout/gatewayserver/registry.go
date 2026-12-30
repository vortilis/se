// registry.go owns the isolated mTLS remote-cluster registry listener. It is
// intentionally separate from the public Scout gRPC and OIDC surfaces.
package gatewayserver

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/url"
	"os"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"vortilis.com/vorpilot/internal/enterprise/agentconfig"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
	"vortilis.com/vorpilot/internal/enterprise/netlimit"
	"vortilis.com/vorpilot/internal/observability/ops"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// RegistryServer serves only the internal remote-cluster registry API.
type RegistryServer struct {
	server          *grpc.Server
	address         string
	shutdownTimeout time.Duration
	maxConnections  int
	logger          *logpkg.Logger
}

// NewRegistryServer constructs a TLS 1.3 server that requires one exact client
// URI identity from the chart-local CA.
func NewRegistryServer(cfg agentconfig.GatewayConfig, service controlv1.RemoteClusterRegistryServiceServer, logger *logpkg.Logger) (*RegistryServer, error) {
	if service == nil || logger == nil {
		return nil, fmt.Errorf("registry service and logger are required")
	}
	transport, err := registryServerCredentials(cfg)
	if err != nil {
		return nil, err
	}
	server := grpc.NewServer(
		grpc.Creds(transport),
		grpc.MaxRecvMsgSize(cfg.MaxMessageBytes),
		grpc.MaxSendMsgSize(cfg.MaxMessageBytes),
		grpc.MaxConcurrentStreams(uint32(cfg.MaxLiveClusters)),
		grpc.ChainUnaryInterceptor(
			ops.UnaryMetricsInterceptor(),
			privateRecoveryUnary(logger),
			logpkg.UnaryLoggingInterceptor(logger),
		),
		grpc.ChainStreamInterceptor(
			ops.StreamMetricsInterceptor(),
			privateRecoveryStream(logger),
			logpkg.StreamLoggingInterceptor(logger),
		),
	)
	controlv1.RegisterRemoteClusterRegistryServiceServer(server, service)
	return &RegistryServer{
		server:          server,
		address:         cfg.ListenAddress,
		shutdownTimeout: cfg.ShutdownTimeout,
		maxConnections:  cfg.MaxLiveClusters,
		logger:          logger,
	}, nil
}

// grpcDefaultKeepaliveTimeout is grpc-go's server keepalive timeout, which it
// would set as TCP_USER_TIMEOUT itself without the connection bound.
const grpcDefaultKeepaliveTimeout = 20 * time.Second

// Listen opens the bounded listener Serve takes; split from Start so the
// tunnel gateway can run its own staged shutdown (package gateway).
func (s *RegistryServer) Listen() (net.Listener, error) {
	listener, err := net.Listen("tcp", s.address)
	if err != nil {
		return nil, fmt.Errorf("listen on registry address %s: %w", s.address, err)
	}
	s.logger.TypedInfof(logpkg.LogTypeGRPC, "Remote-cluster registry listener started on %s", s.address)
	return netlimit.NewListener(listener, s.maxConnections, netlimit.Options{UserTimeout: grpcDefaultKeepaliveTimeout}), nil
}

// GRPC is the underlying server, for a caller that stages its own shutdown.
func (s *RegistryServer) GRPC() *grpc.Server { return s.server }

// Start serves until cancellation or listener failure and then performs a
// bounded graceful stop.
func (s *RegistryServer) Start(ctx context.Context) error {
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

// Stop drains RPCs until the configured deadline, then cancels them.
func (s *RegistryServer) Stop(ctx context.Context) {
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

func registryServerCredentials(cfg agentconfig.GatewayConfig) (credentials.TransportCredentials, error) {
	tlsConfig, err := registryServerTLSConfig(cfg)
	if err != nil {
		return nil, err
	}
	return credentials.NewTLS(tlsConfig), nil
}

// RegistryServerTLSConfig is the registry listener's TLS: the gateway server
// identity and the one allowed registry client URI. The agent tunnel's Scout
// listener uses the same (package agenttunnel).
func RegistryServerTLSConfig(cfg agentconfig.GatewayConfig) (*tls.Config, error) {
	return registryServerTLSConfig(cfg)
}

// registryServerTLSConfig reloads projected Secret files for every new TLS
// connection. Kubernetes swaps the projected ..data symlink on rotation, so
// existing streams drain on their old TLS session while new handshakes use the
// current server identity and client trust bundle without a pod restart.
func registryServerTLSConfig(cfg agentconfig.GatewayConfig) (*tls.Config, error) {
	allowedURI, err := url.Parse(cfg.AllowedClientURI)
	if err != nil {
		return nil, fmt.Errorf("parse registry client URI: %w", err)
	}
	tlsConfig := &tls.Config{
		ClientAuth:             tls.RequireAndVerifyClientCert,
		MinVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: true,
		VerifyConnection: func(state tls.ConnectionState) error {
			return verifyRegistryClientIdentity(state, allowedURI.String())
		},
	}
	if err := loadRegistryTLSMaterial(cfg, tlsConfig); err != nil {
		return nil, err
	}
	tlsConfig.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		rotated := tlsConfig.Clone()
		rotated.GetConfigForClient = nil
		if err := loadRegistryTLSMaterial(cfg, rotated); err != nil {
			return nil, err
		}
		return rotated, nil
	}
	return tlsConfig, nil
}

func loadRegistryTLSMaterial(cfg agentconfig.GatewayConfig, tlsConfig *tls.Config) error {
	var lastErr error
	for range 2 {
		certificate, err := tls.LoadX509KeyPair(cfg.TLSCertFile, cfg.TLSKeyFile)
		if err != nil {
			lastErr = fmt.Errorf("load registry TLS identity: %w", err)
			continue
		}
		caPEM, err := os.ReadFile(cfg.ClientCAFile)
		if err != nil {
			lastErr = fmt.Errorf("read registry client CA: %w", err)
			continue
		}
		clientCAs := x509.NewCertPool()
		if !clientCAs.AppendCertsFromPEM(caPEM) {
			lastErr = fmt.Errorf("registry client CA contains no certificates")
			continue
		}
		tlsConfig.Certificates = []tls.Certificate{certificate}
		tlsConfig.ClientCAs = clientCAs
		return nil
	}
	return lastErr
}

func verifyRegistryClientIdentity(state tls.ConnectionState, allowedURI string) error {
	if len(state.PeerCertificates) == 0 {
		return fmt.Errorf("registry client certificate is required")
	}
	identities := state.PeerCertificates[0].URIs
	if len(identities) != 1 || identities[0].String() != allowedURI {
		return fmt.Errorf("registry client URI identity is not allowed")
	}
	return nil
}
