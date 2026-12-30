// server.go owns the separate TLS-only private PF authority gRPC listener of
// the main Scout. Every replica listens; only the leader serves,
// the others refuse with "not leader" (epoch.go), on which the client opens a
// new connection. MaxConnectionAge recycles connections as a safety net. It
// intentionally does not reuse the public licensing/OIDC/StreamGate chain. The
// server identity is reloaded from its projected Secret files on every new TLS
// handshake, so a renewed certificate is served without a pod restart.
package pfauthority

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"runtime/debug"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/status"
	"vortilis.com/vorpilot/internal/config"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
	"vortilis.com/vorpilot/internal/enterprise/netlimit"
	"vortilis.com/vorpilot/internal/enterprise/pfconfig"
	"vortilis.com/vorpilot/internal/observability/ops"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// grpcDefaultKeepaliveTimeout is grpc-go's server keepalive timeout, which it
// would set as TCP_USER_TIMEOUT itself without the connection bound
// — the same value as the agent registry's listener (gatewayserver).
const grpcDefaultKeepaliveTimeout = 20 * time.Second

// Client keepalive (client.go): scout-pf pings its authority connection, so one
// to a replica that is gone or unreachable — which sends neither "not leader"
// nor GOAWAY — fails within clientKeepaliveTime + clientKeepaliveTimeout
// instead of the kernel's ~15 minutes, and gRPC redials through the Service.
// The listener accepts those pings (keepaliveEnforcementMinTime, well below the
// client's interval so jitter never earns a too_many_pings GOAWAY) — the same
// values as the agent tunnel (tunnelwire).
const (
	clientKeepaliveTime         = 30 * time.Second
	clientKeepaliveTimeout      = 20 * time.Second
	keepaliveEnforcementMinTime = 10 * time.Second
)

// Server is the authority listener, independent from the public GRPCServer.
type Server struct {
	server         *grpc.Server
	address        string
	logger         *logpkg.Logger
	maxConnections int
}

// NewServer builds the isolated internal interceptor chain.
func NewServer(runtime pfconfig.Config, service controlv1.PortForwardAuthorityServiceServer, epoch EpochProvider, reviewer TokenReviewer, log *logpkg.Logger) (*Server, error) {
	cfg := runtime.Authority
	if err := runtime.Validate(config.ProcessRoleDefault); err != nil {
		return nil, fmt.Errorf("invalid port-forward authority server config: %w", err)
	}
	if !cfg.Enabled {
		return nil, fmt.Errorf("port-forward authority listener is disabled")
	}
	if service == nil || epoch == nil || reviewer == nil || log == nil {
		return nil, fmt.Errorf("complete port-forward authority server dependencies are required")
	}
	tlsConfig, err := authorityServerTLSConfig(cfg)
	if err != nil {
		return nil, err
	}
	transport := credentials.NewTLS(tlsConfig)
	authenticator := NewWorkloadAuthenticator(reviewer, cfg.AllowedNamespace, cfg.AllowedServiceAccount, cfg.Audience, cfg.TokenReviewTimeout)
	server := grpc.NewServer(
		grpc.Creds(transport),
		grpc.KeepaliveParams(authorityKeepalive(cfg)),
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{MinTime: keepaliveEnforcementMinTime, PermitWithoutStream: true}),
		grpc.MaxRecvMsgSize(cfg.MaxMessageBytes),
		grpc.MaxSendMsgSize(cfg.MaxMessageBytes),
		// The PF client keeps one policy watch open while reconciling and
		// admitting sessions over the same HTTP/2 connection. Reserve a stream
		// beyond the session cap so the minimum supported cap (1) can progress.
		grpc.MaxConcurrentStreams(uint32(runtime.DataPlane.MaxRemoteSessions+1)),
		grpc.ChainUnaryInterceptor(
			authorityRecoveryUnary(log),
			logpkg.UnaryLoggingInterceptor(log),
			EpochUnaryInterceptor(epoch),
			authenticator.UnaryInterceptor(),
		),
		grpc.ChainStreamInterceptor(
			authorityRecoveryStream(log),
			logpkg.StreamLoggingInterceptor(log),
			EpochStreamInterceptor(epoch),
			authenticator.StreamInterceptor(),
		),
	)
	controlv1.RegisterPortForwardAuthorityServiceServer(server, service)
	return &Server{server: server, address: cfg.ListenAddress, logger: log, maxConnections: runtime.DataPlane.MaxRemoteSessions}, nil
}

// maxConnectionAgeGrace is how long a recycled connection keeps its calls after
// GOAWAY: new calls go over a new connection at once and calls in flight
// finish. The policy feed stays on the old connection for the whole grace and
// is cut at its end; scout-pf reopens it at once (consumer.go).
const maxConnectionAgeGrace = 30 * time.Second

// authorityKeepalive recycles client connections after MaxConnectionAge (0:
// never), so one pinned to a replica that lost leadership cannot outlive it
// unnoticed. The keepalive timeout keeps grpc-go's default.
func authorityKeepalive(cfg pfconfig.AuthorityConfig) keepalive.ServerParameters {
	params := keepalive.ServerParameters{Timeout: grpcDefaultKeepaliveTimeout}
	if cfg.MaxConnectionAge > 0 {
		params.MaxConnectionAge = cfg.MaxConnectionAge
		params.MaxConnectionAgeGrace = maxConnectionAgeGrace
	}
	return params
}

// authorityTLSLoadAttempts covers a read that straddles kubelet's swap of the
// projected ..data symlink: certificate from the old revision, key from the new.
const authorityTLSLoadAttempts = 2

// authorityServerTLSConfig loads the server identity once to fail fast at
// startup, then again for every new TLS handshake. cert-manager
// renews the leaf before it expires and kubelet swaps the projected files;
// loading once kept the old leaf until a restart, and after it expired every
// reconnect of scout-pf failed. Established connections drain on their
// original session. A failed reload fails that handshake: there is no silent
// fallback to the identity loaded earlier. Session tickets are off so every
// connection presents the current identity, as on the registry listener.
func authorityServerTLSConfig(cfg pfconfig.AuthorityConfig) (*tls.Config, error) {
	tlsConfig := &tls.Config{SessionTicketsDisabled: true}
	if err := loadAuthorityServerIdentity(cfg, tlsConfig); err != nil {
		return nil, err
	}
	tlsConfig.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		rotated := tlsConfig.Clone()
		rotated.GetConfigForClient = nil
		if err := loadAuthorityServerIdentity(cfg, rotated); err != nil {
			return nil, err
		}
		return rotated, nil
	}
	return tlsConfig, nil
}

func loadAuthorityServerIdentity(cfg pfconfig.AuthorityConfig, tlsConfig *tls.Config) error {
	var lastErr error
	for range authorityTLSLoadAttempts {
		certificate, err := tls.LoadX509KeyPair(cfg.TLSCertFile, cfg.TLSKeyFile)
		if err != nil {
			lastErr = fmt.Errorf("load port-forward authority TLS identity: %w", err)
			continue
		}
		tlsConfig.Certificates = []tls.Certificate{certificate}
		return nil
	}
	return lastErr
}

// Start serves until ctx cancellation or a listener/server failure.
func (s *Server) Start(ctx context.Context) error {
	listener, err := net.Listen("tcp", s.address)
	if err != nil {
		return fmt.Errorf("listen on port-forward authority address %s: %w", s.address, err)
	}
	listener = netlimit.NewListener(listener, s.maxConnections, netlimit.Options{UserTimeout: grpcDefaultKeepaliveTimeout})
	errCh := make(chan error, 1)
	go func() { errCh <- s.server.Serve(listener) }()
	s.logger.TypedInfof(logpkg.LogTypeGRPC, "Port-forward authority listener started on %s", s.address)
	select {
	case <-ctx.Done():
		s.server.Stop()
		_ = listener.Close()
		<-errCh
		return ctx.Err()
	case serveErr := <-errCh:
		return serveErr
	}
}

// Stop immediately cancels private feeds; callers coordinate graceful app
// shutdown through the service/cache lifecycle before invoking it.
func (s *Server) Stop() {
	if s != nil && s.server != nil {
		s.server.Stop()
	}
}

func authorityRecoveryUnary(log *logpkg.Logger) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (response any, err error) {
		defer func() {
			if recovered := recover(); recovered != nil {
				ops.CountRecoveredPanic("pf_authority")
				log.TypedErrorf(logpkg.LogTypeGRPC, "private authority panic in %s: %v\n%s", info.FullMethod, recovered, debug.Stack())
				err = status.Error(codes.Internal, "internal authority error")
			}
		}()
		return handler(ctx, req)
	}
}

func authorityRecoveryStream(log *logpkg.Logger) grpc.StreamServerInterceptor {
	return func(srv any, stream grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) (err error) {
		defer func() {
			if recovered := recover(); recovered != nil {
				ops.CountRecoveredPanic("pf_authority")
				log.TypedErrorf(logpkg.LogTypeGRPC, "private authority panic in %s: %v\n%s", info.FullMethod, recovered, debug.Stack())
				err = status.Error(codes.Internal, "internal authority error")
			}
		}()
		return handler(srv, stream)
	}
}
