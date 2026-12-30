// client.go provides the narrow rotation-aware mTLS client of the internal
// registry Service: gateway-owned enrollment token administration, the private
// access-credential read/watch surface, and (client_registrations.go) the
// catalog list/watch of durable registrations. Transport limits are set through
// functional options.
package registry

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"vortilis.com/vorpilot/internal/enterprise/agentconfig"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
)

const (
	// defaultClientMaxReceiveMessageBytes equals the largest message the gateway
	// may be configured to send (SCOUT_GATEWAY_MAX_MESSAGE_BYTES upper bound,
	// agentconfig/gateway.go). The grpc-go default of 4 MiB would reject a
	// legal registry page or snapshot chunk from a gateway tuned above it.
	defaultClientMaxReceiveMessageBytes = 16 * 1024 * 1024
	// minClientMaxReceiveMessageBytes mirrors the gateway lower bound: a
	// smaller client limit could reject messages the gateway is allowed to send.
	minClientMaxReceiveMessageBytes = 4 * 1024 * 1024
	// minClientKeepaliveTime is the grpc-go server default
	// EnforcementPolicy.MinTime. The registry listener keeps that default
	// (gatewayserver/registry.go), so a shorter ping interval would earn a
	// GOAWAY too_many_pings and tear down every healthy watch on the connection.
	// This is a protocol-compatibility bound, not a tunable.
	minClientKeepaliveTime = 5 * time.Minute
)

// ClientOption adjusts registry client transport settings. Values come from
// configuration; an invalid value makes NewClient fail instead of silently
// falling back.
type ClientOption func(*clientOptions) error

// clientOptions is the resolved transport configuration. keepalive is nil, no
// client pings, unless WithKeepalive was supplied.
type clientOptions struct {
	maxReceiveMessageBytes int
	keepalive              *keepalive.ClientParameters
}

// WithMaxReceiveMessageBytes overrides the per-message receive limit. It must
// stay within the range the gateway itself accepts for its send limit
// (4 MiB .. 16 MiB).
func WithMaxReceiveMessageBytes(limit int) ClientOption {
	return func(options *clientOptions) error {
		if limit < minClientMaxReceiveMessageBytes || limit > defaultClientMaxReceiveMessageBytes {
			return fmt.Errorf("registry client max receive message bytes must be between %d and %d, got %d",
				minClientMaxReceiveMessageBytes, defaultClientMaxReceiveMessageBytes, limit)
		}
		options.maxReceiveMessageBytes = limit
		return nil
	}
}

// WithKeepalive enables client HTTP/2 pings so a half-open connection under a
// long-lived watch is detected. Pings are sent only while an RPC is active
// (PermitWithoutStream=false), which the default server enforcement policy
// requires. pingTime must be at least the server MinTime (5m); timeout must be
// positive.
func WithKeepalive(pingTime, timeout time.Duration) ClientOption {
	return func(options *clientOptions) error {
		if pingTime < minClientKeepaliveTime {
			return fmt.Errorf("registry client keepalive time must be at least %s, got %s", minClientKeepaliveTime, pingTime)
		}
		if timeout <= 0 {
			return fmt.Errorf("registry client keepalive timeout must be positive, got %s", timeout)
		}
		options.keepalive = &keepalive.ClientParameters{Time: pingTime, Timeout: timeout, PermitWithoutStream: false}
		return nil
	}
}

// resolveClientOptions applies options over the defaults. Nil options are
// skipped, matching NewService.
func resolveClientOptions(options []ClientOption) (clientOptions, error) {
	resolved := clientOptions{maxReceiveMessageBytes: defaultClientMaxReceiveMessageBytes}
	for _, option := range options {
		if option == nil {
			continue
		}
		if err := option(&resolved); err != nil {
			return clientOptions{}, err
		}
	}
	return resolved, nil
}

// dialOptions translates resolved settings into grpc dial options. The receive
// limit is a default call option so every unary page and every stream message
// is bounded identically.
func (o clientOptions) dialOptions() []grpc.DialOption {
	dialOptions := []grpc.DialOption{
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(o.maxReceiveMessageBytes)),
	}
	if o.keepalive != nil {
		dialOptions = append(dialOptions, grpc.WithKeepaliveParams(*o.keepalive))
	}
	return dialOptions
}

// EnrollmentAdminClient is the narrow service-facing seam of the OIDC-admin
// facade: token management, revoke, and the admin reads.
type EnrollmentAdminClient interface {
	CreateEnrollmentToken(context.Context, *controlv1.CreateEnrollmentTokenRequest) (*controlv1.CreateEnrollmentTokenResponse, error)
	CreateAgentRecoveryToken(context.Context, *controlv1.CreateAgentRecoveryTokenRequest) (*controlv1.CreateAgentRecoveryTokenResponse, error)
	RevokeEnrollmentToken(context.Context, *controlv1.RevokeEnrollmentTokenRequest) (*controlv1.RevokeEnrollmentTokenResponse, error)
	RevokeAgentAccess(context.Context, *controlv1.RevokeAgentAccessRequest) (*controlv1.RevokeAgentAccessResponse, error)
	ListEnrollmentTokens(context.Context, *controlv1.ListEnrollmentTokensRequest) (*controlv1.ListEnrollmentTokensResponse, error)
	GetAgentInstallParameters(context.Context) (*controlv1.GetAgentInstallParametersResponse, error)
	GetRegistration(context.Context, string) (*controlv1.GetRegistrationResponse, error)
	RemoveAgentRegistration(context.Context, string) error
	SetRegistrationDisplayName(ctx context.Context, clusterID, displayName string) (*controlv1.RemoteClusterRegistration, error)
}

// AccessCredentialStream is the serial receive side of one resumable private
// access-credential watch. Implementations must unblock Recv when ctx is
// cancelled.
type AccessCredentialStream interface {
	Recv() (*controlv1.WatchAccessCredentialResponse, error)
}

// AccessCredentialSource is the replica-local consumer seam for the private
// registry access contract.
type AccessCredentialSource interface {
	GetAccessCredential(context.Context, string) (*controlv1.GetAccessCredentialResponse, error)
	WatchAccessCredential(context.Context, *controlv1.WatchAccessCredentialRequest) (AccessCredentialStream, error)
}

// Client owns one lazy gRPC connection to the internal registry Service.
type Client struct {
	conn       *grpc.ClientConn
	client     controlv1.RemoteClusterRegistryServiceClient
	rpcTimeout time.Duration
}

// NewClient reloads the projected client identity and CA for every new TLS
// handshake. Existing RPCs drain on their original connection. Without options
// the receive limit is 16 MiB and keepalive pings stay disabled.
func NewClient(cfg agentconfig.AgentEnrollmentConfig, options ...ClientOption) (*Client, error) {
	resolved, err := resolveClientOptions(options)
	if err != nil {
		return nil, err
	}
	tlsConfig := ReloadingClientTLSConfig(cfg.RegistryClientCertFile, cfg.RegistryClientKeyFile, cfg.RegistryCAFile, cfg.RegistryServerName)
	dialOptions := append([]grpc.DialOption{grpc.WithTransportCredentials(credentials.NewTLS(tlsConfig))}, resolved.dialOptions()...)
	conn, err := grpc.NewClient(cfg.RegistryAddress, dialOptions...)
	if err != nil {
		return nil, fmt.Errorf("create registry client: %w", err)
	}
	return &Client{conn: conn, client: controlv1.NewRemoteClusterRegistryServiceClient(conn), rpcTimeout: cfg.RegistryRPCTimeout}, nil
}

// ReloadingClientTLSConfig is the registry client's TLS 1.3: the client
// identity and the CA are read again for every handshake, so a renewed
// certificate or CA applies to new connections without a restart while
// existing ones keep their session. The agent tunnel's Scout side uses it too.
func ReloadingClientTLSConfig(certFile, keyFile, caFile, serverName string) *tls.Config {
	tlsConfig := &tls.Config{
		MinVersion: tls.VersionTLS13, ServerName: serverName,
		SessionTicketsDisabled: true,
		// Verification is performed below with freshly loaded roots. This is not
		// a trust bypass: every handshake runs x509.Verify with DNSName.
		InsecureSkipVerify: true, //nolint:gosec
	}
	tlsConfig.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		certificate, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, fmt.Errorf("load registry client identity: %w", err)
		}
		return &certificate, nil
	}
	tlsConfig.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.PeerCertificates) == 0 {
			return fmt.Errorf("registry server certificate is required")
		}
		caPEM, err := os.ReadFile(caFile)
		if err != nil {
			return fmt.Errorf("read registry CA: %w", err)
		}
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(caPEM) {
			return fmt.Errorf("registry CA contains no certificates")
		}
		intermediates := x509.NewCertPool()
		for _, certificate := range state.PeerCertificates[1:] {
			intermediates.AddCert(certificate)
		}
		_, err = state.PeerCertificates[0].Verify(x509.VerifyOptions{
			Roots: roots, Intermediates: intermediates, DNSName: serverName,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		})
		return err
	}
	return tlsConfig
}

// Close releases the internal client connection.
func (c *Client) Close() error {
	if c == nil || c.conn == nil {
		return nil
	}
	return c.conn.Close()
}

func (c *Client) CreateEnrollmentToken(ctx context.Context, request *controlv1.CreateEnrollmentTokenRequest) (*controlv1.CreateEnrollmentTokenResponse, error) {
	callCtx, cancel := context.WithTimeout(ctx, c.rpcTimeout)
	defer cancel()
	return c.client.CreateEnrollmentToken(callCtx, request)
}

func (c *Client) CreateAgentRecoveryToken(ctx context.Context, request *controlv1.CreateAgentRecoveryTokenRequest) (*controlv1.CreateAgentRecoveryTokenResponse, error) {
	callCtx, cancel := context.WithTimeout(ctx, c.rpcTimeout)
	defer cancel()
	return c.client.CreateAgentRecoveryToken(callCtx, request)
}

func (c *Client) RevokeEnrollmentToken(ctx context.Context, request *controlv1.RevokeEnrollmentTokenRequest) (*controlv1.RevokeEnrollmentTokenResponse, error) {
	callCtx, cancel := context.WithTimeout(ctx, c.rpcTimeout)
	defer cancel()
	return c.client.RevokeEnrollmentToken(callCtx, request)
}

func (c *Client) RevokeAgentAccess(ctx context.Context, request *controlv1.RevokeAgentAccessRequest) (*controlv1.RevokeAgentAccessResponse, error) {
	callCtx, cancel := context.WithTimeout(ctx, c.rpcTimeout)
	defer cancel()
	return c.client.RevokeAgentAccess(callCtx, request)
}

func (c *Client) ListEnrollmentTokens(ctx context.Context, request *controlv1.ListEnrollmentTokensRequest) (*controlv1.ListEnrollmentTokensResponse, error) {
	callCtx, cancel := context.WithTimeout(ctx, c.rpcTimeout)
	defer cancel()
	return c.client.ListEnrollmentTokens(callCtx, request)
}

func (c *Client) GetAgentInstallParameters(ctx context.Context) (*controlv1.GetAgentInstallParametersResponse, error) {
	callCtx, cancel := context.WithTimeout(ctx, c.rpcTimeout)
	defer cancel()
	return c.client.GetAgentInstallParameters(callCtx, &controlv1.GetAgentInstallParametersRequest{})
}

// GetRegistration reads one durable registration, private fields included;
// callers project it before it leaves Scout.
func (c *Client) GetRegistration(ctx context.Context, clusterID string) (*controlv1.GetRegistrationResponse, error) {
	callCtx, cancel := context.WithTimeout(ctx, c.rpcTimeout)
	defer cancel()
	return c.client.GetRegistration(callCtx, &controlv1.GetRegistrationRequest{ClusterId: clusterID})
}

// RemoveAgentRegistration deletes a revoked registration for good.
func (c *Client) RemoveAgentRegistration(ctx context.Context, clusterID string) error {
	callCtx, cancel := context.WithTimeout(ctx, c.rpcTimeout)
	defer cancel()
	_, err := c.client.RemoveAgentRegistration(callCtx, &controlv1.RemoveAgentRegistrationRequest{ClusterId: clusterID})
	return err
}

// SetRegistrationDisplayName sets (non-empty) or clears (empty) the hub's
// override of a registration's display name and returns the registration as
// stored afterwards.
func (c *Client) SetRegistrationDisplayName(ctx context.Context, clusterID, displayName string) (*controlv1.RemoteClusterRegistration, error) {
	callCtx, cancel := context.WithTimeout(ctx, c.rpcTimeout)
	defer cancel()
	response, err := c.client.SetRegistrationDisplayName(callCtx, &controlv1.SetRegistrationDisplayNameRequest{ClusterId: clusterID, DisplayName: displayName})
	if err != nil {
		return nil, err
	}
	return response.GetRegistration(), nil
}

// GetAccessCredential performs a bounded exact-cluster snapshot read.
func (c *Client) GetAccessCredential(ctx context.Context, clusterID string) (*controlv1.GetAccessCredentialResponse, error) {
	callCtx, cancel := context.WithTimeout(ctx, c.rpcTimeout)
	defer cancel()
	return c.client.GetAccessCredential(callCtx, &controlv1.GetAccessCredentialRequest{ClusterId: clusterID})
}

// WatchAccessCredential opens a long-lived resumable stream. The caller owns
// cancellation through ctx; applying the unary RPC timeout here would terminate
// every healthy watch after a few seconds.
func (c *Client) WatchAccessCredential(ctx context.Context, request *controlv1.WatchAccessCredentialRequest) (AccessCredentialStream, error) {
	return c.client.WatchAccessCredential(ctx, request)
}

var _ EnrollmentAdminClient = (*Client)(nil)
var _ AccessCredentialSource = (*Client)(nil)
