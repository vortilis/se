// client.go implements the TLS 1.3 enrollment, certificate renewal, lifecycle,
// and access-credential RPC client used by the chart-installed remote agent.
package remoteagent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
	"unicode"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
	"vortilis.com/vorpilot/internal/enterprise/agentconfig"
	agentv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/agent/v1"
)

type gatewayClient struct {
	connection *grpc.ClientConn
	client     agentv1.AgentEnrollmentServiceClient
	timeout    time.Duration
}

func dialGateway(cfg agentconfig.AgentRuntimeConfig, current *identity) (*gatewayClient, error) {
	caPEM, err := os.ReadFile(cfg.GatewayCAFile)
	if err != nil {
		return nil, fmt.Errorf("read gateway CA: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("gateway CA file contains no certificates")
	}
	tlsConfig := &tls.Config{
		MinVersion: tls.VersionTLS13,
		RootCAs:    roots,
		ServerName: cfg.GatewayServerName,
	}
	if current != nil {
		certificate, err := tlsIdentity(*current)
		if err != nil {
			return nil, err
		}
		tlsConfig.Certificates = []tls.Certificate{certificate}
	}
	connection, err := grpc.NewClient(
		cfg.GatewayAddress,
		grpc.WithTransportCredentials(credentials.NewTLS(tlsConfig)),
		// WatchLifecycle is an active stream throughout serveIdentity. Idle
		// no-RPC connections must not ping against the server's default policy.
		grpc.WithKeepaliveParams(keepalive.ClientParameters{
			Time: cfg.GatewayKeepaliveTime,
		}),
		grpc.WithDefaultCallOptions(
			grpc.MaxCallRecvMsgSize(cfg.MaxMessageBytes),
			grpc.MaxCallSendMsgSize(cfg.MaxMessageBytes),
		),
	)
	if err != nil {
		return nil, fmt.Errorf("create gateway client: %w", err)
	}
	return &gatewayClient{connection: connection, client: agentv1.NewAgentEnrollmentServiceClient(connection), timeout: cfg.RPCTimeout}, nil
}

func tlsIdentity(current identity) (tls.Certificate, error) {
	certificate, err := tls.X509KeyPair(current.CertificatePEM, current.PrivateKeyPEM)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("load agent TLS identity: %w", err)
	}
	return certificate, nil
}

func (c *gatewayClient) close() {
	if c != nil && c.connection != nil {
		_ = c.connection.Close()
	}
}

func (c *gatewayClient) bootstrap(ctx context.Context, token, fingerprint, displayName string, base identity) (identity, error) {
	keyPEM, csrDER, err := newPrivateKeyAndCSR()
	if err != nil {
		return identity{}, err
	}
	rpcCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	response, err := c.client.Bootstrap(rpcCtx, &agentv1.BootstrapRequest{
		Token: token, InstallationId: base.InstallationID, ClusterFingerprint: fingerprint,
		DisplayName: displayName, CsrDer: csrDER,
	})
	if err != nil {
		return identity{}, fmt.Errorf("bootstrap remote agent: %w", err)
	}
	if response.GetExpiresAt() == nil || response.GetExpiresAt().CheckValid() != nil || !response.GetExpiresAt().AsTime().After(time.Now()) {
		return identity{}, fmt.Errorf("bootstrap returned an invalid certificate expiry")
	}
	renewAfter, err := futureCertificateRenewAfter(response.GetCertificatePem(), time.Time{}, time.Now())
	if err != nil {
		return identity{}, fmt.Errorf("bootstrap returned an invalid certificate renewal schedule: %w", err)
	}
	selected := identity{
		InstallationID: base.InstallationID, PrivateKeyPEM: keyPEM,
		CertificatePEM: append([]byte(nil), response.GetCertificatePem()...), AgentCAPEM: append([]byte(nil), response.GetCaBundlePem()...),
		ClusterID: response.GetClusterId(), RouteHost: response.GetRouteHost(), CertificateExpires: response.GetExpiresAt().AsTime(),
		CertificateRenewAfter: renewAfter,
		IdentityRevision:      response.GetIdentityRevision(), LifecycleGeneration: response.GetLifecycleGeneration(),
	}
	if !selected.hasCertificate(time.Now()) {
		return identity{}, fmt.Errorf("bootstrap returned an incomplete identity")
	}
	if err := validateIdentityCertificate(selected); err != nil {
		return identity{}, fmt.Errorf("bootstrap returned mismatched certificate material: %w", err)
	}
	return selected, nil
}

func (c *gatewayClient) renew(ctx context.Context, current identity) (identity, error) {
	keyPEM, csrDER, err := newPrivateKeyAndCSR()
	if err != nil {
		return identity{}, err
	}
	rpcCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	response, err := c.client.RenewCertificate(rpcCtx, &agentv1.RenewCertificateRequest{CsrDer: csrDER})
	if err != nil {
		return identity{}, fmt.Errorf("renew remote-agent certificate: %w", err)
	}
	return renewedIdentity(current, keyPEM, response)
}

// renewExpired renews a certificate that expired on a connection
// without a client certificate — the expired one would fail the handshake. The
// CSR is signed by the stored key, which proves it; the key stays the same.
func (c *gatewayClient) renewExpired(ctx context.Context, current identity, fingerprint string) (identity, error) {
	csrDER, err := csrForPrivateKey(current.PrivateKeyPEM)
	if err != nil {
		return identity{}, err
	}
	rpcCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	response, err := c.client.RenewExpiredCertificate(rpcCtx, &agentv1.RenewExpiredCertificateRequest{
		ClusterId: current.ClusterID, InstallationId: current.InstallationID, ClusterFingerprint: fingerprint, CsrDer: csrDER,
	})
	if err != nil {
		return identity{}, fmt.Errorf("renew expired remote-agent certificate: %w", err)
	}
	return renewedIdentity(current, current.PrivateKeyPEM, response)
}

// renewal is what both renewal answers carry.
type renewal interface {
	GetClusterId() string
	GetRouteHost() string
	GetCertificatePem() []byte
	GetCaBundlePem() []byte
	GetExpiresAt() *timestamppb.Timestamp
	GetRenewAfter() *timestamppb.Timestamp
	GetIdentityRevision() uint64
	GetLifecycleGeneration() uint64
}

// renewedIdentity checks a renewal answer against the identity it renews: the
// cluster and both epochs unchanged, a future expiry and renewal time, and a
// certificate for keyPEM signed by the returned CA.
func renewedIdentity(current identity, keyPEM []byte, response renewal) (identity, error) {
	if response.GetExpiresAt() == nil || response.GetExpiresAt().CheckValid() != nil || !response.GetExpiresAt().AsTime().After(time.Now()) {
		return identity{}, fmt.Errorf("renewal returned an invalid certificate expiry")
	}
	if response.GetRenewAfter() == nil || response.GetRenewAfter().CheckValid() != nil {
		return identity{}, fmt.Errorf("renewal returned an invalid certificate renewal time")
	}
	if response.GetClusterId() != current.ClusterID || response.GetIdentityRevision() != current.IdentityRevision || response.GetLifecycleGeneration() != current.LifecycleGeneration {
		return identity{}, fmt.Errorf("renewal changed the durable agent identity")
	}
	selected := current
	selected.PrivateKeyPEM = keyPEM
	selected.CertificatePEM = append([]byte(nil), response.GetCertificatePem()...)
	selected.AgentCAPEM = append([]byte(nil), response.GetCaBundlePem()...)
	selected.RouteHost = response.GetRouteHost()
	selected.CertificateExpires = response.GetExpiresAt().AsTime()
	var err error
	selected.CertificateRenewAfter, err = futureCertificateRenewAfter(selected.CertificatePEM, response.GetRenewAfter().AsTime(), time.Now())
	if err != nil {
		return identity{}, fmt.Errorf("renewal returned an invalid certificate renewal schedule: %w", err)
	}
	if err := validateIdentityCertificate(selected); err != nil {
		return identity{}, fmt.Errorf("renewal returned mismatched certificate material: %w", err)
	}
	return selected, nil
}

func futureCertificateRenewAfter(certificatePEM []byte, announced, now time.Time) (time.Time, error) {
	leaf, err := parseCertificatePEM(certificatePEM)
	if err != nil {
		return time.Time{}, err
	}
	if !leaf.NotAfter.After(now) {
		return time.Time{}, fmt.Errorf("agent certificate is already expired")
	}
	selected := announced
	if selected.IsZero() {
		selected, err = derivedCertificateRenewAfter(certificatePEM)
		if err != nil {
			return time.Time{}, err
		}
	}
	if err := validateCertificateRenewAfter(certificatePEM, selected); err != nil {
		return time.Time{}, err
	}
	if !selected.After(now) {
		selected = now.Add(leaf.NotAfter.Sub(now) / 2)
	}
	if !selected.After(now) || !selected.Before(leaf.NotAfter) {
		return time.Time{}, fmt.Errorf("agent certificate has no future renewal window")
	}
	return selected, nil
}

type accessCredential struct {
	APIHost       string
	APIPort       uint32
	TLSServerName string
	CABundlePEM   []byte
	BearerToken   string
	ExpiresAt     time.Time
	Audience      string
}

func (c *gatewayClient) publish(ctx context.Context, credential accessCredential) (*agentv1.PublishAccessCredentialResponse, error) {
	rpcCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	response, err := c.client.PublishAccessCredential(rpcCtx, &agentv1.PublishAccessCredentialRequest{
		ApiHost: credential.APIHost, ApiPort: credential.APIPort, TlsServerName: credential.TLSServerName,
		CaBundlePem: credential.CABundlePEM, BearerToken: credential.BearerToken,
		ExpiresAt: timestamppb.New(credential.ExpiresAt), Audience: credential.Audience,
	})
	if err != nil {
		return nil, fmt.Errorf("publish Kubernetes access credential: %w", err)
	}
	return response, nil
}

func readEnrollmentToken(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read enrollment token: %w", err)
	}
	token := strings.TrimSpace(string(raw))
	if token == "" || len(token) > 256 {
		return "", fmt.Errorf("enrollment token file must contain one token of at most 256 bytes")
	}
	return token, nil
}

func grpcStatus(err error) string {
	if err == nil {
		return ""
	}
	statusValue, ok := status.FromError(err)
	if !ok {
		return err.Error()
	}
	return statusValue.Code().String()
}

// maxLoggedReasonRunes bounds the gateway's status text in an agent log line.
const maxLoggedReasonRunes = 200

// grpcReason is the gateway's status text for a log line: the code
// alone does not tell a spoke operator what to do, the text does ("this agent
// installation was removed; reinstall the agent"). Agent-facing gateway
// statuses carry fixed texts, never a token or a key. Bounded and reduced to
// printable runes so a log line stays one line.
func grpcReason(err error) string {
	statusValue, ok := status.FromError(err)
	if err == nil || !ok {
		return ""
	}
	return printableReason(statusValue.Message())
}

// grpcDescription is the gateway's own status text without the wrapping the
// agent added on the way up ("renew …: rpc error: code = … desc = …"), for
// texts an administrator reads (events.go).
func grpcDescription(err error) string {
	var carrier interface{ GRPCStatus() *status.Status }
	if !errors.As(err, &carrier) {
		return ""
	}
	return printableReason(carrier.GRPCStatus().Message())
}

func printableReason(message string) string {
	var reason strings.Builder
	runes := 0
	for _, char := range strings.ToValidUTF8(message, "?") {
		if runes == maxLoggedReasonRunes {
			reason.WriteString("…")
			break
		}
		// Zl and Zp are U+2028 and U+2029, line breaks to most log viewers.
		if unicode.IsControl(char) || unicode.In(char, unicode.Zl, unicode.Zp) {
			char = ' '
		}
		reason.WriteRune(char)
		runes++
	}
	return reason.String()
}
