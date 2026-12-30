// service_admin_reads.go serves the read-only admin surface over the
// private mTLS registry API: the non-secret token inventory and the public
// parameters a spoke needs for its first vorp-agent Helm install. The public
// OIDC-admin facade (rpc) forwards to these methods.
package registry

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"vortilis.com/vorpilot/internal/enterprise/agentconfig"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
)

const (
	defaultEnrollmentTokenPageSize = 50
	maxEnrollmentTokenPageSize     = 100
	// maxAgentCABundleBytes bounds the CA file read on every call; a CA bundle
	// during rotation is two certificates, far below this.
	maxAgentCABundleBytes = 64 * 1024
)

// AgentInstallSettings are the gateway-side inputs of GetAgentInstallParameters.
// Both files are read on every call, so a renamed ingress host or a rotated CA
// is served without a gateway restart.
type AgentInstallSettings struct {
	InstallFile string
	RouteDomain string
	CACertFile  string
	// EnrollmentRequests: tokens made outside the hub are accepted, as Secrets
	// in RegistryNamespace (kubernetes_enrollment_requests.go).
	EnrollmentRequests bool
	RegistryNamespace  string
}

// WithEnrollmentTokenInventory enables ListEnrollmentTokens.
func WithEnrollmentTokenInventory(inventory EnrollmentTokenInventory) ServiceOption {
	return func(service *Service) error {
		if inventory == nil {
			return fmt.Errorf("enrollment token inventory is required")
		}
		service.tokenInventory = inventory
		return nil
	}
}

// WithAgentInstallSettings enables GetAgentInstallParameters. It needs the
// token limits of WithEnrollmentStore as well.
func WithAgentInstallSettings(settings AgentInstallSettings) ServiceOption {
	return func(service *Service) error {
		if strings.TrimSpace(settings.CACertFile) == "" || strings.TrimSpace(settings.InstallFile) == "" {
			return fmt.Errorf("agent CA certificate and install parameter files are required for install parameters")
		}
		service.install = &settings
		return nil
	}
}

// ListEnrollmentTokens returns one bounded page of the token inventory.
func (s *Service) ListEnrollmentTokens(ctx context.Context, request *controlv1.ListEnrollmentTokensRequest) (*controlv1.ListEnrollmentTokensResponse, error) {
	if s.tokenInventory == nil {
		return nil, status.Error(codes.Unimplemented, "agent enrollment is disabled")
	}
	if request == nil {
		return nil, status.Error(codes.InvalidArgument, "request is required")
	}
	pageSize := int64(defaultEnrollmentTokenPageSize)
	if requested := request.GetPageSize(); requested > 0 {
		if requested > maxEnrollmentTokenPageSize {
			return nil, status.Errorf(codes.InvalidArgument, "page_size must be between 1 and %d", maxEnrollmentTokenPageSize)
		}
		pageSize = int64(requested)
	}
	page, err := s.tokenInventory.ListEnrollmentTokens(ctx, pageSize, request.GetContinueToken())
	if err != nil {
		if isExpiredRevision(err) {
			return nil, status.Error(codes.FailedPrecondition, "token list continue token expired; restart from the first page")
		}
		if apierrors.IsBadRequest(err) {
			// Kubernetes rejects a forged or garbled continue token this way.
			return nil, status.Error(codes.InvalidArgument, "page_token is invalid; restart from the first page")
		}
		return nil, registryStatusError(err)
	}
	if page.Skipped > 0 {
		s.logger.WithField("skipped", page.Skipped).Warn("Enrollment token inventory skipped undecodable token state")
	}
	response := &controlv1.ListEnrollmentTokensResponse{
		Tokens: make([]*controlv1.EnrollmentTokenInfo, 0, len(page.Tokens)), ContinueToken: page.Continue,
	}
	for _, token := range page.Tokens {
		response.Tokens = append(response.Tokens, enrollmentTokenInfoToProto(token))
	}
	return response, nil
}

func enrollmentTokenInfoToProto(token EnrollmentTokenInfo) *controlv1.EnrollmentTokenInfo {
	return &controlv1.EnrollmentTokenInfo{
		TokenId: token.ID, Recovery: token.Kind == EnrollmentTokenKindRecovery,
		RecoveryClusterId: token.RecoveryClusterID, CreatedBy: token.CreatedBy,
		CreatedAt: timestamppb.New(token.CreatedAt), ExpiresAt: timestamppb.New(token.ExpiresAt),
		MaxInstallations: uint32(token.MaxInstallations), UsedInstallations: uint32(token.UsedInstallations),
	}
}

// GetAgentInstallParameters returns the public install values. Missing
// configuration is not an error: the response says ready=false and why, so the
// admin UI can explain it instead of failing.
func (s *Service) GetAgentInstallParameters(_ context.Context, request *controlv1.GetAgentInstallParametersRequest) (*controlv1.GetAgentInstallParametersResponse, error) {
	if s.install == nil || s.enrollment == nil {
		return nil, status.Error(codes.Unimplemented, "agent enrollment is disabled")
	}
	if request == nil {
		return nil, status.Error(codes.InvalidArgument, "request is required")
	}
	install, installErr := agentconfig.LoadAgentInstallFile(s.install.InstallFile)
	if installErr != nil && !errors.Is(installErr, fs.ErrNotExist) {
		s.logger.WithField("error", installErr.Error()).Warn("Agent install parameters file is invalid")
	}
	namespace, clusterDomain := routeDomainNamespace(s.install.RouteDomain)
	response := &controlv1.GetAgentInstallParametersResponse{
		ControlAddress: install.ControlAddress, ControlServerName: install.ControlServerName,
		TunnelAddress: install.TunnelAddress, TunnelServerName: install.TunnelServerName,
		Namespace: namespace, ClusterDomain: clusterDomain, ChartRef: install.ChartRef,
		ImageRepository: install.ImageRepository, ImageTag: install.ImageTag, ImageDigest: install.ImageDigest,
		ImagePullSecrets:          install.ImagePullSecrets,
		TokenDefaultTtlSeconds:    int64(s.tokenDefaultTTL / time.Second),
		TokenMaxTtlSeconds:        int64(s.tokenMaxTTL / time.Second),
		TokenDefaultInstallations: uint32(s.tokenDefaultInstallations),
		TokenMaxInstallations:     uint32(s.tokenMaxInstallations),
		EnrollmentRequestsEnabled: s.install.EnrollmentRequests,
		RegistryNamespace:         s.install.RegistryNamespace,
	}
	caBundle, caErr := readAgentCABundle(s.install.CACertFile)
	response.CaBundlePem = caBundle
	response.UnavailableReason = installUnavailableReason(response, installErr, caErr)
	if caErr != nil {
		s.logger.WithField("error", caErr.Error()).Warn("Agent install parameters: CA bundle unavailable")
	}
	response.Ready = response.UnavailableReason == ""
	return response, nil
}

// installUnavailableReason names the first missing input in the order an
// operator fixes them. Texts are shown to admins verbatim.
func installUnavailableReason(response *controlv1.GetAgentInstallParametersResponse, installErr, caErr error) string {
	switch {
	case errors.Is(installErr, fs.ErrNotExist):
		return "agent install parameters are not configured on this hub"
	case installErr != nil:
		return "agent install parameters on this hub are invalid: " + installErr.Error()
	case response.GetControlAddress() == "" || response.GetTunnelAddress() == "":
		return "agent ingress is not configured on this hub (agents.gateway.ingress control and tunnel hostnames)"
	case response.GetNamespace() == "":
		return "the hub route domain is not <namespace>.svc.<cluster-domain>, so no agent namespace can satisfy it"
	case caErr != nil:
		return "the agent CA certificate is not readable on tunnel-gateway"
	case response.GetChartRef() == "":
		return "the agent chart reference is not configured on this hub (agents.install.chartRef)"
	case response.GetImageRepository() == "":
		return "the agent image is not configured on this hub"
	default:
		return ""
	}
}

// routeDomainNamespace splits <namespace>.svc.<cluster-domain>, the only shape
// the vorp-agent chart accepts for its route hosts.
func routeDomainNamespace(routeDomain string) (string, string) {
	labels := strings.Split(strings.TrimSpace(routeDomain), ".")
	if len(labels) < 3 || labels[0] == "" || labels[1] != "svc" {
		return "", ""
	}
	clusterDomain := strings.Join(labels[2:], ".")
	if clusterDomain == "" {
		return "", ""
	}
	return labels[0], clusterDomain
}

// readAgentCABundle re-encodes only CERTIFICATE blocks, so a misconfigured
// file that also holds the CA key can never leak it through this API. Every
// block must parse as a CA certificate: the bundle goes verbatim into a
// spoke's values file and is what the agent trusts.
func readAgentCABundle(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("open agent CA certificate: %w", err)
	}
	defer func() { _ = file.Close() }()
	raw, err := io.ReadAll(io.LimitReader(file, maxAgentCABundleBytes+1))
	if err != nil {
		return "", fmt.Errorf("read agent CA certificate: %w", err)
	}
	if len(raw) > maxAgentCABundleBytes {
		return "", fmt.Errorf("agent CA certificate file exceeds %d bytes", maxAgentCABundleBytes)
	}
	var bundle strings.Builder
	for rest := raw; ; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			continue
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !certificate.IsCA {
			return "", fmt.Errorf("agent CA certificate file contains a block that is not a CA certificate")
		}
		bundle.Write(pem.EncodeToMemory(block))
	}
	if bundle.Len() == 0 {
		return "", fmt.Errorf("agent CA certificate file contains no certificate")
	}
	return bundle.String(), nil
}
