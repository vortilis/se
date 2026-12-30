// service_admin_reads_test.go verifies the read-only registry surface:
// token inventory paging bounds and cursor errors, install parameters
// readiness reasons, and that the CA bundle carries only CA certificates.
package registry

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"vortilis.com/vorpilot/internal/enterprise/agentconfig"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
)

type tokenInventoryStub struct {
	pageSize int64
	cursor   string
	page     EnrollmentTokenPage
	err      error
}

func (s *tokenInventoryStub) ListEnrollmentTokens(_ context.Context, pageSize int64, continueToken string) (EnrollmentTokenPage, error) {
	s.pageSize, s.cursor = pageSize, continueToken
	return s.page, s.err
}

func TestService_ListEnrollmentTokensBoundsAndMaps(t *testing.T) {
	store, _, _ := newFakeKubernetesStore(t)
	created := time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)
	inventory := &tokenInventoryStub{page: EnrollmentTokenPage{
		Tokens: []EnrollmentTokenInfo{{
			ID: "t1", Kind: EnrollmentTokenKindStandard, CreatedBy: "admin", CreatedAt: created,
			ExpiresAt: created.Add(time.Hour), MaxInstallations: 5, UsedInstallations: 2,
		}},
		Continue: "next", Skipped: 1,
	}}
	service := newTestRegistryServiceWithOptions(t, store, WithEnrollmentTokenInventory(inventory))

	response, err := service.ListEnrollmentTokens(context.Background(), &controlv1.ListEnrollmentTokensRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if inventory.pageSize != defaultEnrollmentTokenPageSize || response.GetContinueToken() != "next" {
		t.Fatalf("page size = %d, response = %v", inventory.pageSize, response)
	}
	token := response.GetTokens()[0]
	if token.GetTokenId() != "t1" || token.GetRecovery() || token.GetUsedInstallations() != 2 ||
		!token.GetExpiresAt().AsTime().Equal(created.Add(time.Hour)) {
		t.Fatalf("token = %v", token)
	}
	if _, err := service.ListEnrollmentTokens(context.Background(), &controlv1.ListEnrollmentTokensRequest{PageSize: 7, ContinueToken: "c"}); err != nil {
		t.Fatal(err)
	}
	if inventory.pageSize != 7 || inventory.cursor != "c" {
		t.Fatalf("forwarded page size = %d, cursor = %q", inventory.pageSize, inventory.cursor)
	}
	if _, err := service.ListEnrollmentTokens(context.Background(), &controlv1.ListEnrollmentTokensRequest{PageSize: maxEnrollmentTokenPageSize + 1}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("oversized page status = %s", status.Code(err))
	}
	inventory.err = apierrors.NewResourceExpired("continue expired")
	if _, err := service.ListEnrollmentTokens(context.Background(), &controlv1.ListEnrollmentTokensRequest{ContinueToken: "old"}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("expired cursor status = %s", status.Code(err))
	}
	inventory.err = apierrors.NewBadRequest("invalid continue token")
	if _, err := service.ListEnrollmentTokens(context.Background(), &controlv1.ListEnrollmentTokensRequest{ContinueToken: "forged"}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("forged cursor status = %s", status.Code(err))
	}
	disabled := newTestRegistryService(t, store)
	if _, err := disabled.ListEnrollmentTokens(context.Background(), &controlv1.ListEnrollmentTokensRequest{}); status.Code(err) != codes.Unimplemented {
		t.Fatalf("disabled status = %s", status.Code(err))
	}
}

// testCertificateDER issues a throwaway self-signed certificate; isCA picks a
// CA or a leaf, which the CA bundle reader must refuse.
func testCertificateDER(t *testing.T, isCA bool) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "agent-ca-test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: isCA, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func writeAgentCAFile(t *testing.T, blocks ...*pem.Block) string {
	t.Helper()
	var contents []byte
	for _, block := range blocks {
		contents = append(contents, pem.EncodeToMemory(block)...)
	}
	path := filepath.Join(t.TempDir(), "tls.crt")
	if err := os.WriteFile(path, contents, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// writeInstallFile writes the chart's install.json; nil leaves the file absent.
func writeInstallFile(t *testing.T, install *agentconfig.AgentInstallConfig) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "install.json")
	if install == nil {
		return path
	}
	contents, err := json.Marshal(install)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, contents, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func installService(t *testing.T, installFile, routeDomain, caFile string) *Service {
	t.Helper()
	store, _, _ := newFakeKubernetesStore(t)
	enrollment := agentconfig.AgentEnrollmentConfig{
		TokenDefaultTTL: 24 * time.Hour, TokenMaxTTL: 720 * time.Hour, TokenDefaultInstallations: 100, TokenMaxInstallations: 4096,
	}
	return newTestRegistryServiceWithOptions(t, store,
		WithEnrollmentStore(store, enrollment),
		WithAgentInstallSettings(AgentInstallSettings{InstallFile: installFile, RouteDomain: routeDomain, CACertFile: caFile}),
	)
}

func TestService_GetAgentInstallParametersReadyAndCertificatesOnly(t *testing.T) {
	caFile := writeAgentCAFile(t,
		&pem.Block{Type: "CERTIFICATE", Bytes: testCertificateDER(t, true)},
		&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("never-served")},
		&pem.Block{Type: "CERTIFICATE", Bytes: testCertificateDER(t, true)},
	)
	install := agentconfig.AgentInstallConfig{
		ControlAddress: "agents.example.com:443", ControlServerName: "agents.example.com",
		TunnelAddress: "tunnel.example.com:443", TunnelServerName: "tunnel.example.com",
		ChartRef: "oci://registry.example.com/vorp-agent", ImageRepository: "example/scout", ImageTag: "1.2.3",
	}
	installFile := writeInstallFile(t, &install)
	service := installService(t, installFile, "vorp-agent.svc.cluster.local", caFile)
	response, err := service.GetAgentInstallParameters(context.Background(), &controlv1.GetAgentInstallParametersRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if !response.GetReady() || response.GetUnavailableReason() != "" {
		t.Fatalf("not ready: %q", response.GetUnavailableReason())
	}
	if response.GetNamespace() != "vorp-agent" || response.GetClusterDomain() != "cluster.local" ||
		response.GetTokenDefaultTtlSeconds() != 86400 || response.GetTokenMaxInstallations() != 4096 ||
		response.GetChartRef() != install.ChartRef || response.GetTunnelServerName() != "tunnel.example.com" {
		t.Fatalf("response = %v", response)
	}
	if strings.Count(response.GetCaBundlePem(), "BEGIN CERTIFICATE") != 2 || strings.Contains(response.GetCaBundlePem(), "PRIVATE KEY") {
		t.Fatalf("CA bundle = %q", response.GetCaBundlePem())
	}
	// The file is re-read per call: a renamed host is served without restart.
	install.ControlAddress, install.ControlServerName = "agents-new.example.com:443", "agents-new.example.com"
	contents, err := json.Marshal(install)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(installFile, contents, 0o600); err != nil {
		t.Fatal(err)
	}
	response, err = service.GetAgentInstallParameters(context.Background(), &controlv1.GetAgentInstallParametersRequest{})
	if err != nil || response.GetControlServerName() != "agents-new.example.com" {
		t.Fatalf("after rename: %v, %v", response, err)
	}
}

func TestService_GetAgentInstallParametersNameTheRequestsNamespace(t *testing.T) {
	store, _, _ := newFakeKubernetesStore(t)
	for _, enabled := range []bool{false, true} {
		service := newTestRegistryServiceWithOptions(t, store,
			WithEnrollmentStore(store, agentconfig.AgentEnrollmentConfig{TokenDefaultTTL: time.Hour, TokenMaxTTL: time.Hour, TokenDefaultInstallations: 1, TokenMaxInstallations: 1}),
			WithAgentInstallSettings(AgentInstallSettings{
				InstallFile: "absent", CACertFile: "absent", EnrollmentRequests: enabled, RegistryNamespace: "hub-registry",
			}),
		)
		response, err := service.GetAgentInstallParameters(context.Background(), &controlv1.GetAgentInstallParametersRequest{})
		if err != nil || response.GetEnrollmentRequestsEnabled() != enabled || response.GetRegistryNamespace() != "hub-registry" {
			t.Fatalf("enabled %v: %v, %v", enabled, response, err)
		}
	}
}

func TestService_GetAgentInstallParametersExplainsWhatIsMissing(t *testing.T) {
	certificate := writeAgentCAFile(t, &pem.Block{Type: "CERTIFICATE", Bytes: testCertificateDER(t, true)})
	keyOnly := writeAgentCAFile(t, &pem.Block{Type: "PRIVATE KEY", Bytes: []byte("key")})
	leaf := writeAgentCAFile(t, &pem.Block{Type: "CERTIFICATE", Bytes: testCertificateDER(t, false)})
	garbage := writeAgentCAFile(t, &pem.Block{Type: "CERTIFICATE", Bytes: []byte("not der")})
	complete := agentconfig.AgentInstallConfig{
		ControlAddress: "a.example.com:443", ControlServerName: "a.example.com",
		TunnelAddress: "t.example.com:443", TunnelServerName: "t.example.com",
		ChartRef: "vorp-agent", ImageRepository: "example/scout",
	}
	withoutIngress := complete
	withoutIngress.ControlAddress, withoutIngress.ControlServerName = "", ""
	withoutChart := complete
	withoutChart.ChartRef = ""
	withoutImage := complete
	withoutImage.ImageRepository = ""
	invalid := complete
	invalid.ControlServerName = ""
	cases := []struct {
		name        string
		install     *agentconfig.AgentInstallConfig
		routeDomain string
		caFile      string
		want        string
	}{
		{"file absent", nil, "vorp-agent.svc.cluster.local", certificate, "not configured on this hub"},
		{"file invalid", &invalid, "vorp-agent.svc.cluster.local", certificate, "are invalid: control address"},
		{"no ingress", &withoutIngress, "vorp-agent.svc.cluster.local", certificate, "agent ingress is not configured"},
		{"route domain shape", &complete, "tunnel.vortilis.internal", certificate, "route domain"},
		{"CA missing", &complete, "vorp-agent.svc.cluster.local", filepath.Join(t.TempDir(), "absent"), "CA certificate"},
		{"CA without certificate", &complete, "vorp-agent.svc.cluster.local", keyOnly, "CA certificate"},
		{"CA is a leaf", &complete, "vorp-agent.svc.cluster.local", leaf, "CA certificate"},
		{"CA does not parse", &complete, "vorp-agent.svc.cluster.local", garbage, "CA certificate"},
		{"no chart", &withoutChart, "vorp-agent.svc.cluster.local", certificate, "chart reference"},
		{"no image", &withoutImage, "vorp-agent.svc.cluster.local", certificate, "agent image"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			response, err := installService(t, writeInstallFile(t, tc.install), tc.routeDomain, tc.caFile).
				GetAgentInstallParameters(context.Background(), &controlv1.GetAgentInstallParametersRequest{})
			if err != nil {
				t.Fatal(err)
			}
			if response.GetReady() || !strings.Contains(response.GetUnavailableReason(), tc.want) {
				t.Fatalf("ready = %v, reason = %q", response.GetReady(), response.GetUnavailableReason())
			}
			if strings.Contains(response.GetCaBundlePem(), "PRIVATE KEY") {
				t.Fatal("CA bundle carries a key")
			}
		})
	}
}

func TestService_GetAgentInstallParametersDisabled(t *testing.T) {
	store, _, _ := newFakeKubernetesStore(t)
	if _, err := newTestRegistryService(t, store).GetAgentInstallParameters(context.Background(), &controlv1.GetAgentInstallParametersRequest{}); status.Code(err) != codes.Unimplemented {
		t.Fatalf("status = %s", status.Code(err))
	}
}

func TestRouteDomainNamespace(t *testing.T) {
	for _, tc := range []struct{ domain, namespace, clusterDomain string }{
		{"vorp-agent.svc.cluster.local", "vorp-agent", "cluster.local"},
		{"agents.svc.corp.example", "agents", "corp.example"},
		{"tunnel.vortilis.internal", "", ""},
		{"vorp-agent.svc", "", ""},
		{".svc.cluster.local", "", ""},
	} {
		namespace, clusterDomain := routeDomainNamespace(tc.domain)
		if namespace != tc.namespace || clusterDomain != tc.clusterDomain {
			t.Errorf("%q → %q, %q", tc.domain, namespace, clusterDomain)
		}
	}
}
