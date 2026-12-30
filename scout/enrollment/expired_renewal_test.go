// expired_renewal_test.go verifies RenewExpiredCertificate: input
// checks before the store, the agent CA key fence, issuance for the proven key
// in the same epoch, an idempotent retry, and the answers to refusals.
package enrollment

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"os"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	agentv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/agent/v1"
	"vortilis.com/vorpilot/internal/enterprise/registry"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

const (
	expiredRenewalCluster      = "rc-expired"
	expiredRenewalInstallation = "installation-identity-0001"
)

var expiredRenewalFingerprint = "k8suid:v1:" + strings.Repeat("a", 64)

type expiredRenewalStore struct {
	enrollmentStore
	renewal  registry.ExpiredRenewal
	err      error
	requests []registry.ExpiredRenewalRequest
	bound    []registry.AgentCertificateRecord
}

func (s *expiredRenewalStore) ExpiredRenewalCandidate(_ context.Context, request registry.ExpiredRenewalRequest) (registry.ExpiredRenewal, error) {
	s.requests = append(s.requests, request)
	return s.renewal, s.err
}

func (s *expiredRenewalStore) BindAgentCertificate(_ context.Context, registration registry.Registration, candidate registry.AgentCertificateRecord, _ int) (registry.AgentCertificateRecord, registry.Registration, error) {
	s.bound = append(s.bound, candidate)
	return candidate, registration, nil
}

type expiredRenewalHarness struct {
	service *Service
	store   *expiredRenewalStore
	caPEM   []byte
	csr     []byte
	key     *ecdsa.PrivateKey
}

func newExpiredRenewalHarness(t *testing.T) *expiredRenewalHarness {
	t.Helper()
	certFile, keyFile, _ := writeAgentCA(t)
	caPEM, err := os.ReadFile(certFile)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := newFileSigner(certFile, keyFile, time.Hour, 16*1024)
	if err != nil {
		t.Fatal(err)
	}
	logger, err := logpkg.New(&logpkg.Config{Level: logpkg.LevelError, Format: "text", Output: os.DevNull})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = logger.Close() })
	csr, key := makeCSR(t, pkix.Name{}, nil)
	store := &expiredRenewalStore{renewal: registry.ExpiredRenewal{
		Registration: registry.Registration{
			ClusterID: expiredRenewalCluster, RouteHost: "r-expired.vorp-agent.svc.cluster.local",
			IdentityRevision: 3, LifecycleGeneration: 4, Phase: registry.RegistrationPhaseActive,
		},
		Record: registry.AgentCertificateRecord{
			IdentityRevision: 3, LifecycleGeneration: 4, PublicKeyHash: "proven", SerialNumber: "1",
			CertificatePEM: []byte("expired"), CABundlePEM: caPEM, ExpiresAt: time.Now().Add(-time.Hour),
		},
	}}
	service := &Service{
		store: store, signer: signer, maxCertificates: 32, expiredRenewalGrace: 90 * 24 * time.Hour,
		sessions: &registry.AgentSessionCoordinator{}, logger: logger,
	}
	return &expiredRenewalHarness{service: service, store: store, caPEM: caPEM, csr: csr, key: key}
}

func (h *expiredRenewalHarness) request() *agentv1.RenewExpiredCertificateRequest {
	return &agentv1.RenewExpiredCertificateRequest{
		ClusterId: expiredRenewalCluster, InstallationId: expiredRenewalInstallation,
		ClusterFingerprint: expiredRenewalFingerprint, CsrDer: h.csr,
	}
}

// The proven key gets a new certificate in the same epoch.
func TestRenewExpiredCertificate_IssuesForTheProvenKeyInTheSameEpoch(t *testing.T) {
	h := newExpiredRenewalHarness(t)
	response, err := h.service.RenewExpiredCertificate(context.Background(), h.request())
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&h.key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	keyHash := sha256.Sum256(spki)
	if len(h.store.requests) != 1 || h.store.requests[0].PublicKeyHash != hex.EncodeToString(keyHash[:]) ||
		h.store.requests[0].Grace != 90*24*time.Hour || h.store.requests[0].InstallationID != expiredRenewalInstallation ||
		h.store.requests[0].ClusterFingerprint != expiredRenewalFingerprint || h.store.requests[0].ClusterID != expiredRenewalCluster {
		t.Fatalf("store requests = %#v", h.store.requests)
	}
	if len(h.store.bound) != 1 || h.store.bound[0].IdentityRevision != 3 || h.store.bound[0].LifecycleGeneration != 4 {
		t.Fatalf("bound = %#v", h.store.bound)
	}
	if response.GetClusterId() != expiredRenewalCluster || response.GetIdentityRevision() != 3 || response.GetLifecycleGeneration() != 4 ||
		!response.GetRenewAfter().AsTime().After(time.Now()) || !response.GetExpiresAt().AsTime().After(response.GetRenewAfter().AsTime()) {
		t.Fatalf("response = %v", response)
	}
	block, _ := pem.Decode(response.GetCertificatePem())
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if !h.key.PublicKey.Equal(leaf.PublicKey) {
		t.Fatal("the new certificate is not for the proven key")
	}
}

// A record from another agent CA key needs explicit recovery.
func TestRenewExpiredCertificate_RefusesAfterAgentCAKeyChange(t *testing.T) {
	h := newExpiredRenewalHarness(t)
	otherCert, _, _ := writeAgentCA(t)
	otherPEM, err := os.ReadFile(otherCert)
	if err != nil {
		t.Fatal(err)
	}
	h.store.renewal.Record.CABundlePEM = otherPEM
	_, err = h.service.RenewExpiredCertificate(context.Background(), h.request())
	if status.Code(err) != codes.FailedPrecondition || !strings.Contains(err.Error(), "explicit recovery") {
		t.Fatalf("error = %v, want FailedPrecondition", err)
	}
	if len(h.store.bound) != 0 {
		t.Fatal("a certificate was bound across a CA key change")
	}
}

// A retry after a success gets the certificate already issued.
func TestRenewExpiredCertificate_RetryReturnsTheCurrentCertificate(t *testing.T) {
	h := newExpiredRenewalHarness(t)
	issued, err := h.service.RenewExpiredCertificate(context.Background(), h.request())
	if err != nil {
		t.Fatal(err)
	}
	h.store.renewal.Current = true
	h.store.renewal.Record = h.store.bound[0]
	retry, err := h.service.RenewExpiredCertificate(context.Background(), h.request())
	if err != nil {
		t.Fatal(err)
	}
	if len(h.store.bound) != 1 || string(retry.GetCertificatePem()) != string(issued.GetCertificatePem()) {
		t.Fatalf("retry issued another certificate: bound %d", len(h.store.bound))
	}
}

// One answer before the key is proven, the reason after it.
func TestRenewExpiredCertificate_RefusalCodes(t *testing.T) {
	for _, tc := range []struct {
		err     error
		code    codes.Code
		message string
	}{
		{registry.ErrInvalidAgentCertificate, codes.Unauthenticated, "agent identity is not recognized"},
		{registry.ErrAgentAccessRevoked, codes.FailedPrecondition, "revoked"},
		{registry.ErrAgentCertificateCurrent, codes.FailedPrecondition, "still valid"},
		{registry.ErrExpiredRenewalDisabled, codes.FailedPrecondition, "disabled"},
		{registry.ErrExpiredRenewalGrace, codes.FailedPrecondition, "grace"},
	} {
		h := newExpiredRenewalHarness(t)
		h.store.err = tc.err
		_, err := h.service.RenewExpiredCertificate(context.Background(), h.request())
		if status.Code(err) != tc.code || !strings.Contains(status.Convert(err).Message(), tc.message) {
			t.Fatalf("%v: error = %v, want %s containing %q", tc.err, err, tc.code, tc.message)
		}
		if len(h.store.bound) != 0 {
			t.Fatalf("%v: a certificate was bound", tc.err)
		}
	}
}

// Malformed input is refused before the store is asked.
func TestRenewExpiredCertificate_ValidatesInputBeforeTheStore(t *testing.T) {
	for name, mutate := range map[string]func(*agentv1.RenewExpiredCertificateRequest){
		"no cluster":         func(r *agentv1.RenewExpiredCertificateRequest) { r.ClusterId = "" },
		"bad fingerprint":    func(r *agentv1.RenewExpiredCertificateRequest) { r.ClusterFingerprint = "k8suid:v1:AB" },
		"short installation": func(r *agentv1.RenewExpiredCertificateRequest) { r.InstallationId = "short" },
		"no CSR":             func(r *agentv1.RenewExpiredCertificateRequest) { r.CsrDer = nil },
		"bad CSR":            func(r *agentv1.RenewExpiredCertificateRequest) { r.CsrDer = []byte("not a CSR") },
	} {
		h := newExpiredRenewalHarness(t)
		request := h.request()
		mutate(request)
		if _, err := h.service.RenewExpiredCertificate(context.Background(), request); status.Code(err) != codes.InvalidArgument {
			t.Fatalf("%s: error = %v, want InvalidArgument", name, err)
		}
		if len(h.store.requests) != 0 {
			t.Fatalf("%s: the store was asked", name)
		}
	}
	h := newExpiredRenewalHarness(t)
	if _, err := h.service.RenewExpiredCertificate(context.Background(), nil); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("nil request error = %v", err)
	}
}
