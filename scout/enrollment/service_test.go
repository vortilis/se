// service_test.go verifies bootstrap validation and token-accounting order.
package enrollment

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"os"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	clocktesting "k8s.io/utils/clock/testing"
	agentv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/agent/v1"
	"vortilis.com/vorpilot/internal/enterprise/registry"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

type authorizationCountingStore struct {
	enrollmentStore
	authorizationCalls int
}

type certificateAuthenticationStore struct {
	enrollmentStore
	principal    registry.AgentPrincipal
	registration registry.Registration
	published    registry.AccessCredentialInput
	publishedBy  registry.AgentPrincipal
	credential   registry.AccessCredential
}

type caFenceSessionStore struct{}

type caFenceReconcileStore struct {
	enrollmentStore
	hashes          []string
	reconciliations int
	reconcileErr    error
}

func (s *caFenceReconcileStore) SetCurrentAgentCAKeyHash(hash string) {
	s.hashes = append(s.hashes, hash)
}

func (s *caFenceReconcileStore) ReconcileAccessCredentials(context.Context, int64) error {
	s.reconciliations++
	return s.reconcileErr
}

func (*caFenceSessionStore) Check(context.Context) error { return nil }
func (*caFenceSessionStore) Resolve(context.Context, registry.ResolveRequest) (registry.Registration, bool, error) {
	return registry.Registration{}, false, nil
}
func (*caFenceSessionStore) Get(context.Context, string) (registry.Registration, error) {
	return registry.Registration{}, nil
}
func (*caFenceSessionStore) List(context.Context, registry.ListOptions) (registry.Snapshot, error) {
	return registry.Snapshot{ResourceVersion: "1"}, nil
}
func (*caFenceSessionStore) Watch(context.Context, string) (watch.Interface, error) {
	return nil, errors.New("not used")
}
func (*caFenceSessionStore) Decode(runtime.Object) (registry.Registration, error) {
	return registry.Registration{}, nil
}
func (*caFenceSessionStore) Delete(context.Context, string) error { return nil }

func (s *certificateAuthenticationStore) AuthenticateAgentCertificate(context.Context, *x509.Certificate) (registry.AgentPrincipal, registry.Registration, error) {
	return s.principal, s.registration, nil
}

func (s *certificateAuthenticationStore) PublishAccessCredential(_ context.Context, principal registry.AgentPrincipal, input registry.AccessCredentialInput) (registry.AccessCredential, error) {
	s.published, s.publishedBy = input, principal
	return s.credential, nil
}

func TestPublishAccessCredentialUsesAuthenticatedCertificateIdentity(t *testing.T) {
	certFile, _, _ := writeAgentCA(t)
	signer := &fileSigner{caCertFile: certFile}
	caHash, err := signer.currentCAPublicKeyHash()
	if err != nil {
		t.Fatal(err)
	}
	expiresAt := time.Now().Add(time.Hour).UTC()
	store := &certificateAuthenticationStore{
		principal: registry.AgentPrincipal{
			ClusterID: "rc-agent", IdentityRevision: 3, LifecycleGeneration: 4,
			CertificateSerial: "1", PublicKeyHash: "leaf", CAKeyHash: caHash, ExpiresAt: expiresAt,
		},
		registration: registry.Registration{
			ClusterID: "rc-agent", IdentityRevision: 3, LifecycleGeneration: 4, Phase: registry.RegistrationPhasePending,
		},
		credential: registry.AccessCredential{
			ClusterID: "rc-agent", AccessRevision: 7, IdentityRevision: 3,
			LifecycleGeneration: 4, ExpiresAt: expiresAt,
		},
	}
	service := &Service{store: store, signer: signer, sessions: &registry.AgentSessionCoordinator{}}
	certificate := &x509.Certificate{Raw: []byte("agent-leaf")}
	ctx := peer.NewContext(context.Background(), &peer.Peer{AuthInfo: credentials.TLSInfo{State: tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{certificate}, VerifiedChains: [][]*x509.Certificate{{certificate}},
	}}})
	response, err := service.PublishAccessCredential(ctx, &agentv1.PublishAccessCredentialRequest{
		ApiHost: "kubernetes.default.svc", ApiPort: 443, TlsServerName: "kubernetes.default.svc",
		CaBundlePem: []byte("ca"), BearerToken: "token", ExpiresAt: timestamppb.New(expiresAt), Audience: "kubernetes",
	})
	if err != nil {
		t.Fatal(err)
	}
	if response.GetClusterId() != "rc-agent" || response.GetAccessRevision() != 7 || store.published.BearerToken != "token" {
		t.Fatalf("publish response = %#v, input = %#v", response, store.published)
	}
	if store.publishedBy != store.principal {
		t.Fatalf("published for %#v, want the certificate's %#v", store.publishedBy, store.principal)
	}
}

func TestSessionExpiryTimerUsesInjectedClock(t *testing.T) {
	now := time.Date(2026, 9, 24, 12, 0, 0, 0, time.UTC)
	fakeClock := clocktesting.NewFakeClock(now)
	service := &Service{clock: fakeClock}
	timer, err := service.sessionExpiryTimer(registry.AgentPrincipal{ExpiresAt: now.Add(time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	defer timer.Stop()
	fakeClock.Step(59 * time.Second)
	select {
	case <-timer.C():
		t.Fatal("session expired before certificate NotAfter")
	default:
	}
	fakeClock.Step(time.Second)
	select {
	case <-timer.C():
	case <-time.After(time.Second):
		t.Fatal("session did not expire at certificate NotAfter")
	}
	if _, err := service.sessionExpiryTimer(registry.AgentPrincipal{ExpiresAt: now}); err != registry.ErrInvalidAgentCertificate {
		t.Fatalf("expired principal timer error = %v", err)
	}
}

func TestAuthenticateCertificateRejectsEstablishedConnectionAfterCAKeyChange(t *testing.T) {
	certFile, _, _ := writeAgentCA(t)
	signer := &fileSigner{caCertFile: certFile}
	currentHash, err := signer.currentCAPublicKeyHash()
	if err != nil {
		t.Fatal(err)
	}
	store := &certificateAuthenticationStore{
		principal: registry.AgentPrincipal{
			ClusterID: "cluster-a", IdentityRevision: 1, LifecycleGeneration: 1,
			CertificateSerial: "1", PublicKeyHash: "leaf", CAKeyHash: currentHash, ExpiresAt: time.Now().Add(time.Hour),
		},
		registration: registry.Registration{ClusterID: "cluster-a", IdentityRevision: 1, LifecycleGeneration: 1, Phase: registry.RegistrationPhaseActive},
	}
	service := &Service{store: store, signer: signer, sessions: &registry.AgentSessionCoordinator{}}
	if _, _, err := service.authenticateCertificate(context.Background(), &x509.Certificate{}); err != nil {
		t.Fatalf("current CA key authentication failed: %v", err)
	}
	store.principal.CAKeyHash = "superseded-ca-key"
	if _, _, err := service.authenticateCertificate(context.Background(), &x509.Certificate{}); !errors.Is(err, registry.ErrAgentCAKeyChanged) {
		t.Fatalf("superseded CA key authentication error = %v", err)
	}
}

func TestRunAgentCAKeyFencePublishesInitialReadBeforeMonitorLoop(t *testing.T) {
	certFile, _, _ := writeAgentCA(t)
	oldHash, err := (&fileSigner{caCertFile: certFile}).currentCAPublicKeyHash()
	if err != nil {
		t.Fatal(err)
	}
	coordinator, err := registry.NewAgentSessionCoordinator(&caFenceSessionStore{}, time.Second, 10, 2, 2)
	if err != nil {
		t.Fatal(err)
	}
	if err := coordinator.Initialize(context.Background()); err != nil {
		t.Fatal(err)
	}
	coordinator.ApplyAgentCAKeyHash(oldHash)
	principal := registry.AgentPrincipal{
		ClusterID: "cluster-a", IdentityRevision: 1, LifecycleGeneration: 1,
		CertificateSerial: "1", PublicKeyHash: "leaf", CAKeyHash: oldHash, ExpiresAt: time.Now().Add(time.Hour),
	}
	session, err := coordinator.Admit(context.Background(), principal, "instance-a", func(context.Context) (registry.AgentPrincipal, registry.Registration, error) {
		return principal, registry.Registration{
			ClusterID: "cluster-a", IdentityRevision: 1, LifecycleGeneration: 1, Phase: registry.RegistrationPhaseActive,
		}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	replacementKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certFile, testCAPEM(t, replacementKey, 99), 0o600); err != nil {
		t.Fatal(err)
	}
	service := &Service{signer: &fileSigner{caCertFile: certFile}, sessions: coordinator}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := service.RunAgentCAKeyFence(ctx, time.Second, 10); !errors.Is(err, context.Canceled) {
		t.Fatalf("RunAgentCAKeyFence() error = %v", err)
	}
	select {
	case <-session.Done():
		if !errors.Is(session.Err(), registry.ErrAgentCAKeyChanged) {
			t.Fatalf("initial replacement cause = %v", session.Err())
		}
	case <-time.After(time.Second):
		t.Fatal("initial replacement CA read left the old session open")
	}
	if _, err := coordinator.Admit(context.Background(), principal, "late-old-ca", func(context.Context) (registry.AgentPrincipal, registry.Registration, error) {
		return principal, registry.Registration{ClusterID: "cluster-a", IdentityRevision: 1, LifecycleGeneration: 1, Phase: registry.RegistrationPhaseActive}, nil
	}); !errors.Is(err, registry.ErrAgentCAKeyChanged) {
		t.Fatalf("late old-CA admission error = %v", err)
	}
}

func TestRefreshAgentCAKeyFenceRestoresAppliedFenceAfterFailedReplacementRollback(t *testing.T) {
	certFile, _, _ := writeAgentCA(t)
	signer := &fileSigner{caCertFile: certFile}
	originalHash, err := signer.currentCAPublicKeyHash()
	if err != nil {
		t.Fatal(err)
	}
	originalPEM, err := os.ReadFile(certFile)
	if err != nil {
		t.Fatal(err)
	}
	replacementKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certFile, testCAPEM(t, replacementKey, 101), 0o600); err != nil {
		t.Fatal(err)
	}
	replacementHash, err := signer.currentCAPublicKeyHash()
	if err != nil {
		t.Fatal(err)
	}
	store := &caFenceReconcileStore{reconcileErr: errors.New("transient reconciliation failure")}
	logger, err := logpkg.New(&logpkg.Config{Level: logpkg.LevelError, Format: "text", Output: os.DevNull})
	if err != nil {
		t.Fatal(err)
	}
	service := &Service{store: store, signer: signer, sessions: &registry.AgentSessionCoordinator{}, logger: logger}
	if reconciled := service.refreshAgentCAKeyFence(context.Background(), originalHash, 10); reconciled != originalHash {
		t.Fatalf("failed replacement returned watermark %q, want %q", reconciled, originalHash)
	}
	if len(store.hashes) != 1 || store.hashes[0] != replacementHash || store.reconciliations != 1 {
		t.Fatalf("failed replacement state = hashes %#v, reconciliations %d", store.hashes, store.reconciliations)
	}

	if err := os.WriteFile(certFile, originalPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	store.reconcileErr = nil
	if reconciled := service.refreshAgentCAKeyFence(context.Background(), originalHash, 10); reconciled != originalHash {
		t.Fatalf("rollback returned watermark %q, want %q", reconciled, originalHash)
	}
	if len(store.hashes) != 2 || store.hashes[1] != originalHash {
		t.Fatalf("rollback did not restore applied fence: %#v", store.hashes)
	}
	if store.reconciliations != 1 {
		t.Fatalf("rollback unexpectedly reconciled unchanged watermark %d times", store.reconciliations)
	}
}

func TestValidateRenewalCAKeyHashesClosesPostAuthenticationRotationRace(t *testing.T) {
	if err := validateRenewalCAKeyHashes("key-a", "key-a", "key-a"); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, candidate, current string
	}{
		{name: "signer changed before issue", candidate: "key-b", current: "key-b"},
		{name: "projection changed after issue", candidate: "key-a", current: "key-b"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := validateRenewalCAKeyHashes("key-a", test.candidate, test.current); !errors.Is(err, registry.ErrAgentCAKeyChanged) {
				t.Fatalf("validation error = %v", err)
			}
		})
	}
}

func (s *authorizationCountingStore) AuthorizeEnrollment(context.Context, string, string, string) (registry.EnrollmentAuthorization, error) {
	s.authorizationCalls++
	return registry.EnrollmentAuthorization{}, nil
}

func TestBootstrapValidatesIdentityBeforeConsumingTokenAuthorization(t *testing.T) {
	csr, _ := makeCSR(t, pkix.Name{}, nil)
	store := &authorizationCountingStore{}
	service := &Service{
		store: store,
		signer: &fileSigner{
			ttl:    time.Hour,
			maxCSR: 16 * 1024,
		},
	}
	_, err := service.Bootstrap(context.Background(), &agentv1.BootstrapRequest{
		Token:              "non-empty-token",
		InstallationId:     "too-short",
		ClusterFingerprint: "k8suid:v1:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		DisplayName:        "test cluster",
		CsrDer:             csr,
	})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("Bootstrap() code = %v, want InvalidArgument", status.Code(err))
	}
	if store.authorizationCalls != 0 {
		t.Fatalf("token authorization called %d times for invalid identity", store.authorizationCalls)
	}
}

func TestValidClusterFingerprintRejectsUppercaseHex(t *testing.T) {
	lowercase := "k8suid:v1:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	if !validClusterFingerprint(lowercase) {
		t.Fatal("valid lowercase fingerprint was rejected")
	}
	if validClusterFingerprint("k8suid:v1:0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef") {
		t.Fatal("uppercase fingerprint was accepted")
	}
}
