// agent_authentication_test.go verifies exact persisted certificate authentication.
package registry

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net/url"
	"testing"
	"time"
)

func TestKubernetesStore_AuthenticateAgentCertificateRequiresExactCurrentEpoch(t *testing.T) {
	store, _, _ := newFakeKubernetesStore(t)
	now := time.Date(2026, 9, 24, 12, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return now }
	registration, _, err := store.Resolve(context.Background(), ResolveRequest{
		InstallationID: "installation-identity-0001", ClusterFingerprint: "fingerprint-a", DisplayName: "cluster",
	})
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certificate, certificatePEM := makeAgentAuthenticationCertificate(t, key, registration.ClusterID, now)
	_, publicKeyHash, serial, err := agentCertificateIdentity(certificate, now)
	if err != nil {
		t.Fatal(err)
	}
	_, linked, err := store.BindAgentCertificate(context.Background(), registration, AgentCertificateRecord{
		PublicKeyHash: publicKeyHash, SerialNumber: serial, CertificatePEM: certificatePEM,
		CABundlePEM: certificatePEM, ExpiresAt: certificate.NotAfter,
	}, 2)
	if err != nil {
		t.Fatal(err)
	}
	principal, authenticated, err := store.AuthenticateAgentCertificate(context.Background(), certificate)
	if err != nil {
		t.Fatal(err)
	}
	if principal.ClusterID != linked.ClusterID || principal.IdentityRevision != 1 || principal.LifecycleGeneration != 1 || authenticated.AgentCredentialSecretName == "" {
		t.Fatalf("authentication = %#v, %#v", principal, authenticated)
	}

	lookalike, _ := makeAgentAuthenticationCertificate(t, key, registration.ClusterID, now)
	if _, _, err := store.AuthenticateAgentCertificate(context.Background(), lookalike); err != ErrInvalidAgentCertificate {
		t.Fatalf("lookalike authentication error = %v", err)
	}

	// TLS checks the certificate once per connection, which may live on.
	issued := now
	now = certificate.NotAfter
	if _, _, err := store.AuthenticateAgentCertificate(context.Background(), certificate); err != ErrInvalidAgentCertificate {
		t.Fatalf("expired authentication error = %v", err)
	}
	now = issued

	if _, err := store.RevokeAgentAccess(context.Background(), linked.ClusterID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.AuthenticateAgentCertificate(context.Background(), certificate); err != ErrInvalidAgentCertificate {
		t.Fatalf("revoked authentication error = %v", err)
	}
}

func makeAgentAuthenticationCertificate(t *testing.T, key *ecdsa.PrivateKey, clusterID string, now time.Time) (*x509.Certificate, []byte) {
	t.Helper()
	identity, err := url.Parse("spiffe://vortilis.com/agent/" + clusterID)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(42), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs: []*url.URL{identity},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return certificate, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}
