// identity_test.go verifies durable remote-agent identity Secret validation,
// migration, and renewal scheduling metadata.
package remoteagent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/url"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func TestIdentityStoreCreatesInstallationInChartSecret(t *testing.T) {
	client := fake.NewSimpleClientset(&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "identity", Namespace: "agent", Labels: map[string]string{"kept": "true"}}})
	store := newIdentityStore(client, "agent", "identity")
	store.newID = func() string { return "installation-id" }

	selected, err := store.loadOrCreate(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if selected.InstallationID != "installation-id" {
		t.Fatalf("installation ID = %q", selected.InstallationID)
	}
	secret, err := client.CoreV1().Secrets("agent").Get(context.Background(), "identity", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if string(secret.Data[installationIDKey]) != "installation-id" || secret.Labels["kept"] != "true" {
		t.Fatalf("persisted identity Secret = %#v", secret)
	}

	store.newID = func() string { return "must-not-replace" }
	reloaded, err := store.loadOrCreate(context.Background())
	if err != nil || reloaded.InstallationID != "installation-id" {
		t.Fatalf("reloaded identity = %#v, %v", reloaded, err)
	}
}

func TestIdentityStoreRequiresChartManagedSecret(t *testing.T) {
	store := newIdentityStore(fake.NewSimpleClientset(), "agent", "identity")
	_, err := store.loadOrCreate(context.Background())
	if err == nil || !strings.Contains(err.Error(), "chart-managed identity Secret") {
		t.Fatalf("missing Secret error = %v", err)
	}
}

func TestDecodeIdentityRejectsPartialCredential(t *testing.T) {
	secret := &corev1.Secret{Data: map[string][]byte{
		identitySchemaKey: []byte("1"), installationIDKey: []byte("installation"), privateKeyKey: []byte("key"),
	}}
	if _, err := decodeIdentity(secret); err == nil {
		t.Fatal("partial identity was accepted")
	}
}

func TestIdentityRoundTripPersistsRenewalSchedule(t *testing.T) {
	now := time.Date(2026, 9, 24, 12, 0, 0, 0, time.UTC)
	want := signedTestIdentity(t, now, time.Hour)
	decoded, err := decodeIdentity(&corev1.Secret{Data: encodeIdentity(want)})
	if err != nil {
		t.Fatal(err)
	}
	if !decoded.CertificateRenewAfter.Equal(want.CertificateRenewAfter) {
		t.Fatalf("renewal time = %s, want %s", decoded.CertificateRenewAfter, want.CertificateRenewAfter)
	}
}

func TestDecodeIdentityDerivesRenewalScheduleForExistingSecret(t *testing.T) {
	now := time.Date(2026, 9, 24, 12, 0, 0, 0, time.UTC)
	want := signedTestIdentity(t, now, time.Hour)
	data := encodeIdentity(want)
	delete(data, certificateRenewKey)
	decoded, err := decodeIdentity(&corev1.Secret{Data: data})
	if err != nil {
		t.Fatal(err)
	}
	derived, err := derivedCertificateRenewAfter(want.CertificatePEM)
	if err != nil {
		t.Fatal(err)
	}
	if !decoded.CertificateRenewAfter.Equal(derived) {
		t.Fatalf("derived renewal time = %s, want %s", decoded.CertificateRenewAfter, derived)
	}
}

func TestDecodeIdentityRejectsRenewalScheduleOutsideCertificateValidity(t *testing.T) {
	now := time.Date(2026, 9, 24, 12, 0, 0, 0, time.UTC)
	want := signedTestIdentity(t, now, time.Hour)
	data := encodeIdentity(want)
	data[certificateRenewKey] = []byte(want.CertificateExpires.Add(time.Minute).Format(time.RFC3339Nano))
	if _, err := decodeIdentity(&corev1.Secret{Data: data}); err == nil || !strings.Contains(err.Error(), "renewal time") {
		t.Fatalf("invalid renewal schedule error = %v", err)
	}
}

func TestFutureCertificateRenewAfterClampsPastGatewaySchedule(t *testing.T) {
	now := time.Date(2026, 9, 24, 12, 0, 0, 0, time.UTC)
	current := signedTestIdentity(t, now, 10*time.Second)
	leaf, err := parseCertificatePEM(current.CertificatePEM)
	if err != nil {
		t.Fatal(err)
	}
	pastButValid := now.Add(-500 * time.Millisecond)
	if !pastButValid.After(leaf.NotBefore) {
		t.Fatalf("test schedule %s must follow NotBefore %s", pastButValid, leaf.NotBefore)
	}
	selected, err := futureCertificateRenewAfter(current.CertificatePEM, pastButValid, now)
	if err != nil {
		t.Fatal(err)
	}
	if !selected.After(now) || !selected.Before(current.CertificateExpires) {
		t.Fatalf("future renewal time = %s, validity=(%s,%s)", selected, now, current.CertificateExpires)
	}
}

func signedTestIdentity(t *testing.T, now time.Time, ttl time.Duration) identity {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test agent CA"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spiffeURI, err := url.Parse("spiffe://vortilis.com/agent/rc-test")
	if err != nil {
		t.Fatal(err)
	}
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "rc-test"},
		NotBefore: now.Add(-time.Second), NotAfter: now.Add(ttl), DNSNames: []string{"rc-test.agents.example.test"},
		URIs: []*url.URL{spiffeURI}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, caTemplate, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	certificatePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	renewAfter, err := derivedCertificateRenewAfter(certificatePEM)
	if err != nil {
		t.Fatal(err)
	}
	return identity{
		InstallationID: "installation", PrivateKeyPEM: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
		CertificatePEM: certificatePEM, AgentCAPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		ClusterID: "rc-test", RouteHost: "rc-test.agents.example.test", CertificateExpires: leaf.NotAfter,
		CertificateRenewAfter: renewAfter, IdentityRevision: 1, LifecycleGeneration: 1,
	}
}
