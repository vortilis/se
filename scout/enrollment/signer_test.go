// signer_test.go verifies authoritative agent certificate issuance and CSR rejection.
package enrollment

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestFileSigner_IssuesAuthoritativeAgentIdentity(t *testing.T) {
	certFile, keyFile, ca := writeAgentCA(t)
	signer, err := newFileSigner(certFile, keyFile, 1500*time.Millisecond, 16*1024)
	if err != nil {
		t.Fatal(err)
	}
	issuedAt := time.Now().UTC().Truncate(time.Second).Add(987654321 * time.Nanosecond)
	signer.now = func() time.Time { return issuedAt }
	csr, privateKey := makeCSR(t, pkix.Name{}, nil)
	validated, err := signer.validateCSR(csr)
	if err != nil {
		t.Fatal(err)
	}
	record, err := signer.issue("rc-test-cluster", "r-test.tunnel.internal", validated)
	if err != nil {
		t.Fatal(err)
	}
	block, rest := pem.Decode(record.CertificatePEM)
	if block == nil || len(rest) != 0 {
		t.Fatal("issued certificate is not one PEM block")
	}
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if certificate.Subject.String() != "" || len(certificate.URIs) != 1 || certificate.URIs[0].String() != "spiffe://vortilis.com/agent/rc-test-cluster" {
		t.Fatalf("issued identity = subject %q URIs %v", certificate.Subject, certificate.URIs)
	}
	if len(certificate.DNSNames) != 1 || certificate.DNSNames[0] != "r-test.tunnel.internal" {
		t.Fatalf("DNS SANs = %v", certificate.DNSNames)
	}
	if len(certificate.ExtKeyUsage) != 1 || certificate.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Fatalf("extended usages = %v", certificate.ExtKeyUsage)
	}
	if err := certificate.CheckSignatureFrom(ca); err != nil {
		t.Fatalf("certificate was not signed by agent CA: %v", err)
	}
	publicKey, ok := certificate.PublicKey.(*ecdsa.PublicKey)
	if !ok || !publicKey.Equal(&privateKey.PublicKey) {
		t.Fatal("issued certificate does not contain the CSR public key")
	}
	if len(record.CABundlePEM) == 0 {
		t.Fatal("issued record omitted its matching CA bundle")
	}
	if !record.ExpiresAt.Equal(certificate.NotAfter) {
		t.Fatalf("persisted expiry %s differs from DER expiry %s", record.ExpiresAt, certificate.NotAfter)
	}
	wantExpiry := issuedAt.UTC().Truncate(time.Second).Add(time.Second)
	if !record.ExpiresAt.Equal(wantExpiry) {
		t.Fatalf("fractional TTL expiry = %s, want whole-second %s", record.ExpiresAt, wantExpiry)
	}
}

func TestFileSigner_ShortTTLHasFutureRenewalSchedule(t *testing.T) {
	certFile, keyFile, _ := writeAgentCA(t)
	signer, err := newFileSigner(certFile, keyFile, 6*time.Second, 16*1024)
	if err != nil {
		t.Fatal(err)
	}
	issuedAt := time.Now().UTC().Truncate(time.Second)
	signer.now = func() time.Time { return issuedAt }
	csrDER, _ := makeCSR(t, pkix.Name{}, nil)
	csr, err := signer.validateCSR(csrDER)
	if err != nil {
		t.Fatal(err)
	}
	record, err := signer.issue("rc-short-ttl", "r-short.tunnel.internal", csr)
	if err != nil {
		t.Fatal(err)
	}
	renewAfter, err := certificateRenewAfter(record.CertificatePEM)
	if err != nil || !renewAfter.After(issuedAt) || !renewAfter.Before(record.ExpiresAt) {
		t.Fatalf("short-TTL renewal schedule = %s, expiry=%s, err=%v", renewAfter, record.ExpiresAt, err)
	}
}

func TestFileSigner_CAExpiryClampKeepsRenewalInFuture(t *testing.T) {
	certFile, keyFile, ca := writeAgentCAWithValidity(t, 2*time.Minute)
	signer, err := newFileSigner(certFile, keyFile, 24*time.Hour, 16*1024)
	if err != nil {
		t.Fatal(err)
	}
	issuedAt := ca.NotAfter.Add(-2 * time.Minute)
	signer.now = func() time.Time { return issuedAt }
	csrDER, _ := makeCSR(t, pkix.Name{}, nil)
	csr, err := signer.validateCSR(csrDER)
	if err != nil {
		t.Fatal(err)
	}
	record, err := signer.issue("rc-ca-expiry", "r-ca-expiry.tunnel.internal", csr)
	if err != nil {
		t.Fatal(err)
	}
	renewAfter, err := certificateRenewAfter(record.CertificatePEM)
	if err != nil || !renewAfter.After(issuedAt) || !renewAfter.Before(record.ExpiresAt) {
		t.Fatalf("CA-clamped renewal schedule = %s, expiry=%s, err=%v", renewAfter, record.ExpiresAt, err)
	}
}

func TestFileSigner_RejectsCallerControlledIdentity(t *testing.T) {
	certFile, keyFile, _ := writeAgentCA(t)
	signer, err := newFileSigner(certFile, keyFile, time.Hour, 16*1024)
	if err != nil {
		t.Fatal(err)
	}
	requestedURI, err := url.Parse("spiffe://attacker.invalid/agent/root")
	if err != nil {
		t.Fatal(err)
	}
	csr, _ := makeCSR(t, pkix.Name{CommonName: "attacker"}, []*url.URL{requestedURI})
	if _, err := signer.validateCSR(csr); err == nil {
		t.Fatal("CSR with caller-controlled Subject/SAN was accepted")
	}

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaCSR, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, rsaKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := signer.validateCSR(rsaCSR); err == nil {
		t.Fatal("RSA CSR was accepted")
	}
}

func TestCAPublicKeyHashTracksKeyAcrossCertificateRenewal(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	first := testCAPEM(t, key, 1)
	second := testCAPEM(t, key, 2)
	firstHash, err := caPublicKeyHash(first)
	if err != nil {
		t.Fatal(err)
	}
	secondHash, err := caPublicKeyHash(second)
	if err != nil {
		t.Fatal(err)
	}
	if firstHash != secondHash {
		t.Fatal("same-key CA certificate renewal changed the key fence")
	}
	replacementKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	replacementHash, err := caPublicKeyHash(testCAPEM(t, replacementKey, 3))
	if err != nil {
		t.Fatal(err)
	}
	if replacementHash == firstHash {
		t.Fatal("replacement CA key retained the old key fence")
	}
}

func testCAPEM(t *testing.T, key *ecdsa.PrivateKey, serial int64) []byte {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "agent-ca"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func writeAgentCA(t *testing.T) (string, string, *x509.Certificate) {
	return writeAgentCAWithValidity(t, 24*time.Hour)
}

func writeAgentCAWithValidity(t *testing.T, remaining time.Duration) (string, string, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "agent-ca"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(remaining),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	certFile := filepath.Join(directory, "tls.crt")
	keyFile := filepath.Join(directory, "tls.key")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile, certificate
}

func makeCSR(t *testing.T, subject pkix.Name, uris []*url.URL) ([]byte, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: subject, URIs: uris}, key)
	if err != nil {
		t.Fatal(err)
	}
	return der, key
}
