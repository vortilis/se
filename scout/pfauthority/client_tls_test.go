// client_tls_test.go verifies the authority client trusts the CA file as it is
// at each TLS handshake, not as it was at startup.
package pfauthority

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type authorityTestPKI struct {
	caPEM []byte
	leaf  tls.Certificate
}

// newAuthorityTestPKI issues a CA and a server leaf for serverName signed by it.
func newAuthorityTestPKI(t *testing.T, serverName string) authorityTestPKI {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "authority-test-ca"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: serverName}, DNSNames: []string{serverName},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return authorityTestPKI{
		caPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		leaf:  tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey},
	}
}

// handshakeAuthority runs one client handshake against a server presenting
// leaf. A loopback socket, not net.Pipe: TLS 1.3 writes session tickets and
// close_notify from both sides, which deadlocks on an unbuffered pipe.
func handshakeAuthority(t *testing.T, clientConfig *tls.Config, leaf tls.Certificate) error {
	t.Helper()
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{leaf}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		_ = conn.(*tls.Conn).Handshake()
		_ = conn.Close()
	}()
	conn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	client := tls.Client(conn, clientConfig.Clone())
	handshakeErr := client.Handshake()
	_ = conn.Close()
	<-serverDone
	return handshakeErr
}

func writeAuthorityCA(t *testing.T, path string, caPEM []byte) {
	t.Helper()
	if err := os.WriteFile(path, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestAuthorityClientTLSConfig_TrustsRotatedCA(t *testing.T) {
	caFile := filepath.Join(t.TempDir(), "ca.crt")
	first := newAuthorityTestPKI(t, "authority.test")
	writeAuthorityCA(t, caFile, first.caPEM)
	config, err := authorityClientTLSConfig(caFile, "authority.test")
	if err != nil {
		t.Fatal(err)
	}
	if err := handshakeAuthority(t, config, first.leaf); err != nil {
		t.Fatalf("handshake with the initial CA: %v", err)
	}

	rotated := newAuthorityTestPKI(t, "authority.test")
	writeAuthorityCA(t, caFile, rotated.caPEM)
	if err := handshakeAuthority(t, config, rotated.leaf); err != nil {
		t.Fatalf("handshake after CA rotation: %v", err)
	}
	if err := handshakeAuthority(t, config, first.leaf); err == nil {
		t.Fatal("a leaf of the replaced CA is still trusted: the CA file was not reread")
	}
}

func TestAuthorityClientTLSConfig_RejectsOtherServerName(t *testing.T) {
	caFile := filepath.Join(t.TempDir(), "ca.crt")
	other := newAuthorityTestPKI(t, "other.test")
	writeAuthorityCA(t, caFile, other.caPEM)
	config, err := authorityClientTLSConfig(caFile, "authority.test")
	if err != nil {
		t.Fatal(err)
	}
	if err := handshakeAuthority(t, config, other.leaf); err == nil {
		t.Fatal("a leaf for another server name was accepted")
	}
}

func TestAuthorityClientTLSConfig_FailsWithoutUsableCA(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "ca.crt")
	if _, err := authorityClientTLSConfig(missing, "authority.test"); err == nil {
		t.Fatal("a missing CA file was accepted at startup")
	}

	caFile := filepath.Join(t.TempDir(), "ca.crt")
	pki := newAuthorityTestPKI(t, "authority.test")
	writeAuthorityCA(t, caFile, pki.caPEM)
	config, err := authorityClientTLSConfig(caFile, "authority.test")
	if err != nil {
		t.Fatal(err)
	}
	writeAuthorityCA(t, caFile, []byte("not a certificate"))
	if err := handshakeAuthority(t, config, pki.leaf); err == nil {
		t.Fatal("a broken CA file fell back to the CA read at startup")
	}
}
