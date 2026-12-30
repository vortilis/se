// signer.go validates agent-generated PKCS#10 requests and issues bounded
// client certificates from the chart-projected agent CA.
package enrollment

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"strings"
	"time"

	"vortilis.com/vorpilot/internal/enterprise/registry"
)

type validatedCSR struct {
	request       *x509.CertificateRequest
	publicKeyHash string
}

type fileSigner struct {
	caCertFile string
	caKeyFile  string
	ttl        time.Duration
	maxCSR     int
	now        func() time.Time
}

func newFileSigner(caCertFile, caKeyFile string, ttl time.Duration, maxCSR int) (*fileSigner, error) {
	if caCertFile == "" || caKeyFile == "" || ttl <= 0 || maxCSR <= 0 {
		return nil, fmt.Errorf("complete agent signer configuration is required")
	}
	return &fileSigner{caCertFile: caCertFile, caKeyFile: caKeyFile, ttl: ttl, maxCSR: maxCSR, now: time.Now}, nil
}

func (s *fileSigner) validateCSR(der []byte) (validatedCSR, error) {
	if len(der) == 0 || len(der) > s.maxCSR {
		return validatedCSR{}, fmt.Errorf("CSR must contain between 1 and %d bytes", s.maxCSR)
	}
	request, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return validatedCSR{}, fmt.Errorf("parse CSR: %w", err)
	}
	if err := request.CheckSignature(); err != nil {
		return validatedCSR{}, fmt.Errorf("verify CSR signature: %w", err)
	}
	publicKey, ok := request.PublicKey.(*ecdsa.PublicKey)
	if !ok || publicKey.Curve != elliptic.P256() {
		return validatedCSR{}, fmt.Errorf("CSR public key must be ECDSA P-256")
	}
	if request.Subject.String() != "" || len(request.DNSNames) != 0 || len(request.EmailAddresses) != 0 || len(request.IPAddresses) != 0 || len(request.URIs) != 0 || len(request.Extensions) != 0 {
		return validatedCSR{}, fmt.Errorf("CSR must not request Subject, SAN, or extensions")
	}
	spki, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		return validatedCSR{}, fmt.Errorf("encode CSR public key: %w", err)
	}
	hash := sha256.Sum256(spki)
	return validatedCSR{request: request, publicKeyHash: hex.EncodeToString(hash[:])}, nil
}

func (s *fileSigner) issue(clusterID, routeHost string, csr validatedCSR) (registry.AgentCertificateRecord, error) {
	caPEM, caCertificate, privateKey, err := s.loadCA()
	if err != nil {
		return registry.AgentCertificateRecord{}, err
	}
	serial, err := certificateSerial()
	if err != nil {
		return registry.AgentCertificateRecord{}, err
	}
	notBefore, notAfter, err := s.certificateValidity(caCertificate)
	if err != nil {
		return registry.AgentCertificateRecord{}, err
	}
	identity := &url.URL{Scheme: "spiffe", Host: "vortilis.com", Path: "/agent/" + clusterID}
	template := &x509.Certificate{
		SerialNumber: serial,
		NotBefore:    notBefore, NotAfter: notAfter,
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs:        []*url.URL{identity}, DNSNames: []string{routeHost},
		BasicConstraintsValid: true,
	}
	certificateDER, err := x509.CreateCertificate(rand.Reader, template, caCertificate, csr.request.PublicKey, privateKey)
	if err != nil {
		return registry.AgentCertificateRecord{}, fmt.Errorf("sign agent certificate: %w", err)
	}
	return registry.AgentCertificateRecord{
		PublicKeyHash:  csr.publicKeyHash,
		SerialNumber:   strings.ToLower(serial.Text(16)),
		CertificatePEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificateDER}),
		CABundlePEM:    append([]byte(nil), caPEM...),
		ExpiresAt:      template.NotAfter,
	}, nil
}

func (s *fileSigner) currentCAPublicKeyHash() (string, error) {
	caPEM, err := os.ReadFile(s.caCertFile)
	if err != nil {
		return "", fmt.Errorf("read agent CA certificate: %w", err)
	}
	return caPublicKeyHash(caPEM)
}

func caPublicKeyHash(caPEM []byte) (string, error) {
	block, rest := pem.Decode(caPEM)
	if block == nil || block.Type != "CERTIFICATE" || len(rest) != 0 {
		return "", fmt.Errorf("agent CA certificate file must contain one PEM certificate")
	}
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", fmt.Errorf("parse agent CA certificate: %w", err)
	}
	publicKey, err := x509.MarshalPKIXPublicKey(certificate.PublicKey)
	if err != nil {
		return "", fmt.Errorf("encode agent CA public key: %w", err)
	}
	hash := sha256.Sum256(publicKey)
	return hex.EncodeToString(hash[:]), nil
}

func (s *fileSigner) loadCA() ([]byte, *x509.Certificate, *ecdsa.PrivateKey, error) {
	caPEM, err := os.ReadFile(s.caCertFile)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("read agent CA certificate: %w", err)
	}
	caBlock, rest := pem.Decode(caPEM)
	if caBlock == nil || len(rest) != 0 || caBlock.Type != "CERTIFICATE" {
		return nil, nil, nil, fmt.Errorf("agent CA certificate file must contain one PEM certificate")
	}
	caCertificate, err := x509.ParseCertificate(caBlock.Bytes)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("parse agent CA certificate: %w", err)
	}
	if !caCertificate.IsCA {
		return nil, nil, nil, fmt.Errorf("agent CA certificate is not a CA")
	}
	if caCertificate.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, nil, nil, fmt.Errorf("agent CA certificate cannot sign certificates")
	}
	keyPEM, err := os.ReadFile(s.caKeyFile)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("read agent CA private key: %w", err)
	}
	keyBlock, keyRest := pem.Decode(keyPEM)
	if keyBlock == nil || len(keyRest) != 0 {
		return nil, nil, nil, fmt.Errorf("agent CA key file must contain one PEM private key")
	}
	privateKey, err := parseECPrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, nil, nil, err
	}
	caPublicKey, ok := caCertificate.PublicKey.(*ecdsa.PublicKey)
	if !ok || !caPublicKey.Equal(&privateKey.PublicKey) {
		return nil, nil, nil, fmt.Errorf("agent CA certificate and private key do not match")
	}
	return caPEM, caCertificate, privateKey, nil
}

func certificateSerial() (*big.Int, error) {
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	var serial *big.Int
	for serial == nil || serial.Sign() == 0 {
		var err error
		serial, err = rand.Int(rand.Reader, serialLimit)
		if err != nil {
			return nil, fmt.Errorf("generate agent certificate serial: %w", err)
		}
	}
	return serial, nil
}

func (s *fileSigner) certificateValidity(caCertificate *x509.Certificate) (time.Time, time.Time, error) {
	now := s.now().UTC().Truncate(time.Second)
	if now.Before(caCertificate.NotBefore) || !now.Before(caCertificate.NotAfter) {
		return time.Time{}, time.Time{}, fmt.Errorf("agent CA certificate is not currently valid")
	}
	notAfter := now.Add(s.ttl).Truncate(time.Second)
	if notAfter.After(caCertificate.NotAfter) {
		notAfter = caCertificate.NotAfter
	}
	backdate := (s.ttl / 10).Truncate(time.Second)
	if backdate > 5*time.Minute {
		backdate = 5 * time.Minute
	}
	if remaining := notAfter.Sub(now); backdate > remaining {
		backdate = remaining
	}
	notBefore := now.Add(-backdate)
	if notBefore.Before(caCertificate.NotBefore) {
		notBefore = caCertificate.NotBefore
	}
	if !notAfter.After(notBefore) {
		return time.Time{}, time.Time{}, fmt.Errorf("agent CA validity is too short for certificate issuance")
	}
	if renewAfter := notBefore.Add(notAfter.Sub(notBefore) * 2 / 3); !renewAfter.After(now) {
		return time.Time{}, time.Time{}, fmt.Errorf("agent CA validity is too short for a future renewal window")
	}
	return notBefore, notAfter, nil
}

func certificateRenewAfter(certificatePEM []byte) (time.Time, error) {
	block, rest := pem.Decode(certificatePEM)
	if block == nil || block.Type != "CERTIFICATE" || len(rest) != 0 {
		return time.Time{}, fmt.Errorf("agent certificate must contain one PEM certificate")
	}
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !certificate.NotAfter.After(certificate.NotBefore) {
		return time.Time{}, fmt.Errorf("parse agent certificate validity")
	}
	return certificate.NotBefore.Add(certificate.NotAfter.Sub(certificate.NotBefore) * 2 / 3), nil
}

func parseECPrivateKey(der []byte) (*ecdsa.PrivateKey, error) {
	if key, err := x509.ParseECPrivateKey(der); err == nil {
		return key, nil
	}
	key, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, fmt.Errorf("parse agent CA private key: %w", err)
	}
	ecKey, ok := key.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("agent CA private key must be ECDSA")
	}
	return ecKey, nil
}
