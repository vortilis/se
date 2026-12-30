// identity.go persists the remote-agent installation and mTLS identity in the
// chart-owned Kubernetes Secret without ever storing access bearer tokens.
package remoteagent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/google/uuid"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/util/retry"
)

const (
	identitySchemaVersion  = 1
	identitySchemaKey      = "schema-version"
	installationIDKey      = "installation-id"
	privateKeyKey          = "private-key.pem"
	certificateKey         = "certificate.pem"
	agentCAKey             = "agent-ca.pem"
	clusterIDKey           = "cluster-id"
	routeHostKey           = "route-host"
	certificateExpiryKey   = "certificate-expires-at"
	certificateRenewKey    = "certificate-renew-after"
	identityRevisionKey    = "identity-revision"
	lifecycleGenerationKey = "lifecycle-generation"
)

type identity struct {
	InstallationID        string
	PrivateKeyPEM         []byte
	CertificatePEM        []byte
	AgentCAPEM            []byte
	ClusterID             string
	RouteHost             string
	CertificateExpires    time.Time
	CertificateRenewAfter time.Time
	IdentityRevision      uint64
	LifecycleGeneration   uint64
}

func (i identity) hasCertificate(now time.Time) bool {
	return i.complete() && i.CertificateExpires.After(now)
}

// expiredRenewable reports a complete identity whose certificate expired: the
// writer renews it by proving its key before falling back to the
// enrollment token.
func (i identity) expiredRenewable(now time.Time) bool {
	return i.complete() && i.InstallationID != "" && !i.CertificateExpires.After(now)
}

func (i identity) complete() bool {
	return len(i.PrivateKeyPEM) > 0 && len(i.CertificatePEM) > 0 && len(i.AgentCAPEM) > 0 &&
		i.ClusterID != "" && i.RouteHost != "" && i.IdentityRevision > 0 && i.LifecycleGeneration > 0 &&
		!i.CertificateRenewAfter.IsZero() && !i.CertificateExpires.IsZero()
}

type identityStore struct {
	kube       kubernetes.Interface
	namespace  string
	secretName string
	newID      func() string
}

func newIdentityStore(kube kubernetes.Interface, namespace, secretName string) *identityStore {
	return &identityStore{kube: kube, namespace: namespace, secretName: secretName, newID: uuid.NewString}
}

func (s *identityStore) loadOrCreate(ctx context.Context) (identity, error) {
	var selected identity
	err := retry.RetryOnConflict(retry.DefaultBackoff, func() error {
		secret, err := s.kube.CoreV1().Secrets(s.namespace).Get(ctx, s.secretName, metav1.GetOptions{})
		if err != nil {
			return err
		}
		selected, err = decodeIdentity(secret)
		if err != nil {
			return err
		}
		if selected.InstallationID != "" {
			return nil
		}
		selected.InstallationID = s.newID()
		updated := secret.DeepCopy()
		if updated.Data == nil {
			updated.Data = make(map[string][]byte)
		}
		updated.Data[identitySchemaKey] = []byte(strconv.Itoa(identitySchemaVersion))
		updated.Data[installationIDKey] = []byte(selected.InstallationID)
		_, err = s.kube.CoreV1().Secrets(s.namespace).Update(ctx, updated, metav1.UpdateOptions{})
		return err
	})
	if apierrors.IsNotFound(err) {
		return identity{}, fmt.Errorf("chart-managed identity Secret %s/%s is missing", s.namespace, s.secretName)
	}
	return selected, err
}

// load reads the persisted identity without writing it. Every replica serves
// from it; only the Lease-holding writer creates, renews, or recovers it.
func (s *identityStore) load(ctx context.Context) (identity, error) {
	secret, err := s.kube.CoreV1().Secrets(s.namespace).Get(ctx, s.secretName, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return identity{}, fmt.Errorf("chart-managed identity Secret %s/%s is missing", s.namespace, s.secretName)
	}
	if err != nil {
		return identity{}, err
	}
	return decodeIdentity(secret)
}

// sameCredential reports whether two identities would present the same mTLS
// credential to the gateway. A renewal changes only the key and certificate;
// a recovery also changes the lifecycle generation.
func (i identity) sameCredential(other identity) bool {
	return i.InstallationID == other.InstallationID && i.ClusterID == other.ClusterID &&
		i.IdentityRevision == other.IdentityRevision && i.LifecycleGeneration == other.LifecycleGeneration &&
		string(i.CertificatePEM) == string(other.CertificatePEM)
}

// errPersistedIdentityChanged means the Secret no longer holds the identity a
// bootstrap or renewal started from: a briefly overlapping writer persisted
// its own result first. The caller adopts that identity instead of
// overwriting it.
var errPersistedIdentityChanged = errors.New("persisted remote-agent identity changed since the operation started")

// save persists candidate only while the Secret still holds base (compare and
// swap on the gateway-facing credential).
func (s *identityStore) save(ctx context.Context, base, candidate identity) error {
	if candidate.InstallationID == "" || !candidate.hasCertificate(time.Time{}) {
		return fmt.Errorf("complete remote-agent identity is required")
	}
	return retry.RetryOnConflict(retry.DefaultBackoff, func() error {
		secret, err := s.kube.CoreV1().Secrets(s.namespace).Get(ctx, s.secretName, metav1.GetOptions{})
		if err != nil {
			return err
		}
		current, err := decodeIdentity(secret)
		if err != nil {
			return err
		}
		if current.InstallationID != candidate.InstallationID {
			return fmt.Errorf("identity Secret installation changed")
		}
		if !current.sameCredential(base) {
			return errPersistedIdentityChanged
		}
		updated := secret.DeepCopy()
		updated.Data = encodeIdentity(candidate)
		_, err = s.kube.CoreV1().Secrets(s.namespace).Update(ctx, updated, metav1.UpdateOptions{})
		return err
	})
}

func decodeIdentity(secret *corev1.Secret) (identity, error) {
	if secret == nil {
		return identity{}, errors.New("identity Secret is nil")
	}
	if len(secret.Data) == 0 {
		return identity{}, nil
	}
	if string(secret.Data[identitySchemaKey]) != strconv.Itoa(identitySchemaVersion) {
		return identity{}, fmt.Errorf("identity Secret schema is unsupported")
	}
	result := identity{InstallationID: string(secret.Data[installationIDKey])}
	credentialFields := [][]byte{secret.Data[privateKeyKey], secret.Data[certificateKey], secret.Data[agentCAKey]}
	present := 0
	for _, field := range credentialFields {
		if len(field) > 0 {
			present++
		}
	}
	if present == 0 {
		if result.InstallationID == "" {
			return identity{}, fmt.Errorf("identity Secret installation is empty")
		}
		return result, nil
	}
	if present != len(credentialFields) {
		return identity{}, fmt.Errorf("identity Secret certificate material is incomplete")
	}
	result.PrivateKeyPEM = append([]byte(nil), secret.Data[privateKeyKey]...)
	result.CertificatePEM = append([]byte(nil), secret.Data[certificateKey]...)
	result.AgentCAPEM = append([]byte(nil), secret.Data[agentCAKey]...)
	result.ClusterID = string(secret.Data[clusterIDKey])
	result.RouteHost = string(secret.Data[routeHostKey])
	var err error
	result.CertificateExpires, err = time.Parse(time.RFC3339Nano, string(secret.Data[certificateExpiryKey]))
	if err != nil {
		return identity{}, fmt.Errorf("identity Secret certificate expiry is invalid")
	}
	if raw := secret.Data[certificateRenewKey]; len(raw) > 0 {
		result.CertificateRenewAfter, err = time.Parse(time.RFC3339Nano, string(raw))
		if err != nil {
			return identity{}, fmt.Errorf("identity Secret certificate renewal time is invalid")
		}
	}
	result.IdentityRevision, err = parsePositiveRevision(secret.Data[identityRevisionKey])
	if err != nil {
		return identity{}, fmt.Errorf("identity Secret identity revision is invalid")
	}
	result.LifecycleGeneration, err = parsePositiveRevision(secret.Data[lifecycleGenerationKey])
	if err != nil {
		return identity{}, fmt.Errorf("identity Secret lifecycle generation is invalid")
	}
	if result.InstallationID == "" || result.ClusterID == "" || result.RouteHost == "" {
		return identity{}, fmt.Errorf("identity Secret binding is incomplete")
	}
	if err := validateIdentityCertificate(result); err != nil {
		return identity{}, fmt.Errorf("identity Secret certificate material is invalid: %w", err)
	}
	if result.CertificateRenewAfter.IsZero() {
		result.CertificateRenewAfter, err = derivedCertificateRenewAfter(result.CertificatePEM)
		if err != nil {
			return identity{}, fmt.Errorf("identity Secret certificate renewal time is invalid: %w", err)
		}
	}
	if err := validateCertificateRenewAfter(result.CertificatePEM, result.CertificateRenewAfter); err != nil {
		return identity{}, fmt.Errorf("identity Secret certificate renewal time is invalid: %w", err)
	}
	return result, nil
}

func validateIdentityCertificate(value identity) error {
	if _, err := tlsIdentity(value); err != nil {
		return err
	}
	leafBlock, leafRest := pem.Decode(value.CertificatePEM)
	if leafBlock == nil || leafBlock.Type != "CERTIFICATE" || len(leafRest) != 0 {
		return fmt.Errorf("agent certificate must contain one PEM certificate")
	}
	leaf, err := x509.ParseCertificate(leafBlock.Bytes)
	if err != nil {
		return err
	}
	caBlock, caRest := pem.Decode(value.AgentCAPEM)
	if caBlock == nil || caBlock.Type != "CERTIFICATE" || len(caRest) != 0 {
		return fmt.Errorf("agent CA must contain one PEM certificate")
	}
	ca, err := x509.ParseCertificate(caBlock.Bytes)
	if err != nil {
		return err
	}
	if err := leaf.CheckSignatureFrom(ca); err != nil {
		return fmt.Errorf("agent certificate is not signed by the stored CA: %w", err)
	}
	if !leaf.NotAfter.Equal(value.CertificateExpires) {
		return fmt.Errorf("agent certificate expiry does not match persisted metadata")
	}
	expectedURI := "spiffe://vortilis.com/agent/" + value.ClusterID
	if len(leaf.URIs) != 1 || leaf.URIs[0].String() != expectedURI {
		return fmt.Errorf("agent certificate identity does not match cluster ID")
	}
	if len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != value.RouteHost {
		return fmt.Errorf("agent certificate route does not match persisted metadata")
	}
	return nil
}

func derivedCertificateRenewAfter(certificatePEM []byte) (time.Time, error) {
	leaf, err := parseCertificatePEM(certificatePEM)
	if err != nil {
		return time.Time{}, err
	}
	if !leaf.NotAfter.After(leaf.NotBefore) {
		return time.Time{}, fmt.Errorf("agent certificate validity is empty")
	}
	return leaf.NotBefore.Add(leaf.NotAfter.Sub(leaf.NotBefore) * 2 / 3), nil
}

func validateCertificateRenewAfter(certificatePEM []byte, renewAfter time.Time) error {
	leaf, err := parseCertificatePEM(certificatePEM)
	if err != nil {
		return err
	}
	if !renewAfter.After(leaf.NotBefore) || !renewAfter.Before(leaf.NotAfter) {
		return fmt.Errorf("certificate renewal time must be inside certificate validity")
	}
	return nil
}

func parseCertificatePEM(certificatePEM []byte) (*x509.Certificate, error) {
	block, rest := pem.Decode(certificatePEM)
	if block == nil || block.Type != "CERTIFICATE" || len(rest) != 0 {
		return nil, fmt.Errorf("agent certificate must contain one PEM certificate")
	}
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err
	}
	return certificate, nil
}

func encodeIdentity(value identity) map[string][]byte {
	return map[string][]byte{
		identitySchemaKey:      []byte(strconv.Itoa(identitySchemaVersion)),
		installationIDKey:      []byte(value.InstallationID),
		privateKeyKey:          append([]byte(nil), value.PrivateKeyPEM...),
		certificateKey:         append([]byte(nil), value.CertificatePEM...),
		agentCAKey:             append([]byte(nil), value.AgentCAPEM...),
		clusterIDKey:           []byte(value.ClusterID),
		routeHostKey:           []byte(value.RouteHost),
		certificateExpiryKey:   []byte(value.CertificateExpires.UTC().Format(time.RFC3339Nano)),
		certificateRenewKey:    []byte(value.CertificateRenewAfter.UTC().Format(time.RFC3339Nano)),
		identityRevisionKey:    []byte(strconv.FormatUint(value.IdentityRevision, 10)),
		lifecycleGenerationKey: []byte(strconv.FormatUint(value.LifecycleGeneration, 10)),
	}
}

func parsePositiveRevision(raw []byte) (uint64, error) {
	value, err := strconv.ParseUint(string(raw), 10, 64)
	if err != nil || value == 0 {
		return 0, errors.New("revision must be positive")
	}
	return value, nil
}

func newPrivateKeyAndCSR() ([]byte, []byte, error) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate agent private key: %w", err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, privateKey)
	if err != nil {
		return nil, nil, fmt.Errorf("create agent CSR: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		return nil, nil, fmt.Errorf("encode agent private key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return keyPEM, csrDER, nil
}

// csrForPrivateKey signs an empty CSR with the stored key. Its signature is the
// proof of possession the gateway accepts for the renewal after expiry;
// the new certificate is issued for this same key and the next
// ordinary renewal rotates it.
func csrForPrivateKey(keyPEM []byte) ([]byte, error) {
	block, rest := pem.Decode(keyPEM)
	if block == nil || len(rest) != 0 {
		return nil, fmt.Errorf("agent private key must contain one PEM block")
	}
	var privateKey *ecdsa.PrivateKey
	if parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		ecKey, ok := parsed.(*ecdsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("agent private key must be ECDSA")
		}
		privateKey = ecKey
	} else if ecKey, ecErr := x509.ParseECPrivateKey(block.Bytes); ecErr == nil {
		privateKey = ecKey
	} else {
		return nil, fmt.Errorf("parse agent private key: %w", err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, privateKey)
	if err != nil {
		return nil, fmt.Errorf("create agent CSR: %w", err)
	}
	return csrDER, nil
}
