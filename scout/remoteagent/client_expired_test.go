// client_expired_test.go verifies the agent side of the renewal after expiry:
// the CSR is signed by the stored key, the key is kept, an answer
// for another epoch or key is refused before anything is stored, and the serve
// loop says when the certificate expired.
package remoteagent

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
	agentv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/agent/v1"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// The CSR carries the stored key — its signature is the proof.
func TestCSRForPrivateKeyIsSignedByTheStoredKey(t *testing.T) {
	current := signedTestIdentity(t, time.Now(), time.Hour)
	csrDER, err := csrForPrivateKey(current.PrivateKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		t.Fatal(err)
	}
	if err := csr.CheckSignature(); err != nil {
		t.Fatalf("CSR signature: %v", err)
	}
	block, _ := pem.Decode(current.CertificatePEM)
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if key, ok := csr.PublicKey.(*ecdsa.PublicKey); !ok || !key.Equal(leaf.PublicKey) {
		t.Fatal("the CSR is not for the key of the stored certificate")
	}
	if csr.Subject.String() != "" || len(csr.DNSNames)+len(csr.URIs)+len(csr.Extensions) != 0 {
		t.Fatalf("the CSR asks for names or extensions: %#v", csr.Subject)
	}
	if _, err := csrForPrivateKey([]byte("not a key")); err == nil {
		t.Fatal("a broken key produced a CSR")
	}
}

func expiredRenewalAnswer(renewed identity) *agentv1.RenewExpiredCertificateResponse {
	return &agentv1.RenewExpiredCertificateResponse{
		ClusterId: renewed.ClusterID, RouteHost: renewed.RouteHost,
		CertificatePem: renewed.CertificatePEM, CaBundlePem: renewed.AgentCAPEM,
		ExpiresAt: timestamppb.New(renewed.CertificateExpires), RenewAfter: timestamppb.New(renewed.CertificateRenewAfter),
		IdentityRevision: renewed.IdentityRevision, LifecycleGeneration: renewed.LifecycleGeneration,
	}
}

// The answer must keep the cluster and both epochs and be for the stored
// key; the identity keeps its installation and key.
func TestRenewedIdentityChecksTheAnswer(t *testing.T) {
	renewed := signedTestIdentity(t, time.Now(), time.Hour)
	expired := renewed
	expired.CertificateExpires = time.Now().Add(-time.Hour)
	selected, err := renewedIdentity(expired, expired.PrivateKeyPEM, expiredRenewalAnswer(renewed))
	if err != nil {
		t.Fatal(err)
	}
	if !selected.hasCertificate(time.Now()) || string(selected.PrivateKeyPEM) != string(expired.PrivateKeyPEM) ||
		selected.InstallationID != expired.InstallationID || !selected.CertificateExpires.Equal(renewed.CertificateExpires) {
		t.Fatalf("selected = %#v", selected)
	}

	otherEpoch := expiredRenewalAnswer(renewed)
	otherEpoch.LifecycleGeneration = 2
	if _, err := renewedIdentity(expired, expired.PrivateKeyPEM, otherEpoch); err == nil {
		t.Fatal("an answer for another lifecycle generation was accepted")
	}
	otherCluster := expiredRenewalAnswer(renewed)
	otherCluster.ClusterId = "rc-other"
	if _, err := renewedIdentity(expired, expired.PrivateKeyPEM, otherCluster); err == nil {
		t.Fatal("an answer for another cluster was accepted")
	}
	otherKey := signedTestIdentity(t, time.Now(), time.Hour)
	if _, err := renewedIdentity(expired, otherKey.PrivateKeyPEM, expiredRenewalAnswer(renewed)); err == nil {
		t.Fatal("a certificate for another key was accepted")
	}
	stale := expiredRenewalAnswer(renewed)
	stale.ExpiresAt = timestamppb.New(time.Now().Add(-time.Minute))
	if _, err := renewedIdentity(expired, expired.PrivateKeyPEM, stale); err == nil {
		t.Fatal("an already expired certificate was accepted")
	}
}

// While the writer cannot renew, every replica's serve loop says the
// certificate expired and when — at warning level once, then informational,
// since it retries every few seconds for as long as the outage lasts.
func TestServeLoopReportsAnExpiredCertificateOnceAtWarningLevel(t *testing.T) {
	expired := signedTestIdentity(t, time.Now().Add(-2*time.Hour), time.Hour)
	client := fake.NewSimpleClientset(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "identity", Namespace: "agent"}, Data: encodeIdentity(expired),
	})
	r := newServeLoopRuntime(t, client, func(context.Context, identity) (time.Duration, error) {
		t.Error("served an expired identity")
		return 0, nil
	})
	logPath := filepath.Join(t.TempDir(), "agent.log")
	loggerConfig := logpkg.DefaultConfig()
	loggerConfig.Output, loggerConfig.Format, loggerConfig.UseColoredOutput = logPath, "json", false
	logger, err := logpkg.New(loggerConfig)
	if err != nil {
		t.Fatal(err)
	}
	r.logger = logger
	r.cfg.RetryInitialDelay, r.cfg.RetryMaxDelay = 10*time.Millisecond, 20*time.Millisecond
	stop := runServeLoop(t, r)
	time.Sleep(200 * time.Millisecond)
	stop()
	_ = logger.Close()
	contents, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	warnings, infos := 0, 0
	for _, line := range strings.Split(string(contents), "\n") {
		if !strings.Contains(line, "certificate expired; waiting for the credential writer") {
			continue
		}
		if !strings.Contains(line, expired.CertificateExpires.UTC().Format(time.RFC3339)) {
			t.Fatalf("the line does not say when the certificate expired: %s", line)
		}
		switch level := strings.ToLower(line); {
		case strings.Contains(level, `"level":"warn`):
			warnings++
		case strings.Contains(level, `"level":"info`):
			infos++
		}
	}
	if warnings != 1 || infos == 0 {
		t.Fatalf("warnings=%d infos=%d, want 1 and some:\n%s", warnings, infos, contents)
	}
}

func TestExpiredRenewableNeedsACompleteExpiredIdentity(t *testing.T) {
	now := time.Now()
	current := signedTestIdentity(t, now, time.Hour)
	if current.expiredRenewable(now) || !current.hasCertificate(now) {
		t.Fatal("a valid identity counted as expired")
	}
	later := now.Add(2 * time.Hour)
	if !current.expiredRenewable(later) || current.hasCertificate(later) {
		t.Fatal("an expired identity was not renewable")
	}
	withoutInstallation := current
	withoutInstallation.InstallationID = ""
	withoutKey := current
	withoutKey.PrivateKeyPEM = nil
	if withoutInstallation.expiredRenewable(later) || withoutKey.expiredRenewable(later) || (identity{InstallationID: "x"}).expiredRenewable(later) {
		t.Fatal("an incomplete identity counted as renewable")
	}
}
