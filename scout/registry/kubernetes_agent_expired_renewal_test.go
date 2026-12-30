// kubernetes_agent_expired_renewal_test.go verifies who may renew an agent
// certificate after it expired and the expiry the admin view shows.
package registry

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
)

const (
	expiredRenewalInstallation = "installation-identity-0001"
	expiredRenewalFingerprint  = "k8suid:v1:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
)

// expiredRenewalFixture is one registration whose epoch holds certificate
// records for the given key hashes with the given lifetimes, bound at start.
type expiredRenewalFixture struct {
	store        *KubernetesStore
	registration Registration
	now          time.Time
}

func newExpiredRenewalFixture(t *testing.T, lifetimes map[string]time.Duration) *expiredRenewalFixture {
	t.Helper()
	store, _, _ := newFakeKubernetesStore(t)
	fixture := &expiredRenewalFixture{store: store, now: time.Date(2026, 10, 5, 12, 0, 0, 0, time.UTC)}
	store.now = func() time.Time { return fixture.now }
	registration, _, err := store.Resolve(context.Background(), ResolveRequest{
		InstallationID: expiredRenewalInstallation, ClusterFingerprint: expiredRenewalFingerprint, DisplayName: "cluster",
	})
	if err != nil {
		t.Fatal(err)
	}
	serial := 0
	for keyHash, lifetime := range lifetimes {
		serial++
		_, linked, err := store.BindAgentCertificate(context.Background(), registration, AgentCertificateRecord{
			PublicKeyHash: keyHash, SerialNumber: strings.Repeat("a", serial), CertificatePEM: []byte("certificate-" + keyHash),
			CABundlePEM: []byte("ca"), ExpiresAt: fixture.now.Add(lifetime),
		}, 8)
		if err != nil {
			t.Fatal(err)
		}
		registration = linked
	}
	fixture.registration = registration
	return fixture
}

func (f *expiredRenewalFixture) request(keyHash string, grace time.Duration) ExpiredRenewalRequest {
	return ExpiredRenewalRequest{
		ClusterID: f.registration.ClusterID, InstallationID: expiredRenewalInstallation,
		ClusterFingerprint: expiredRenewalFingerprint, PublicKeyHash: keyHash, Grace: grace,
	}
}

func (f *expiredRenewalFixture) candidate(t *testing.T, request ExpiredRenewalRequest) (ExpiredRenewal, error) {
	t.Helper()
	return f.store.ExpiredRenewalCandidate(context.Background(), request)
}

// Once every certificate expired, any key of the epoch renews
// within the grace — the newest and an older one alike.
func TestExpiredRenewalCandidate_AnyKeyOfTheEpochOnceAllExpired(t *testing.T) {
	fixture := newExpiredRenewalFixture(t, map[string]time.Duration{"key-old": time.Hour, "key-new": 2 * time.Hour})
	fixture.now = fixture.now.Add(3 * time.Hour)
	for _, key := range []string{"key-new", "key-old"} {
		renewal, err := fixture.candidate(t, fixture.request(key, 3*time.Hour))
		if err != nil {
			t.Fatalf("%s: %v", key, err)
		}
		if renewal.Current || renewal.Record.PublicKeyHash != key || renewal.Registration.ClusterID != fixture.registration.ClusterID ||
			renewal.Registration.LifecycleGeneration != fixture.registration.LifecycleGeneration {
			t.Fatalf("%s: renewal = %#v", key, renewal)
		}
	}
}

// While another certificate of the epoch is valid, an expired key does
// not come back — its holder is not the agent that renews.
func TestExpiredRenewalCandidate_RefusedWhileAnotherCertificateIsValid(t *testing.T) {
	fixture := newExpiredRenewalFixture(t, map[string]time.Duration{"key-old": time.Hour, "key-new": 5 * time.Hour})
	start := fixture.now
	fixture.now = fixture.now.Add(2 * time.Hour)
	_, err := fixture.candidate(t, fixture.request("key-old", 24*time.Hour))
	if !errors.Is(err, ErrAgentCertificateCurrent) {
		t.Fatalf("error = %v, want ErrAgentCertificateCurrent", err)
	}
	// The agent learns when the hub will take it: once the other one expired.
	if want := start.Add(5 * time.Hour).UTC().Format(time.RFC3339); !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "renews this one after that") {
		t.Fatalf("error %q does not say the hub renews it after %s", err, want)
	}
	// No promise the hub will not keep. With the renewal after
	// expiry off the answer says so at once; when this key leaves the grace
	// (1h + 2h) before the other certificate expires (5h), only recovery helps.
	if _, err := fixture.candidate(t, fixture.request("key-old", 0)); !errors.Is(err, ErrExpiredRenewalDisabled) {
		t.Fatalf("grace off: error = %v, want ErrExpiredRenewalDisabled", err)
	}
	_, err = fixture.candidate(t, fixture.request("key-old", 2*time.Hour))
	if !errors.Is(err, ErrAgentCertificateCurrent) || strings.Contains(err.Error(), "renews this one") || !strings.Contains(err.Error(), "explicit recovery is required") {
		t.Fatalf("short grace: error = %v, want a refusal without a promise", err)
	}
}

// A key whose certificate is still valid gets that certificate back: a
// retry after a renewal whose answer was lost.
func TestExpiredRenewalCandidate_ValidKeyIsAnIdempotentRetry(t *testing.T) {
	fixture := newExpiredRenewalFixture(t, map[string]time.Duration{"key-old": time.Hour, "key-new": 5 * time.Hour})
	fixture.now = fixture.now.Add(2 * time.Hour)
	renewal, err := fixture.candidate(t, fixture.request("key-new", 0))
	if err != nil || !renewal.Current || renewal.Record.PublicKeyHash != "key-new" {
		t.Fatalf("renewal = %#v, %v", renewal, err)
	}
}

// Revoke stays fail-closed; the key is proven, so the answer names it.
func TestExpiredRenewalCandidate_RevokedRegistrationIsRefused(t *testing.T) {
	fixture := newExpiredRenewalFixture(t, map[string]time.Duration{"key": time.Hour})
	if _, err := fixture.store.RevokeAgentAccess(context.Background(), fixture.registration.ClusterID); err != nil {
		t.Fatal(err)
	}
	fixture.now = fixture.now.Add(2 * time.Hour)
	if _, err := fixture.candidate(t, fixture.request("key", 24*time.Hour)); !errors.Is(err, ErrAgentAccessRevoked) {
		t.Fatalf("error = %v, want ErrAgentAccessRevoked", err)
	}
}

// Recovery starts a new epoch without the old records; the old key is
// unknown from then on.
func TestExpiredRenewalCandidate_KeyFromBeforeRecoveryIsUnknown(t *testing.T) {
	fixture := newExpiredRenewalFixture(t, map[string]time.Duration{"key": time.Hour})
	recovered, err := fixture.store.RecoverRegistration(context.Background(), fixture.registration.ClusterID, recoveryRequestAt(fixture.registration, ResolveRequest{
		InstallationID: "installation-identity-0002", ClusterFingerprint: expiredRenewalFingerprint, DisplayName: "cluster",
	}))
	if err != nil {
		t.Fatal(err)
	}
	fixture.now = fixture.now.Add(2 * time.Hour)
	for _, installation := range []string{expiredRenewalInstallation, "installation-identity-0002"} {
		request := fixture.request("key", 24*time.Hour)
		request.ClusterID = recovered.ClusterID
		request.InstallationID = installation
		if _, err := fixture.candidate(t, request); !errors.Is(err, ErrInvalidAgentCertificate) {
			t.Fatalf("%s: error = %v, want ErrInvalidAgentCertificate", installation, err)
		}
	}
}

// Before the key is proven every refusal is the same.
func TestExpiredRenewalCandidate_UnprovenCallersGetOneAnswer(t *testing.T) {
	fixture := newExpiredRenewalFixture(t, map[string]time.Duration{"key": time.Hour})
	fixture.now = fixture.now.Add(2 * time.Hour)
	for name, mutate := range map[string]func(*ExpiredRenewalRequest){
		"unknown cluster":      func(r *ExpiredRenewalRequest) { r.ClusterID = "rc-00000000-0000-0000-0000-000000000000" },
		"empty cluster":        func(r *ExpiredRenewalRequest) { r.ClusterID = "" },
		"other installation":   func(r *ExpiredRenewalRequest) { r.InstallationID = "installation-identity-9999" },
		"other fingerprint":    func(r *ExpiredRenewalRequest) { r.ClusterFingerprint = "k8suid:v1:" + strings.Repeat("b", 64) },
		"key never issued":     func(r *ExpiredRenewalRequest) { r.PublicKeyHash = "key-unknown" },
		"empty key":            func(r *ExpiredRenewalRequest) { r.PublicKeyHash = "" },
		"unknown key, grace 0": func(r *ExpiredRenewalRequest) { r.PublicKeyHash = "key-unknown"; r.Grace = 0 },
	} {
		request := fixture.request("key", 24*time.Hour)
		mutate(&request)
		if _, err := fixture.candidate(t, request); !errors.Is(err, ErrInvalidAgentCertificate) {
			t.Fatalf("%s: error = %v, want ErrInvalidAgentCertificate", name, err)
		}
	}
}

// The grace bounds the renewal; zero turns it off.
func TestExpiredRenewalCandidate_GraceBoundsTheRenewal(t *testing.T) {
	fixture := newExpiredRenewalFixture(t, map[string]time.Duration{"key": time.Hour})
	fixture.now = fixture.now.Add(time.Hour + 10*time.Minute)
	if _, err := fixture.candidate(t, fixture.request("key", 10*time.Minute)); err != nil {
		t.Fatalf("renewal at the edge of the grace: %v", err)
	}
	if _, err := fixture.candidate(t, fixture.request("key", 10*time.Minute-time.Second)); !errors.Is(err, ErrExpiredRenewalGrace) {
		t.Fatalf("error = %v, want ErrExpiredRenewalGrace", err)
	}
	if _, err := fixture.candidate(t, fixture.request("key", 0)); !errors.Is(err, ErrExpiredRenewalDisabled) {
		t.Fatalf("error = %v, want ErrExpiredRenewalDisabled", err)
	}
}

// The admitted renewal goes through the real store end to end: the new leaf is
// bound in the same epoch, the expired record is pruned, the new leaf
// authenticates, a retry is answered with it, and a revoke between the check
// and the write wins.
func TestExpiredRenewal_BindsInTheSameEpochAndAuthenticates(t *testing.T) {
	ctx := context.Background()
	store, _, _ := newFakeKubernetesStore(t)
	now := time.Date(2026, 10, 5, 12, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return now }
	registration, _, err := store.Resolve(ctx, ResolveRequest{
		InstallationID: expiredRenewalInstallation, ClusterFingerprint: expiredRenewalFingerprint, DisplayName: "cluster",
	})
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	bindLeaf := func(base Registration) (*x509.Certificate, Registration, error) {
		leaf, leafPEM := makeAgentAuthenticationCertificate(t, key, base.ClusterID, now)
		_, keyHash, serial, err := agentCertificateIdentity(leaf, now)
		if err != nil {
			t.Fatal(err)
		}
		_, bound, err := store.BindAgentCertificate(ctx, base, AgentCertificateRecord{
			PublicKeyHash: keyHash, SerialNumber: serial, CertificatePEM: leafPEM, CABundlePEM: leafPEM, ExpiresAt: leaf.NotAfter,
		}, 4)
		return leaf, bound, err
	}
	first, linked, err := bindLeaf(registration)
	if err != nil {
		t.Fatal(err)
	}
	_, keyHash, _, err := agentCertificateIdentity(first, now)
	if err != nil {
		t.Fatal(err)
	}
	request := ExpiredRenewalRequest{
		ClusterID: linked.ClusterID, InstallationID: expiredRenewalInstallation,
		ClusterFingerprint: expiredRenewalFingerprint, PublicKeyHash: keyHash, Grace: 24 * time.Hour,
	}

	now = now.Add(2 * time.Hour)
	renewal, err := store.ExpiredRenewalCandidate(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	second, bound, err := bindLeaf(renewal.Registration)
	if err != nil {
		t.Fatal(err)
	}
	if bound.IdentityRevision != linked.IdentityRevision || bound.LifecycleGeneration != linked.LifecycleGeneration {
		t.Fatalf("the renewal moved the epoch: %d/%d → %d/%d", linked.IdentityRevision, linked.LifecycleGeneration, bound.IdentityRevision, bound.LifecycleGeneration)
	}
	secret, err := store.secrets.Get(ctx, bound.AgentCredentialSecretName, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	_, _, records, err := decodeAgentCredentialData(secret)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 || !records[0].ExpiresAt.Equal(second.NotAfter) {
		t.Fatalf("records after the renewal = %#v, want only the new one", records)
	}
	if _, _, err := store.AuthenticateAgentCertificate(ctx, second); err != nil {
		t.Fatalf("the renewed leaf does not authenticate: %v", err)
	}
	if retry, err := store.ExpiredRenewalCandidate(ctx, request); err != nil || !retry.Current || !retry.Record.ExpiresAt.Equal(second.NotAfter) {
		t.Fatalf("retry = %#v, %v; want the current record", retry, err)
	}

	now = now.Add(2 * time.Hour)
	late, err := store.ExpiredRenewalCandidate(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.RevokeAgentAccess(ctx, linked.ClusterID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := bindLeaf(late.Registration); !errors.Is(err, ErrStaleAgentLifecycle) {
		t.Fatalf("a renewal admitted before a revoke was bound after it: %v", err)
	}
}

type certificateReaderStub struct {
	expiresAt time.Time
	err       error
}

func (s certificateReaderStub) AgentCertificateExpiry(context.Context, Registration) (time.Time, error) {
	return s.expiresAt, s.err
}

// The gateway's half: GetRegistration carries the expiry and, with a grace,
// the time until which the agent still renews on its own.
func TestService_GetRegistrationCarriesCertificateExpiry(t *testing.T) {
	expiresAt := time.Date(2026, 10, 19, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name      string
		options   []ServiceOption
		expiry    bool
		renewable bool
	}{
		{"no reader", nil, false, false},
		{"grace", []ServiceOption{WithAgentCertificateReader(certificateReaderStub{expiresAt: expiresAt}, 90*24*time.Hour)}, true, true},
		{"grace off", []ServiceOption{WithAgentCertificateReader(certificateReaderStub{expiresAt: expiresAt}, 0)}, true, false},
		{"no certificate", []ServiceOption{WithAgentCertificateReader(certificateReaderStub{}, time.Hour)}, false, false},
		// A failed read of the credential Secret leaves the expiry out; the
		// rest of the admin view still answers.
		{"read failed", []ServiceOption{WithAgentCertificateReader(certificateReaderStub{expiresAt: expiresAt, err: errors.New("secret unavailable")}, time.Hour)}, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			service := newTestRegistryServiceWithOptions(t, &scriptedStore{}, tc.options...)
			response, err := service.GetRegistration(context.Background(), &controlv1.GetRegistrationRequest{ClusterId: "rc-1"})
			if err != nil {
				t.Fatal(err)
			}
			if got := response.GetAgentCertificateExpiresAt() != nil; got != tc.expiry {
				t.Fatalf("expiry present = %v, want %v", got, tc.expiry)
			}
			if tc.expiry && !response.GetAgentCertificateExpiresAt().AsTime().Equal(expiresAt) {
				t.Fatalf("expiry = %s", response.GetAgentCertificateExpiresAt().AsTime())
			}
			if got := response.GetAgentCertificateRenewableUntil() != nil; got != tc.renewable {
				t.Fatalf("renewable-until present = %v, want %v", got, tc.renewable)
			}
			if tc.renewable && !response.GetAgentCertificateRenewableUntil().AsTime().Equal(expiresAt.Add(90*24*time.Hour)) {
				t.Fatalf("renewable until = %s", response.GetAgentCertificateRenewableUntil().AsTime())
			}
		})
	}
}

// The admin view reports the latest expiry of the current epoch and
// nothing once the registration left it.
func TestAgentCertificateExpiry_LatestOfTheCurrentEpoch(t *testing.T) {
	fixture := newExpiredRenewalFixture(t, map[string]time.Duration{"key-old": time.Hour, "key-new": 2 * time.Hour})
	expiry, err := fixture.store.AgentCertificateExpiry(context.Background(), fixture.registration)
	if err != nil || !expiry.Equal(fixture.now.Add(2*time.Hour)) {
		t.Fatalf("expiry = %s, %v", expiry, err)
	}
	none, err := fixture.store.AgentCertificateExpiry(context.Background(), Registration{ClusterID: "rc-none"})
	if err != nil || !none.IsZero() {
		t.Fatalf("expiry without a credential Secret = %s, %v", none, err)
	}
	revoked, err := fixture.store.RevokeAgentAccess(context.Background(), fixture.registration.ClusterID)
	if err != nil {
		t.Fatal(err)
	}
	if expiry, err := fixture.store.AgentCertificateExpiry(context.Background(), revoked); err != nil || !expiry.IsZero() {
		t.Fatalf("expiry after revoke = %s, %v", expiry, err)
	}
}
