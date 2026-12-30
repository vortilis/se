// enrollment_store_test.go verifies hashed token persistence and authorization bounds.
package registry

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestKubernetesStore_EnrollmentTokenIsHashedBoundedAndRevocable(t *testing.T) {
	store, _, _ := newFakeKubernetesStore(t)
	now := time.Date(2026, 9, 21, 12, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return now }
	token, err := store.CreateEnrollmentToken(context.Background(), EnrollmentTokenRequest{
		Kind: EnrollmentTokenKindStandard, TTL: time.Hour, MaxInstallations: 2, CreatedBy: "admin@example.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	secret, err := store.secrets.Get(context.Background(), enrollmentTokenSecretPrefix+token.ID, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(secret.Data)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), token.Value) {
		t.Fatal("raw enrollment token was persisted")
	}
	for _, installation := range []string{"installation-identity-0001", "installation-identity-0002"} {
		if _, err := store.AuthorizeEnrollment(context.Background(), token.Value, installation, "fingerprint"); err != nil {
			t.Fatalf("authorize %s: %v", installation, err)
		}
	}
	if _, err := store.AuthorizeEnrollment(context.Background(), token.Value, "installation-identity-0001", "fingerprint"); err != nil {
		t.Fatalf("idempotent authorization consumed another slot: %v", err)
	}
	if _, err := store.AuthorizeEnrollment(context.Background(), token.Value, "installation-identity-0003", "fingerprint"); !errors.Is(err, ErrEnrollmentTokenExhausted) {
		t.Fatalf("quota error = %v", err)
	}
	if err := store.RevokeEnrollmentToken(context.Background(), token.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AuthorizeEnrollment(context.Background(), token.Value, "installation-identity-0001", "fingerprint"); !errors.Is(err, ErrInvalidEnrollmentToken) {
		t.Fatalf("revoked token error = %v", err)
	}
	if err := store.RevokeEnrollmentToken(context.Background(), token.ID); err != nil {
		t.Fatalf("idempotent revoke: %v", err)
	}
}

func TestKubernetesStore_EnrollmentTokenExpiryIsOpaque(t *testing.T) {
	store, _, _ := newFakeKubernetesStore(t)
	now := time.Date(2026, 9, 21, 12, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return now }
	token, err := store.CreateEnrollmentToken(context.Background(), EnrollmentTokenRequest{Kind: EnrollmentTokenKindStandard, TTL: time.Minute, MaxInstallations: 1})
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Minute)
	if _, err := store.AuthorizeEnrollment(context.Background(), token.Value, "installation-identity-0001", "fingerprint"); !errors.Is(err, ErrInvalidEnrollmentToken) {
		t.Fatalf("expired token error = %v", err)
	}
	if _, err := store.AuthorizeEnrollment(context.Background(), "v1.invalid.value", "installation-identity-0001", "fingerprint"); !errors.Is(err, ErrInvalidEnrollmentToken) {
		t.Fatalf("malformed token error = %v", err)
	}
}

func TestKubernetesStore_RecoveryTokenBindsClusterFingerprint(t *testing.T) {
	store, _, _ := newFakeKubernetesStore(t)
	registration, _, err := store.Resolve(context.Background(), ResolveRequest{
		InstallationID: "installation-identity-old", ClusterFingerprint: "k8suid:v1:" + strings.Repeat("a", 64), DisplayName: "cluster",
	})
	if err != nil {
		t.Fatal(err)
	}
	token, err := store.CreateEnrollmentToken(context.Background(), EnrollmentTokenRequest{
		Kind: EnrollmentTokenKindRecovery, TTL: time.Hour, MaxInstallations: 1, RecoveryClusterID: registration.ClusterID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AuthorizeEnrollment(context.Background(), token.Value, "installation-identity-new", "k8suid:v1:"+strings.Repeat("b", 64)); !errors.Is(err, ErrRecoveryFingerprint) {
		t.Fatalf("wrong fingerprint error = %v", err)
	}
	authorization, err := store.AuthorizeEnrollment(context.Background(), token.Value, "installation-identity-new", registration.Identity.ClusterFingerprint)
	if err != nil || authorization.RecoveryClusterID != registration.ClusterID ||
		authorization.RecoveryIdentityRevision != registration.IdentityRevision ||
		authorization.RecoveryLifecycleGeneration != registration.LifecycleGeneration {
		t.Fatalf("authorization = %#v, %v", authorization, err)
	}
}

func TestKubernetesStore_LegacyRecoveryTokenFailsClosedButStandardRemainsUsable(t *testing.T) {
	store, _, _ := newFakeKubernetesStore(t)
	registration, _, err := store.Resolve(context.Background(), ResolveRequest{
		InstallationID: "installation-identity-old", ClusterFingerprint: "fingerprint-a", DisplayName: "cluster",
	})
	if err != nil {
		t.Fatal(err)
	}
	recovery, err := store.CreateEnrollmentToken(context.Background(), EnrollmentTokenRequest{
		Kind: EnrollmentTokenKindRecovery, TTL: time.Hour, MaxInstallations: 1, RecoveryClusterID: registration.ClusterID,
	})
	if err != nil {
		t.Fatal(err)
	}
	standard, err := store.CreateEnrollmentToken(context.Background(), EnrollmentTokenRequest{
		Kind: EnrollmentTokenKindStandard, TTL: time.Hour, MaxInstallations: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tokenID := range []string{recovery.ID, standard.ID} {
		secret, getErr := store.secrets.Get(context.Background(), enrollmentTokenSecretPrefix+tokenID, metav1.GetOptions{})
		if getErr != nil {
			t.Fatal(getErr)
		}
		secret = secret.DeepCopy()
		secret.Data[tokenSchemaVersionKey] = []byte(legacyEnrollmentTokenSchemaVersion)
		delete(secret.Data, tokenRecoveryIdentityRevisionKey)
		delete(secret.Data, tokenRecoveryLifecycleGenerationKey)
		if _, updateErr := store.secrets.Update(context.Background(), secret, metav1.UpdateOptions{}); updateErr != nil {
			t.Fatal(updateErr)
		}
	}
	if _, err := store.AuthorizeEnrollment(context.Background(), recovery.Value, "installation-identity-new", "fingerprint-a"); !errors.Is(err, ErrStaleAgentLifecycle) {
		t.Fatalf("legacy recovery authorization error = %v, want ErrStaleAgentLifecycle", err)
	}
	if _, err := store.AuthorizeEnrollment(context.Background(), standard.Value, "installation-identity-new", "fingerprint-a"); err != nil {
		t.Fatalf("legacy standard authorization failed: %v", err)
	}
}

func TestKubernetesStore_RecoveryTokenRejectsNonCanonicalClusterID(t *testing.T) {
	store, _, _ := newFakeKubernetesStore(t)
	registration, _, err := store.Resolve(context.Background(), ResolveRequest{
		InstallationID: "installation-identity-0001", ClusterFingerprint: "fingerprint-a", DisplayName: "cluster",
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = store.CreateEnrollmentToken(context.Background(), EnrollmentTokenRequest{
		Kind: EnrollmentTokenKindRecovery, TTL: time.Hour, MaxInstallations: 1,
		RecoveryClusterID: " " + registration.ClusterID,
	})
	if !errors.Is(err, ErrInvalidRegistrationInput) {
		t.Fatalf("non-canonical recovery cluster ID error = %v", err)
	}
}

func TestKubernetesStore_CleanupExpiredEnrollmentTokens(t *testing.T) {
	store, _, _ := newFakeKubernetesStore(t)
	now := time.Date(2026, 9, 21, 12, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return now }
	expired, err := store.CreateEnrollmentToken(context.Background(), EnrollmentTokenRequest{Kind: EnrollmentTokenKindStandard, TTL: time.Minute, MaxInstallations: 1})
	if err != nil {
		t.Fatal(err)
	}
	active, err := store.CreateEnrollmentToken(context.Background(), EnrollmentTokenRequest{Kind: EnrollmentTokenKindStandard, TTL: time.Hour, MaxInstallations: 1})
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Minute)
	removed, err := store.CleanupExpiredEnrollmentTokens(context.Background(), 1)
	if err != nil || removed != 1 {
		t.Fatalf("cleanup = %d, %v", removed, err)
	}
	if _, err := store.secrets.Get(context.Background(), enrollmentTokenSecretPrefix+expired.ID, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expired token still exists: %v", err)
	}
	if _, err := store.secrets.Get(context.Background(), enrollmentTokenSecretPrefix+active.ID, metav1.GetOptions{}); err != nil {
		t.Fatalf("active token was removed: %v", err)
	}
}
