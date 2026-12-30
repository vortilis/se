// kubernetes_enrollment_inventory_test.go verifies the non-secret token
// inventory: decoded fields, the used-installation count, and that
// undecodable token state is skipped instead of failing the page.
package registry

import (
	"context"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestKubernetesStore_ListEnrollmentTokensProjectsNonSecretState(t *testing.T) {
	store, _, _ := newFakeKubernetesStore(t)
	now := time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return now }
	ctx := context.Background()

	standard, err := store.CreateEnrollmentToken(ctx, EnrollmentTokenRequest{
		Kind: EnrollmentTokenKindStandard, TTL: time.Hour, MaxInstallations: 3, CreatedBy: "admin@example.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AuthorizeEnrollment(ctx, standard.Value, "installation-identity-0001", "fingerprint"); err != nil {
		t.Fatal(err)
	}
	registration, _, err := store.Resolve(ctx, ResolveRequest{
		InstallationID: "installation-identity-old", ClusterFingerprint: "k8suid:v1:" + strings.Repeat("a", 64), DisplayName: "cluster",
	})
	if err != nil {
		t.Fatal(err)
	}
	recovery, err := store.CreateEnrollmentToken(ctx, EnrollmentTokenRequest{
		Kind: EnrollmentTokenKindRecovery, TTL: time.Minute, MaxInstallations: 1, RecoveryClusterID: registration.ClusterID,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Undecodable state under the token label: a valid name with no schema,
	// and a name that is not a token ID at all.
	for _, name := range []string{enrollmentTokenSecretPrefix + strings.Repeat("a", 26), enrollmentTokenSecretPrefix + "short"} {
		if _, err := store.secrets.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{
			Name: name, Namespace: store.namespace, Labels: map[string]string{enrollmentTokenLabel: "true"},
		}}, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
	}

	page, err := store.ListEnrollmentTokens(ctx, 100, "")
	if err != nil {
		t.Fatal(err)
	}
	if page.Skipped != 2 || len(page.Tokens) != 2 {
		t.Fatalf("page = %+v", page)
	}
	byID := map[string]EnrollmentTokenInfo{}
	for _, token := range page.Tokens {
		byID[token.ID] = token
	}
	got := byID[standard.ID]
	if got.Kind != EnrollmentTokenKindStandard || got.CreatedBy != "admin@example.com" || got.MaxInstallations != 3 ||
		got.UsedInstallations != 1 || !got.ExpiresAt.Equal(now.Add(time.Hour)) || got.RecoveryClusterID != "" {
		t.Fatalf("standard token = %+v", got)
	}
	got = byID[recovery.ID]
	if got.Kind != EnrollmentTokenKindRecovery || got.RecoveryClusterID != registration.ClusterID ||
		got.MaxInstallations != 1 || got.UsedInstallations != 0 {
		t.Fatalf("recovery token = %+v", got)
	}
	if _, err := store.ListEnrollmentTokens(ctx, 0, ""); err == nil {
		t.Fatal("a zero page size was accepted")
	}
}

// proto3 refuses invalid UTF-8, so a creator cut inside a
// rune (or stored with bad bytes) would fail the whole inventory page.
func TestBoundedCreatorKeepsValidUTF8(t *testing.T) {
	long := strings.Repeat("a", maxEnrollmentTokenCreatorLength-1) + "é"
	if got := boundedCreator(long); !utf8.ValidString(got) || len(got) != maxEnrollmentTokenCreatorLength-1 {
		t.Fatalf("cut inside a rune: %d bytes, valid %v", len(got), utf8.ValidString(got))
	}
	if got := boundedCreator(" admin\xff@example.com "); !utf8.ValidString(got) || !strings.HasPrefix(got, "admin") {
		t.Fatalf("invalid bytes kept: %q", got)
	}
	if got := boundedCreator(" admin@example.com "); got != "admin@example.com" {
		t.Fatalf("plain creator = %q", got)
	}
}
