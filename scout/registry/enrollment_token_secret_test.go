// enrollment_token_secret_test.go verifies that an enrollment token is its
// secret, not its ID: the ID is shown to administrators and written to the log.
package registry

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestKubernetesStore_AnEnrollmentTokenIDAloneAuthorizesNothing(t *testing.T) {
	store, _, _ := newFakeKubernetesStore(t)
	ctx := context.Background()
	registration, _, err := store.Resolve(ctx, ResolveRequest{
		InstallationID: "installation-identity-old", ClusterFingerprint: "fingerprint-a", DisplayName: "cluster",
	})
	if err != nil {
		t.Fatal(err)
	}
	create := func(request EnrollmentTokenRequest) EnrollmentToken {
		t.Helper()
		request.TTL, request.MaxInstallations = time.Hour, 1
		token, err := store.CreateEnrollmentToken(ctx, request)
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	another := create(EnrollmentTokenRequest{Kind: EnrollmentTokenKindStandard})
	foreignSecret := another.Value[strings.LastIndex(another.Value, ".")+1:]

	for name, token := range map[string]EnrollmentToken{
		"standard": create(EnrollmentTokenRequest{Kind: EnrollmentTokenKindStandard}),
		"recovery": create(EnrollmentTokenRequest{Kind: EnrollmentTokenKindRecovery, RecoveryClusterID: registration.ClusterID}),
	} {
		secretAt := strings.LastIndex(token.Value, ".") + 1
		last := "A"
		if strings.HasSuffix(token.Value, last) {
			last = "Q"
		}
		for guess, value := range map[string]string{
			"another token's secret":   token.Value[:secretAt] + foreignSecret,
			"one character is another": token.Value[:len(token.Value)-1] + last,
			"no secret":                token.Value[:secretAt],
		} {
			if _, err := store.AuthorizeEnrollment(ctx, value, "installation-identity-guess", "fingerprint-a"); !errors.Is(err, ErrInvalidEnrollmentToken) {
				t.Errorf("%s token, %s: %v, want ErrInvalidEnrollmentToken", name, guess, err)
			}
		}
		// The guesses spent nothing: the token's one installation is left.
		if _, err := store.AuthorizeEnrollment(ctx, token.Value, "installation-identity-new", "fingerprint-a"); err != nil {
			t.Errorf("%s token with its own secret: %v", name, err)
		}
	}
}
