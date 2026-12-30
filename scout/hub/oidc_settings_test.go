// oidc_settings_test.go covers loadOIDCSettings: the guard exists
// exactly where the core requires it, an invalid verifier setting refuses the
// process there and only there — in Prepare before anything is built — and
// the report-only perimeter flag is read everywhere except embedded.
package hub

import (
	"strings"
	"testing"

	"go.uber.org/goleak"
	k8sfake "k8s.io/client-go/kubernetes/fake"

	"vortilis.com/vorpilot/internal/config"
)

func mapEnv(values map[string]string) config.EnvSource {
	return func(key string) (string, bool) {
		v, ok := values[key]
		return v, ok
	}
}

func TestLoadOIDCSettings_GuardOnlyWhereRequired(t *testing.T) {
	env := mapEnv(map[string]string{
		"SCOUT_OIDC_ISSUER": "https://issuer.test", "SCOUT_OIDC_AUDIENCE": "scout-test",
		"SCOUT_ADMIN_GROUPS": "ops, root", "SCOUT_OIDC_ENABLED": "true",
	})
	cfg := enrollmentConfig()

	guarded, err := loadOIDCSettings(cfg, true, env)
	if err != nil {
		t.Fatal(err)
	}
	if guarded.guard == nil || !guarded.perimeter || !guarded.guard.IsAdminGroups([]string{"root"}) {
		t.Fatalf("required: guard=%+v perimeter=%v, want the loaded guard and the perimeter", guarded.guard, guarded.perimeter)
	}

	unguarded, err := loadOIDCSettings(cfg, false, env)
	if err != nil || unguarded.guard != nil || !unguarded.perimeter {
		t.Fatalf("not required: %+v, %v; want no guard, the perimeter still reported", unguarded, err)
	}

	embedded := *cfg
	embedded.Embedded = true
	if settings, err := loadOIDCSettings(&embedded, false, env); err != nil || settings.perimeter {
		t.Fatalf("embedded: %+v, %v; want no perimeter", settings, err)
	}
}

func TestLoadOIDCSettings_InvalidVerifierRefusedOnlyWhereRequired(t *testing.T) {
	env := mapEnv(map[string]string{"SCOUT_OIDC_ISSUER": "https://issuer.test"}) // no audience
	cfg := enrollmentConfig()
	if _, err := loadOIDCSettings(cfg, true, env); err == nil || !strings.HasPrefix(err.Error(), "invalid OIDC verifier config: ") {
		t.Fatalf("required with an invalid verifier: %v, want the refusal", err)
	}
	if _, err := loadOIDCSettings(cfg, false, env); err != nil {
		t.Fatalf("not required: %v, want the invalid verifier ignored", err)
	}
}

// A list of commas names nobody, as an unset variable does: the hub would run
// with no administrator, or with one it guessed.
func TestLoadOIDCSettings_NoAdminGroupRefusedOnlyWhereRequired(t *testing.T) {
	cfg := enrollmentConfig()
	for _, groups := range []string{"", " , ,"} {
		env := mapEnv(map[string]string{
			"SCOUT_OIDC_ISSUER": "https://issuer.test", "SCOUT_OIDC_AUDIENCE": "scout-test", "SCOUT_ADMIN_GROUPS": groups,
		})
		if _, err := loadOIDCSettings(cfg, true, env); err == nil || !strings.HasPrefix(err.Error(), "SCOUT_ADMIN_GROUPS names no group") {
			t.Errorf("required with admin groups %q: %v, want the refusal", groups, err)
		}
		if _, err := loadOIDCSettings(cfg, false, env); err != nil {
			t.Errorf("not required with admin groups %q: %v, want them ignored", groups, err)
		}
	}
}

// Prepare refuses an invalid verifier setting before it builds anything: no
// instance, no goroutine left.
func TestPrepare_InvalidVerifierRefusedBeforeAnythingIsBuilt(t *testing.T) {
	oidcCfg := visOIDCConfig()
	oidcCfg.Audience = ""
	baseline := goleak.IgnoreCurrent()
	got, err := prepare(prepareDeps(t, enrollmentConfig(), oidcCfg, k8sfake.NewClientset()))
	if got != nil {
		got.Release()
		t.Fatal("Prepare returned an instance with an invalid verifier setting")
	}
	if err == nil || !strings.HasPrefix(err.Error(), "invalid OIDC verifier config: ") {
		t.Fatalf("Prepare error = %v, want the verifier refusal", err)
	}
	goleak.VerifyNone(t, baseline)
}
