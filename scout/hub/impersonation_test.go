// impersonation_test.go covers impersonation as the hub assembles it:
// Prepare loads its settings and shows their Admins area rows, and
// the instance builds the server access registry exactly where it is
// needed — a licensed main Scout, never scout-pf nor an unlicensed one.
// That the Impersonator follows the license is pinned in auth_app_test.go
// (TestLicense_MeetsTheInstanceAndReachesWire).
package hub

import (
	"slices"
	"testing"

	"k8s.io/client-go/rest"

	"vortilis.com/vorpilot/internal/app"
	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/enterprise/impersonationconfig"
	"vortilis.com/vorpilot/internal/enterprise/pfconfig"
	"vortilis.com/vorpilot/internal/kubernetes"
)

func TestPrepare_LoadsImpersonationSettingsAndRows(t *testing.T) {
	t.Setenv("SCOUT_IMPERSONATE_GROUP_PREFIX", " vp: ")
	t.Setenv("SCOUT_INFORMER_IDENTITY", "token")
	prepared, err := prepare(prepareDeps(t, enrollmentConfig(), nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	defer prepared.Release()
	in := instanceOf(prepared)
	if in.impersonation == nil || in.impersonation.GroupPrefix != "vp:" || !in.impersonation.TokenIdentity {
		t.Fatalf("Prepare's impersonation settings = %+v, want vp: and token", in.impersonation)
	}
	var names []string
	for _, row := range in.adminVariables() {
		names = append(names, row.Var.Name)
	}
	for _, want := range []string{"SCOUT_INFORMER_IDENTITY", "SCOUT_IMPERSONATE_GROUP_PREFIX"} {
		if !slices.Contains(names, want) {
			t.Errorf("%s is not among the instance's rows %v", want, names)
		}
	}
}

func TestInstance_AccessRegistryOnTheLicensedMainScoutOnly(t *testing.T) {
	cm, err := kubernetes.NewClusterManagerWithConfig(&rest.Config{Host: "https://127.0.0.1:1", BearerToken: "token"}, "direct")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cm.Stop() })
	deps := app.AccessRegistryDeps{Backend: kubernetes.NewAccessBackend(cm, 0), Log: quietLogger(t)}

	licensed := enrollmentConfig()
	licensed.LicensingRequired = true
	unlicensed := *licensed
	unlicensed.LicensingRequired = false
	portForward := *licensed
	portForward.ProcessRole = pfconfig.Role
	for name, tc := range map[string]struct {
		cfg  *config.Config
		want bool
	}{
		"licensed main Scout":   {licensed, true},
		"unlicensed main Scout": {&unlicensed, false},
		"scout-pf":              {&portForward, false},
		"no config":             {nil, false},
	} {
		in := &instance{cfg: tc.cfg, impersonation: impersonationconfig.Default()}
		registry := in.AccessRegistry(deps)
		if (registry != nil) != tc.want {
			t.Errorf("%s: registry = %v, want one: %v", name, registry != nil, tc.want)
		}
		if registry != nil {
			if !registry.ForCallers() {
				t.Errorf("%s: want the registry for callers", name)
			}
			registry.Stop()
		}
	}
}
