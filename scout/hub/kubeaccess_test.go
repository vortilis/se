// kubeaccess_test.go verifies the hub wiring of kubectl access:
// the backend applies only to a licensed standalone main Scout with the
// feature on, leader election, the policy and the catalog; elsewhere the
// service is still registered (FailedPrecondition for everyone), and a
// consumer role registers nothing. The settings are VorPilot Server's: Prepare
// loads them, malformed everywhere refused, out of bounds only where kubectl
// access can run, and the instance shows their rows.
package hub

import (
	"context"
	"slices"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"k8s.io/client-go/rest"

	"vortilis.com/vorpilot/internal/app"
	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/enterprise/adminvars"
	"vortilis.com/vorpilot/internal/enterprise/agentconfig"
	"vortilis.com/vorpilot/internal/enterprise/catalog"
	sescoutv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/kubeaccessconfig"
	"vortilis.com/vorpilot/internal/enterprise/leadership"
	"vortilis.com/vorpilot/internal/enterprise/oidcconfig"
	"vortilis.com/vorpilot/internal/enterprise/pfconfig"
	"vortilis.com/vorpilot/internal/enterprise/updatecheck"
	"vortilis.com/vorpilot/internal/enterprise/visibility"
)

func TestKubeAccessHubApplies_Table(t *testing.T) {
	type input struct {
		wiring wiring
		policy *visibility.Store
	}
	base := func() input {
		cfg := &config.Config{ProcessRole: config.ProcessRoleDefault}
		return input{
			wiring: wiring{
				Wiring:       app.Wiring{Config: cfg},
				inClusterEnv: inClusterEnv{InClusterConfig: &rest.Config{}},
				OIDC:         oidcconfig.Default(),
				LeaseManager: &leadership.LeaseManager{},
				Catalog:      &catalog.Catalog{},
				KubeAccess:   &kubeaccessconfig.Config{Enabled: true},
			},
			policy: &visibility.Store{},
		}
	}
	if in := base(); !kubeAccessHubApplies(in.wiring, in.policy) {
		t.Fatal("a licensed standalone main Scout with the feature on does not apply")
	}
	for name, mutate := range map[string]func(*input){
		"feature off":     func(in *input) { in.wiring.KubeAccess.Enabled = false },
		"no settings":     func(in *input) { in.wiring.KubeAccess = nil },
		"embedded":        func(in *input) { in.wiring.Config.Embedded = true },
		"kube-proxy role": func(in *input) { in.wiring.Config.ProcessRole = kubeaccessconfig.Role },
		"port-forward":    func(in *input) { in.wiring.Config.ProcessRole = pfconfig.Role },
		"no OIDC":         func(in *input) { in.wiring.OIDC = nil },
		"not in cluster":  func(in *input) { in.wiring.InClusterConfig = nil },
		"no leader":       func(in *input) { in.wiring.LeaseManager = nil },
		"no policy":       func(in *input) { in.policy = nil },
		"no catalog":      func(in *input) { in.wiring.Catalog = nil },
	} {
		in := base()
		mutate(&in)
		if kubeAccessHubApplies(in.wiring, in.policy) {
			t.Errorf("%s: applies", name)
		}
	}
}

func TestWireKubeAccessHub_RegistersAnInertServiceElsewhere(t *testing.T) {
	registrar := &recordingRegistrar{}
	w := wiring{Wiring: app.Wiring{
		Config:    &config.Config{ProcessRole: config.ProcessRoleDefault, Embedded: true},
		Registrar: registrar, Log: quietLogger(t),
	}, KubeAccess: kubeaccessconfig.Default()}
	runtime, err := wireKubeAccessHub(w, nil)
	if err != nil || runtime != nil {
		t.Fatalf("Desktop's wiring = %v, %v", runtime, err)
	}
	if len(registrar.kubeRegistered) != 1 {
		t.Fatalf("registered %d services", len(registrar.kubeRegistered))
	}
	_, err = registrar.kubeRegistered[0].ListMyKubeTokens(context.Background(), &sescoutv1.ListMyKubeTokensRequest{})
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("inert service answered %v", err)
	}

	consumer := &recordingRegistrar{}
	w.Config = &config.Config{ProcessRole: pfconfig.Role}
	w.Registrar = consumer
	if runtime, err := wireKubeAccessHub(w, nil); err != nil || runtime != nil || len(consumer.kubeRegistered) != 0 {
		t.Fatalf("consumer role wiring = %v, %v, %d services", runtime, err, len(consumer.kubeRegistered))
	}
}

// defaultKubeAccess is the settings Prepare loads from an empty environment,
// for instances a test builds by hand.
func defaultKubeAccess() *kubeAccessSettings {
	return &kubeAccessSettings{settings: *kubeaccessconfig.Default()}
}

// Prepare's settings reach the instance (what Wire hands the hub wiring), and
// the instance's rows merge with the core's rows as the page shows them: the
// core's sessions rows, hub port-forward's, then the agents' and kubectl
// access's own groups, then the core's last group.
func TestPrepare_KubeAccessSettingsAndAdminRows(t *testing.T) {
	t.Setenv("SCOUT_KUBE_ACCESS_ENABLED", "true")
	t.Setenv("SCOUT_KUBE_ACCESS_MAX_STREAMS", "4096")
	prepared, err := (&seamExtension{}).Prepare(prepareDeps(t, app.DefaultConfig(), nil, nil).PrepareDeps)
	if err != nil {
		t.Fatal(err)
	}
	defer prepared.Release()
	if loaded := instanceOf(prepared).kubeAccess.loaded(); loaded == nil || !loaded.Enabled || loaded.MaxStreams != 4096 {
		t.Fatalf("Prepare's kubectl settings = %+v", loaded)
	}

	defaults, err := config.Defaults()
	if err != nil {
		t.Fatal(err)
	}
	merged, err := adminvars.Merge(adminvars.Core(config.ProcessEnv(), defaults, defaults), instanceOf(prepared).adminVariables())
	if err != nil {
		t.Fatalf("the registry refuses the rows: %v", err)
	}
	var groups []string
	pf, kube := -1, -1
	for i, v := range merged {
		if len(groups) == 0 || groups[len(groups)-1] != v.Var.Group {
			groups = append(groups, v.Var.Group)
		}
		if strings.HasPrefix(v.Var.Name, "SCOUT_PF_") && pf < 0 {
			pf = i
		}
		if strings.HasPrefix(v.Var.Name, "SCOUT_KUBE_ACCESS_") && kube < 0 {
			kube = i
		}
	}
	if pf < 0 || kube < 0 || merged[pf].Var.Group != adminvars.GroupSessions || merged[pf-1].Var.Group != adminvars.GroupSessions {
		t.Fatalf("hub port-forward rows are not at the end of the core's sessions group: %v", groups)
	}
	tail := groups[len(groups)-5:]
	if want := []string{adminvars.GroupSessions, agentconfig.AdminGroup, kubeaccessconfig.AdminGroup, updatecheck.AdminGroup, adminvars.GroupLogs}; !slices.Equal(tail, want) {
		t.Fatalf("groups end with %v, want %v", tail, want)
	}
	if !merged[kube].Var.Important || merged[kube].Var.Name != "SCOUT_KUBE_ACCESS_MAX_REQUESTS_PER_USER" {
		t.Fatalf("first kubectl row = %+v", merged[kube])
	}
}

// Wire refuses an instance without Prepare's settings instead of turning
// kubectl access off whatever the environment says.
func TestWire_RefusesWithoutKubeAccessSettings(t *testing.T) {
	_, err := (&instance{auth: &authParts{log: quietLogger(t)}}).Wire(app.Wiring{Config: app.DefaultConfig(), Log: quietLogger(t)})
	if err == nil || !strings.Contains(err.Error(), "settings were not loaded") {
		t.Fatalf("Wire without settings = %v", err)
	}
	_, err = (&instance{auth: &authParts{log: quietLogger(t)}, hub: testHub(), kubeAccess: defaultKubeAccess()}).Wire(
		app.Wiring{Config: app.DefaultConfig(), Log: quietLogger(t)})
	if err == nil || !strings.Contains(err.Error(), "settings were not loaded") {
		t.Fatalf("Wire without agent settings = %v", err)
	}
	_, err = (&instance{
		auth: &authParts{log: quietLogger(t)}, kubeAccess: defaultKubeAccess(), agents: testAgents(*agentconfig.DefaultAgentEnrollmentConfig()),
	}).Wire(app.Wiring{Config: app.DefaultConfig(), Log: quietLogger(t)})
	if err == nil || !strings.Contains(err.Error(), "settings were not loaded") {
		t.Fatalf("Wire without hub settings = %v", err)
	}
	_, err = (&instance{
		auth: &authParts{log: quietLogger(t)}, hub: testHub(), kubeAccess: defaultKubeAccess(),
		agents: testAgents(*agentconfig.DefaultAgentEnrollmentConfig()),
	}).Wire(app.Wiring{Config: app.DefaultConfig(), Log: quietLogger(t)})
	if err == nil || !strings.Contains(err.Error(), "settings were not loaded") {
		t.Fatalf("Wire without impersonation settings = %v", err)
	}
	if _, err := wireKubeAccessHub(wiring{Wiring: app.Wiring{Config: app.DefaultConfig()}}, nil); err == nil {
		t.Fatal("the hub wiring accepted no kubectl settings")
	}
}

func TestLoadKubeAccessSettings_MalformedEverywhereBoundsWhereItRuns(t *testing.T) {
	env := func(values map[string]string) config.EnvSource {
		return func(key string) (string, bool) { v, ok := values[key]; return v, ok }
	}
	licensed := &config.Config{LicensingRequired: true}
	ce := &config.Config{}

	if _, err := loadKubeAccessSettings(ce, env(map[string]string{"SCOUT_KUBE_ACCESS_ENABLED": "maybe"})); err == nil ||
		!strings.Contains(err.Error(), "SCOUT_KUBE_ACCESS_ENABLED") {
		t.Fatalf("malformed value = %v, want it refused", err)
	}
	outOfBounds := env(map[string]string{"SCOUT_KUBE_ACCESS_MAX_STREAMS": "0"})
	if _, err := loadKubeAccessSettings(licensed, outOfBounds); err == nil || !strings.Contains(err.Error(), "SCOUT_KUBE_ACCESS_MAX_STREAMS") {
		t.Fatalf("out of bounds on a licensed hub = %v, want it refused", err)
	}
	if _, err := loadKubeAccessSettings(ce, outOfBounds); err != nil {
		t.Fatalf("out of bounds where kubectl access never runs = %v", err)
	}

	settings, err := loadKubeAccessSettings(licensed, env(map[string]string{
		"SCOUT_KUBE_ACCESS_ENABLED": "true", "SCOUT_KUBE_ACCESS_MAX_STREAMS": "4096",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if !settings.loaded().Enabled || settings.loaded().MaxStreams != 4096 {
		t.Fatalf("settings = %+v", settings.settings)
	}
	rows := (&instance{kubeAccess: settings}).adminVariables()
	at := slices.IndexFunc(rows, func(v adminvars.Row) bool { return v.Var.Name == "SCOUT_KUBE_ACCESS_MAX_STREAMS" })
	if at < 0 || rows[at].Value != "4096" || !rows[at].InEnvironment {
		t.Fatalf("instance rows = %+v", rows)
	}
	var none *kubeAccessSettings
	if none.loaded() != nil || len((&instance{}).adminVariables()) != 0 {
		t.Fatal("an instance without settings shows rows")
	}
}
