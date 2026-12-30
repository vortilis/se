// portforward_test.go covers the parts of hub port-forward's control plane
// that need no App: the readiness automaton of the scout-pf
// runtime over its policy cache, the roles that start ClusterManager
// themselves (scout-pf never starts it), the SCOUT_PF_* the provider reads
// from the environment, the writer metric on the core's registry, the processes
// where hub port-forward does not apply, and the license's port-forward
// entitlement. portforward_app_test.go runs it in a real App.
package hub

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	k8sfake "k8s.io/client-go/kubernetes/fake"
	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/app"
	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/core/session"
	"vortilis.com/vorpilot/internal/enterprise/adminvars"
	"vortilis.com/vorpilot/internal/enterprise/agentconfig"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
	"vortilis.com/vorpilot/internal/enterprise/leadership"
	"vortilis.com/vorpilot/internal/enterprise/pfauthority"
	"vortilis.com/vorpilot/internal/enterprise/pfconfig"
	"vortilis.com/vorpilot/internal/server"
	"vortilis.com/vorpilot/internal/service"
)

func portForwardTestDeps(t *testing.T, cfg *config.Config) app.PortForwardDeps {
	t.Helper()
	log := quietLogger(t)
	manager := session.NewSessionManager()
	t.Cleanup(func() { _ = manager.Shutdown() })
	return app.PortForwardDeps{
		Config: cfg, Sessions: manager, SessionService: service.NewSessionService(manager, nil, log), Log: log,
	}
}

// remotePortForwardEnabled reports whether the SessionService serves remote
// port-forward: a remote Create without an owner identity is then
// Unauthenticated; without the remote service it is FailedPrecondition.
func remotePortForwardEnabled(t *testing.T, deps app.PortForwardDeps) bool {
	t.Helper()
	_, err := deps.SessionService.CreatePortForward(context.Background(), &pbv1.PortForwardRequest{
		ClusterName: "c", Namespace: "default", Target: &pbv1.PortForwardRequest_PodName{PodName: "p"},
		ForceMode: pbv1.PortForwardMode_REMOTE,
	})
	switch status.Code(err) {
	case codes.Unauthenticated:
		return true
	case codes.FailedPrecondition:
		return false
	default:
		t.Fatalf("remote Create without an owner = %v", err)
		return false
	}
}

func TestPortForwardRuntime_ReadinessTransitions(t *testing.T) {
	cache := pfauthority.NewCache(time.Minute, time.Minute)
	runtime := &portForwardRuntime{cache: cache}

	if got := runtime.Readiness(); got != "PF_AUTHORITY_STALE" {
		t.Fatalf("without snapshot = %q", got)
	}
	_, _, err := cache.Observe(&controlv1.WatchPortForwardPolicyResponse{
		AuthorityEpoch: "epoch", Sequence: 1,
		EventType: &controlv1.WatchPortForwardPolicyResponse_Snapshot{Snapshot: &controlv1.PortForwardPolicySnapshot{DeploymentAllowed: true}},
	}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if got := runtime.Readiness(); got != "PF_RECONCILE_REQUIRED" {
		t.Fatalf("before reconcile = %q", got)
	}
	if err := cache.CompleteReconcile(&controlv1.ReconcilePortForwardsResponse{AuthorityEpoch: "epoch", SnapshotSequence: 1, DeploymentAllowed: true}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if got := runtime.Readiness(); got != "READY" {
		t.Fatalf("fresh reconciled = %q", got)
	}
	cache.MarkDisconnected(time.Now())
	if got := runtime.Readiness(); got != "PF_AUTHORITY_STALE" {
		t.Fatalf("disconnected after reconcile = %q", got)
	}
	_, _, err = cache.Observe(&controlv1.WatchPortForwardPolicyResponse{
		AuthorityEpoch: "next-epoch", Sequence: 1,
		EventType: &controlv1.WatchPortForwardPolicyResponse_Snapshot{Snapshot: &controlv1.PortForwardPolicySnapshot{DeploymentAllowed: true}},
	}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if got := runtime.Readiness(); got != "PF_RECONCILE_REQUIRED" {
		t.Fatalf("new epoch before reconcile = %q", got)
	}
	if got := (&portForwardRuntime{}).Readiness(); got != "PF_CONFIG_INVALID" {
		t.Fatalf("default-role runtime (no cache) = %q", got)
	}
}

// scout-pf never starts ClusterManager — neither the core nor the extension:
// the cluster health is the main Scout's. The main Scout with leader election
// starts it itself on the leader; without either, the core starts it.
func TestStartsClusterManager_PerRole(t *testing.T) {
	for name, tc := range map[string]struct {
		auth *authParts
		want bool
	}{
		"scout-pf":                       {&authParts{portForwardRole: true}, true},
		"main Scout, leader election":    {&authParts{leases: &leadership.LeaseManager{}}, true},
		"main Scout, no leader election": {&authParts{}, false},
	} {
		if got := (&instance{auth: tc.auth}).StartsClusterManager(); got != tc.want {
			t.Errorf("%s: StartsClusterManager = %v, want %v", name, got, tc.want)
		}
	}
}

func TestBuildPortForwardRuntime_DefaultRoleEnablesRemotePortForward(t *testing.T) {
	deps := portForwardTestDeps(t, &config.Config{ProcessRole: config.ProcessRoleDefault})
	runtime, err := buildPortForwardRuntime(hubPortForwardDeps{PortForwardDeps: deps}, *pfconfig.Default())
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Stop()
	if !remotePortForwardEnabled(t, deps) {
		t.Fatal("the default role did not enable remote port-forward")
	}
	// Nothing to run without the authority: Start returns no channel, Stop
	// after it returns at once.
	if errs := runtime.Start(context.Background()); errs != nil {
		t.Fatal("a default-role runtime without the authority started work")
	}
}

// The remote session manager registers its writer histogram on the registry
// the core hands over, under the configured namespace.
func TestBuildPortForwardRuntime_RegistersTheWriterMetric(t *testing.T) {
	cfg := &config.Config{ProcessRole: config.ProcessRoleDefault}
	cfg.Metrics.Namespace = "scout"
	deps := portForwardTestDeps(t, cfg)
	registry := prometheus.NewRegistry()
	deps.Metrics = registry
	runtime, err := buildPortForwardRuntime(hubPortForwardDeps{PortForwardDeps: deps}, *pfconfig.Default())
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Stop()
	// A histogram without observations is gathered too.
	families, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	if len(families) != 1 || families[0].GetName() != "scout_pf_writer_send_seconds" {
		t.Fatalf("gathered %v, want scout_pf_writer_send_seconds alone", families)
	}
}

// Prepare reads SCOUT_PF_* from the process environment before anything is
// allocated: a malformed or invalid value refuses the App, a valid
// one reaches the runtime PortForward builds and its Admins area rows. An
// empty role in a config built in code is the default role, as config.Load
// reads it.
func TestPrepare_ReadsThePortForwardSettings(t *testing.T) {
	t.Run("malformed", func(t *testing.T) {
		t.Setenv("SCOUT_PF_MAX_REMOTE_SESSIONS", "many")
		if got, err := prepare(prepareDeps(t, app.DefaultConfig(), nil, nil)); err == nil || got != nil || !strings.Contains(err.Error(), "SCOUT_PF_MAX_REMOTE_SESSIONS") {
			t.Fatalf("Prepare = %v, %v; want an error naming SCOUT_PF_MAX_REMOTE_SESSIONS", got, err)
		}
	})
	t.Run("invalid for the role", func(t *testing.T) {
		cfg := app.DefaultConfig()
		cfg.ProcessRole = pfconfig.Role
		if _, err := prepare(prepareDeps(t, cfg, nil, nil)); err == nil || !strings.Contains(err.Error(), "SCOUT_PF_AUTHORITY_ADDRESS") {
			t.Fatalf("scout-pf without the authority address = %v", err)
		}
	})
	t.Run("empty role", func(t *testing.T) {
		cfg := app.DefaultConfig()
		cfg.ProcessRole = ""
		got, err := prepare(prepareDeps(t, cfg, nil, nil))
		if err != nil {
			t.Fatalf("a config built in code without a role: %v", err)
		}
		got.Release()
	})
	t.Run("no instance", func(t *testing.T) {
		if _, err := (Extension{}).PortForward(portForwardTestDeps(t, app.DefaultConfig())); err == nil {
			t.Fatal("PortForward without Prepare's settings built a runtime")
		}
	})
	t.Run("valid", func(t *testing.T) {
		t.Setenv("SCOUT_PF_MAX_REMOTE_SESSIONS", "512")
		cfg := app.DefaultConfig()
		prepared, err := prepare(prepareDeps(t, cfg, nil, nil))
		if err != nil {
			t.Fatal(err)
		}
		defer prepared.Release()
		deps := portForwardTestDeps(t, cfg)
		deps.Instance = prepared
		got, err := (Extension{}).PortForward(deps)
		if err != nil {
			t.Fatal(err)
		}
		defer got.Stop()
		runtime := got.(*portForwardRuntime)
		if runtime.runtime.DataPlane.MaxRemoteSessions != 512 {
			t.Fatalf("MaxRemoteSessions = %d, want 512", runtime.runtime.DataPlane.MaxRemoteSessions)
		}
		var remote *adminvars.Row
		for _, v := range instanceOf(prepared).adminVariables() {
			if v.Var.Name == "SCOUT_PF_MAX_REMOTE_SESSIONS" {
				remote = &v
			}
		}
		if remote == nil || remote.Value != "512" || remote.DefaultValue != "256" || !remote.InEnvironment {
			t.Fatalf("SCOUT_PF_MAX_REMOTE_SESSIONS row = %+v", remote)
		}
	})
}

// The remote session manager reaches the instance — through a wrapper too —
// for the visibility closure Wire builds next. Without it a hidden
// cluster's remote port-forwards would stay open and no other test would fail:
// the dispatcher's closer is nil-safe.
func TestBuildPortForwardRuntime_HandsTheManagerToTheInstance(t *testing.T) {
	deps := portForwardTestDeps(t, app.DefaultConfig())
	real := &instance{auth: &authParts{log: deps.Log}}
	deps.Instance = &seamInstance{Instance: real}
	runtime, err := buildPortForwardRuntime(hubPortForwardDeps{PortForwardDeps: deps}, *pfconfig.Default())
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Stop()
	if runtime.manager == nil || real.remotePF != runtime.manager {
		t.Fatalf("instance manager = %p, runtime manager = %p; want the same", real.remotePF, runtime.manager)
	}
}

// The tunnel gateway and an embedded Scout get no hub port-forward: remote
// port-forward stays disabled and nothing runs. (Server CE is the
// open core's own Scout: it has no hub port-forward at all.)
func TestExtensionPortForward_NothingWhereItDoesNotApply(t *testing.T) {
	for name, mutate := range map[string]func(*config.Config){
		"embedded":       func(c *config.Config) { c.Embedded = true },
		"tunnel gateway": func(c *config.Config) { c.ProcessRole = agentconfig.ProcessRoleTunnelGateway },
	} {
		t.Run(name, func(t *testing.T) {
			cfg := app.DefaultConfig()
			mutate(cfg)
			deps := portForwardTestDeps(t, cfg)
			runtime, err := Extension{}.PortForward(deps)
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := runtime.(noPortForward); !ok {
				t.Fatalf("runtime = %T, want noPortForward", runtime)
			}
			if remotePortForwardEnabled(t, deps) {
				t.Fatal("remote port-forward was enabled")
			}
			if runtime.Start(context.Background()) != nil {
				t.Fatal("the empty runtime runs work")
			}
			runtime.Stop()
		})
	}
}

// authoritySettings are default-role settings with the authority enabled over
// the given TLS identity (any file names when the build fails earlier).
func authoritySettings(certFile, keyFile string) pfconfig.Config {
	settings := *pfconfig.Default()
	settings.Authority.Enabled = true
	settings.Authority.TLSCertFile = certFile
	settings.Authority.TLSKeyFile = keyFile
	settings.Authority.AllowedNamespace = "vorp"
	settings.Authority.AllowedServiceAccount = "scout-pf"
	return settings
}

// The default role's authority branch refuses what it cannot run: no
// leadership or TokenReview client, a license without the port-forward
// entitlement, an unreadable TLS identity.
func TestBuildPortForwardRuntime_AuthorityBranchRefusals(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.pem")
	withCluster := func(core app.PortForwardDeps) hubPortForwardDeps {
		deps := hubPortForwardDeps{PortForwardDeps: core, inClusterEnv: inClusterEnv{InCluster: k8sfake.NewSimpleClientset()}}
		deps.Instance = &instance{auth: &authParts{
			leases: leadership.NewLeaseManager(deps.InCluster, "vorp", "scout-0", leadership.LeaseConfig{}, deps.Log),
			log:    deps.Log,
		}}
		return deps
	}
	for name, tc := range map[string]struct {
		deps func(*testing.T) hubPortForwardDeps
		want string
	}{
		"no leadership": {func(t *testing.T) hubPortForwardDeps {
			return hubPortForwardDeps{PortForwardDeps: portForwardTestDeps(t, app.DefaultConfig())}
		}, "in-cluster leadership"},
		"license without the entitlement": {func(t *testing.T) hubPortForwardDeps {
			deps := withCluster(portForwardTestDeps(t, app.DefaultConfig()))
			deps.License = otherLicense{}
			return deps
		}, "port-forward entitlement"},
		"unreadable TLS identity": {func(t *testing.T) hubPortForwardDeps {
			return withCluster(portForwardTestDeps(t, app.DefaultConfig()))
		}, "TLS identity"},
	} {
		t.Run(name, func(t *testing.T) {
			runtime, err := buildPortForwardRuntime(tc.deps(t), authoritySettings(missing, missing))
			if err == nil {
				runtime.Stop()
				t.Fatal("the authority branch built a runtime it cannot run")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want one about %q", err, tc.want)
			}
		})
	}
}

// otherLicense is an app.License that is not this extension's.
type otherLicense struct{}

func (otherLicense) Active() bool                              { return true }
func (otherLicense) OnChange(func())                           {}
func (otherLicense) DeploymentPolicy() server.DeploymentPolicy { return nil }
func (otherLicense) Diagnostics() service.LicenseDiagnostics   { return nil }
func (otherLicense) RegisterServices(app.Registrar) error      { return nil }
func (otherLicense) Start(context.Context)                     {}
func (otherLicense) Stop()                                     {}

func TestPortForwardEntitlement(t *testing.T) {
	if entitlement, err := portForwardEntitlement(nil); entitlement != nil || err != nil {
		t.Fatalf("no license = %v, %v; want no entitlement", entitlement, err)
	}
	if _, err := portForwardEntitlement(otherLicense{}); err == nil {
		t.Fatal("a license without the port-forward entitlement must be a construction error")
	}
}
