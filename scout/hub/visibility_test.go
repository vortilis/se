// visibility_test.go covers the wiring of visibility.go and the
// extension's entry (extension.go):
//   - Prepare: nothing for Desktop and the tunnel gateway, a refusal for
//     Server CE; an instance elsewhere, with the policy only where
//     it applies;
//   - the enablement predicate and the Store construction;
//   - wiring without a Store: the admin service is registered on main and
//     answers FailedPrecondition, ClusterManager gets no gate, nothing runs;
//   - wiring with a Store: the gate on ClusterManager (main and scout-pf), the
//     admin backend and the RemoveAgentRegistration hook on main only;
//   - the runtime: a catalog that is not running (a follower) receives the
//     initial snapshot and every change, a change closes what it hides, Stop
//     leaves no goroutine.
//
// The free core's side (no gate, neither service registered) is covered in the
// core's app package, the catalog's viewer choice in catalog_test.go.
package hub

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8sruntime "k8s.io/apimachinery/pkg/runtime"
	k8sclient "k8s.io/client-go/kubernetes"
	k8sfake "k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"

	"vortilis.com/vorpilot/internal/app"
	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/core/session"
	"vortilis.com/vorpilot/internal/enterprise/agentconfig"
	sescoutv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/impersonationconfig"
	"vortilis.com/vorpilot/internal/enterprise/oidc"
	"vortilis.com/vorpilot/internal/enterprise/oidcconfig"
	"vortilis.com/vorpilot/internal/enterprise/pfconfig"
	"vortilis.com/vorpilot/internal/enterprise/registry"
	"vortilis.com/vorpilot/internal/enterprise/remotepf"
	"vortilis.com/vorpilot/internal/enterprise/rpc"
	"vortilis.com/vorpilot/internal/enterprise/visibility"
	"vortilis.com/vorpilot/internal/enterprise/visibilityconfig"
	"vortilis.com/vorpilot/internal/kubernetes"
	"vortilis.com/vorpilot/internal/service"
)

// prepareDeps are the deps of a prepare; a non-nil oidcCfg is a deployment the
// core requires the guard for, with the guard's settings in the environment
// Prepare reads them from; a nil inCluster is a process outside a cluster.
func prepareDeps(t *testing.T, cfg *config.Config, oidcCfg *oidcconfig.Config, inCluster k8sclient.Interface) hubPrepareDeps {
	if oidcCfg != nil {
		setOIDCEnv(t, oidcCfg)
	}
	return inClusterDeps(app.PrepareDeps{Config: cfg, Authenticate: oidcCfg != nil, Log: quietLogger(t)}, inCluster, visTestNamespace)
}

func TestPrepare_NothingForDesktopAndTheTunnelGateway(t *testing.T) {
	for name, mutate := range map[string]func(*config.Config){
		"Desktop (embedded)": func(c *config.Config) { c.Embedded = true },
		"tunnel gateway":     func(c *config.Config) { c.ProcessRole = agentconfig.ProcessRoleTunnelGateway },
	} {
		t.Run(name, func(t *testing.T) {
			cfg := enrollmentConfig()
			mutate(cfg)
			got, err := prepare(prepareDeps(t, cfg, visOIDCConfig(), k8sfake.NewClientset()))
			if err != nil || got != nil {
				t.Fatalf("Prepare = %v, %v; want nothing (the free core)", got, err)
			}
		})
	}
	if got, err := (Extension{}).Prepare(app.PrepareDeps{}); err != nil || got != nil {
		t.Fatalf("no config: Prepare = %v, %v", got, err)
	}
}

// TestPrepare_RefusesServerCE: an unlicensed main Scout or scout-pf inside a
// cluster is Server CE, which runs the open core's image — refused
// with the way out. An unlicensed standalone outside a cluster (development) is
// not refused.
func TestPrepare_RefusesServerCE(t *testing.T) {
	unlicensed := enrollmentConfig()
	unlicensed.LicensingRequired = false
	for name, role := range map[string]config.ProcessRole{
		"main Scout": config.ProcessRoleDefault, "scout-pf": pfconfig.Role,
	} {
		cfg := *unlicensed
		cfg.ProcessRole = role
		got, err := prepare(prepareDeps(t, &cfg, nil, k8sfake.NewClientset()))
		if !errors.Is(err, errServerCENotThisBinary) || got != nil {
			t.Fatalf("%s unlicensed in a cluster: Prepare = %v, %v; want errServerCENotThisBinary", name, got, err)
		}
		if !strings.Contains(err.Error(), "vorpilot-scout-ce") {
			t.Fatalf("the refusal must name the CE image: %v", err)
		}
	}
	if err := refuseServerCE(unlicensed, false); err != nil {
		t.Fatalf("outside a cluster: %v", err)
	}
	licensed := enrollmentConfig()
	if err := refuseServerCE(licensed, true); err != nil {
		t.Fatalf("licensed in a cluster: %v", err)
	}
}

func TestPrepare_PolicyOnlyWhereItApplies(t *testing.T) {
	cfg := enrollmentConfig()
	withPolicy, err := prepare(prepareDeps(t, cfg, visOIDCConfig(), k8sfake.NewClientset()))
	if err != nil || withPolicy == nil || withPolicy.(*instance).store == nil {
		t.Fatalf("Server in a cluster: %v, %v; want an instance with the policy", withPolicy, err)
	}
	t.Cleanup(withPolicy.Release)
	// The guard's registry asks the same policy who is blocked: not ready
	// before the first read.
	if err := withPolicy.(*instance).auth.sessions.AccessRefusal(visUserCtx("dev")); status.Code(err) != codes.Unavailable {
		t.Fatalf("a call before the policy is read = %v, want Unavailable", err)
	}
	outOfCluster, err := prepare(prepareDeps(t, cfg, visOIDCConfig(), nil))
	if err != nil || outOfCluster == nil || outOfCluster.(*instance).store != nil {
		t.Fatalf("out of cluster: %v, %v; want an instance without the policy", outOfCluster, err)
	}
	t.Cleanup(outOfCluster.Release)
	if err := outOfCluster.(*instance).auth.sessions.AccessRefusal(visUserCtx("dev")); err != nil {
		t.Fatalf("a call without a policy = %v, want it through", err)
	}
}

func TestClusterVisibilityApplies_Table(t *testing.T) {
	inCluster := k8sfake.NewClientset()
	tests := []struct {
		name      string
		mutate    func(*config.Config)
		oidc      *oidcconfig.Config
		inCluster k8sclient.Interface
		want      bool
	}{
		// With agents or without — the policy governs kubeconfig
		// clusters too.
		{name: "Server, main Scout", oidc: visOIDCConfig(), inCluster: inCluster, want: true},
		{name: "Server, scout-pf", oidc: visOIDCConfig(), inCluster: inCluster, want: true,
			mutate: func(c *config.Config) { c.ProcessRole = pfconfig.Role }},
		{name: "no OIDC guard (licensing off)", inCluster: inCluster},
		{name: "Desktop (embedded)", oidc: visOIDCConfig(), inCluster: inCluster, mutate: func(c *config.Config) { c.Embedded = true }},
		{name: "out of cluster", oidc: visOIDCConfig()},
		{name: "tunnel gateway", oidc: visOIDCConfig(), inCluster: inCluster,
			mutate: func(c *config.Config) { c.ProcessRole = agentconfig.ProcessRoleTunnelGateway }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := enrollmentConfig()
			if tc.mutate != nil {
				tc.mutate(cfg)
			}
			if got := clusterVisibilityApplies(cfg, tc.oidc, tc.inCluster); got != tc.want {
				t.Fatalf("clusterVisibilityApplies = %v, want %v", got, tc.want)
			}
		})
	}
	if clusterVisibilityApplies(nil, visOIDCConfig(), inCluster) {
		t.Fatal("nil config must not apply")
	}
}

func TestNewClusterVisibilityStore_OnlyWhereItApplies(t *testing.T) {
	cfg := enrollmentConfig()
	inCluster := k8sfake.NewClientset()

	settings := *visibilityconfig.Default()

	store, err := newClusterVisibilityStore(prepareDeps(t, cfg, nil, inCluster), visOIDCConfig(), settings)
	if err != nil || store == nil {
		t.Fatalf("store=%v err=%v, want a store", store, err)
	}
	if store.Snapshot().Loaded() {
		t.Fatal("the store must not read anything before Run")
	}

	store, err = newClusterVisibilityStore(prepareDeps(t, cfg, nil, inCluster), nil, settings)
	if err != nil || store != nil {
		t.Fatalf("without OIDC: store=%v err=%v, want none", store, err)
	}

	settings.WriteTimeout = 0 // bypassed settings validation
	if _, err := newClusterVisibilityStore(prepareDeps(t, cfg, nil, inCluster), visOIDCConfig(), settings); err == nil ||
		!strings.Contains(err.Error(), "cluster visibility store") {
		t.Fatalf("invalid options: err = %v", err)
	}
}

// removingClient is a registry admin client whose RemoveAgentRegistration
// succeeds; every other method is unused (nil embedded interface).
type removingClient struct {
	registry.EnrollmentAdminClient
	removed []string
}

func (c *removingClient) RemoveAgentRegistration(_ context.Context, clusterID string) error {
	c.removed = append(c.removed, clusterID)
	return nil
}

// visWiringFixture is the dependency set of wireClusterVisibility.
type visWiringFixture struct {
	wiring    wiring
	store     *visibility.Store
	registrar *recordingRegistrar
	cm        *kubernetes.ClusterManager
	registry  *removingClient
	clientset *k8sfake.Clientset
}

func newVisWiringFixture(t *testing.T, role config.ProcessRole, withStore bool, secrets ...*corev1.Secret) *visWiringFixture {
	t.Helper()
	log := quietLogger(t)
	cfg := enrollmentConfig()
	cfg.ProcessRole = role
	cm := newTestClusterManager(t, log, cfg)
	// The agents' wiring installs the remote provider on the same managers;
	// without it no rc-* key is a cluster at all.
	cm.SetRemoteRestConfigProvider(lifecycleTestRemoteProvider{})
	sessions := session.NewSessionManager()
	t.Cleanup(func() { _ = sessions.Shutdown() })
	f := &visWiringFixture{registrar: &recordingRegistrar{}, cm: cm, registry: &removingClient{}}
	f.wiring = wiring{Wiring: app.Wiring{
		Config: cfg, ClusterManager: cm,
		Sessions: sessions, SessionService: service.NewSessionService(sessions, cm, log),
		Registrar: f.registrar, Log: log,
	}, OIDC: visOIDCConfig(), StreamGate: oidc.NewStreamGate(), Hub: testHub(), Agents: &testAgents(testEnrollment()).settings}
	if role != pfconfig.Role {
		admin, err := rpc.NewAgentEnrollmentAdminService(f.registry, f.wiring.OIDC, impersonationconfig.DefaultGroupPrefix, log)
		if err != nil {
			t.Fatal(err)
		}
		f.wiring.AgentAdmin = admin
		f.wiring.Catalog = newTestCatalog(t, cfg, log)
	}
	if withStore {
		objects := make([]k8sruntime.Object, 0, len(secrets))
		for _, secret := range secrets {
			objects = append(objects, secret)
		}
		f.clientset = k8sfake.NewClientset(objects...)
		store, err := newClusterVisibilityStore(inClusterDeps(app.PrepareDeps{Config: cfg, Authenticate: true, Log: log},
			f.clientset, visTestNamespace), f.wiring.OIDC, *visibilityconfig.Default())
		if err != nil {
			t.Fatal(err)
		}
		f.store = store
	}
	return f
}

// adminServiceAnswer calls GetClusterVisibility on the registered service.
func (f *visWiringFixture) adminServiceAnswer(t *testing.T, ctx context.Context) codes.Code {
	t.Helper()
	if len(f.registrar.registered) != 1 {
		t.Fatalf("registered services = %d, want 1", len(f.registrar.registered))
	}
	_, err := f.registrar.registered[0].GetClusterVisibility(ctx, &sescoutv1.GetClusterVisibilityRequest{})
	return status.Code(err)
}

func TestWireClusterVisibility_WithoutStore(t *testing.T) {
	t.Run("main Scout", func(t *testing.T) {
		f := newVisWiringFixture(t, config.ProcessRoleDefault, false)
		runtime, err := wireClusterVisibility(f.wiring, f.store)
		if err != nil || runtime != nil {
			t.Fatalf("runtime=%v err=%v, want none", runtime, err)
		}
		if code := f.adminServiceAnswer(t, visAdminCtx()); code != codes.FailedPrecondition {
			t.Fatalf("admin service without a backend = %s, want FailedPrecondition", code)
		}
		if err := f.cm.CheckAccess(visUserCtx("dev"), "rc-3f2b9c1e"); err != nil {
			t.Fatalf("no gate may be installed without a store: %v", err)
		}
	})
	t.Run("scout-pf", func(t *testing.T) {
		f := newVisWiringFixture(t, pfconfig.Role, false)
		runtime, err := wireClusterVisibility(f.wiring, f.store)
		if err != nil || runtime != nil {
			t.Fatalf("runtime=%v err=%v, want none", runtime, err)
		}
		if len(f.registrar.registered) != 0 {
			t.Fatal("scout-pf must not register the admin service")
		}
	})
}

func TestWireClusterVisibility_GateOnMainAndScoutPF(t *testing.T) {
	for _, role := range []config.ProcessRole{config.ProcessRoleDefault, pfconfig.Role} {
		t.Run(string(role), func(t *testing.T) {
			f := newVisWiringFixture(t, role, true)
			runtime, err := wireClusterVisibility(f.wiring, f.store)
			if err != nil || runtime == nil {
				t.Fatalf("runtime=%v err=%v, want one", runtime, err)
			}
			// The Store has not read yet: non-admins are refused, admins and
			// system paths are not.
			if err := f.cm.CheckAccess(visUserCtx("dev"), "rc-3f2b9c1e"); !errors.Is(err, visibility.ErrVisibilityNotLoaded) {
				t.Fatalf("non-admin before the policy loads: %v, want not loaded", err)
			}
			for name, ctx := range map[string]context.Context{"admin": visAdminCtx(), "system": context.Background()} {
				if err := f.cm.CheckAccess(ctx, "rc-3f2b9c1e"); err != nil {
					t.Fatalf("%s: %v, want access", name, err)
				}
			}
			if runtime.dispatcher.catalog != nil && role == pfconfig.Role {
				t.Fatal("scout-pf has no catalog to feed")
			}
			// The closure classifies keys with the gate's own ClusterManager
			// (AccessKey), so the two cannot disagree on a cluster's key.
			if runtime.dispatcher.keys != (clusterKeys{f.cm}) {
				t.Fatal("the dispatcher must classify keys with the gated ClusterManager")
			}
		})
	}
}

// The dispatcher closes exec sessions through the session manager and remote
// port-forwards through the remote session manager the wiring carries:
// a remote session of a hidden cluster is finalized.
func TestWireClusterVisibility_ClosesRemotePortForwardsThroughTheManager(t *testing.T) {
	f := newVisWiringFixture(t, config.ProcessRoleDefault, true)
	manager, err := remotepf.New(f.wiring.Sessions, "scout", *pfconfig.Default(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	f.wiring.RemotePortForwards = manager
	runtime, err := wireClusterVisibility(f.wiring, f.store)
	if err != nil || runtime == nil {
		t.Fatalf("runtime=%v err=%v, want one", runtime, err)
	}
	closers, ok := runtime.dispatcher.sessions.(sessionClosers)
	if !ok || closers.execs != f.wiring.Sessions || closers.portForwards != manager {
		t.Fatalf("dispatcher closers = %#v, want the session manager and the remote manager", runtime.dispatcher.sessions)
	}
	pfs, err := session.NewPortForwardSession(context.Background(), &session.PortForwardConfig{
		ClusterName: "rc-3f2b9c1e", Namespace: "default", PodName: "pod", PodPort: 80, Mode: session.ModeRemote,
		Clientset: k8sfake.NewClientset(), RestConfig: &rest.Config{Host: "https://kubernetes.invalid"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.RegisterAdmitted(context.Background(), pfs, remotepf.Registration{
		NormalizedOwner: "alice@example.com", OwnerGroups: []string{"dev"},
	}); err != nil {
		t.Fatal(err)
	}
	closed := runtime.dispatcher.sessions.CloseRemotePortForwardsWhere(func(scope session.SessionScope) bool {
		return scope.ClusterID == "rc-3f2b9c1e"
	})
	if closed != 1 || manager.IsRemote(pfs.ID()) || f.wiring.Sessions.IsExternal(pfs.ID()) {
		t.Fatalf("closed %d, still remote %v; want the hidden cluster's port-forward finalized", closed, manager.IsRemote(pfs.ID()))
	}
}

// The admin decision for sessions is the wired dispatcher's, from the groups
// the core records: on main and on scout-pf, a policy change
// that hides an agent cluster from dev closes dev's exec session and remote
// port-forward, and keeps an admin's and those of a user in an allowed group.
func TestWireClusterVisibility_AdminsKeepTheirSessions(t *testing.T) {
	for _, role := range []config.ProcessRole{config.ProcessRoleDefault, pfconfig.Role} {
		t.Run(string(role), func(t *testing.T) {
			f := newVisWiringFixture(t, role, true)
			manager, err := remotepf.New(f.wiring.Sessions, "scout", *pfconfig.Default(), nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			f.wiring.RemotePortForwards = manager
			runtime, err := wireClusterVisibility(f.wiring, f.store)
			if err != nil || runtime == nil {
				t.Fatalf("runtime=%v err=%v, want one", runtime, err)
			}
			const cluster = "rc-3f2b9c1e"
			owners := map[string][]string{
				"alice@example.com": {"dev"},
				"bob@example.com":   {"ops"},
				"root@example.com":  {visTestAdminGroup},
			}
			execs, portForwards := map[string]string{}, map[string]string{}
			for user, groups := range owners {
				exec, err := session.NewExecSession(context.Background(), &session.ExecConfig{
					ClusterName: cluster, Namespace: "default", PodName: "pod", Command: []string{"sh"},
					Clientset: k8sfake.NewClientset(), RestConfig: &rest.Config{Host: "https://kubernetes.invalid"},
					SkipExecutorSetup: true, Owner: session.Owner{User: user, Groups: groups},
				})
				if err != nil {
					t.Fatal(err)
				}
				if err := f.wiring.Sessions.Register(exec); err != nil {
					t.Fatal(err)
				}
				execs[user] = exec.ID()
				pfs, err := session.NewPortForwardSession(context.Background(), &session.PortForwardConfig{
					ClusterName: cluster, Namespace: "default", PodName: "pod", PodPort: 80, Mode: session.ModeRemote,
					Clientset: k8sfake.NewClientset(), RestConfig: &rest.Config{Host: "https://kubernetes.invalid"},
				})
				if err != nil {
					t.Fatal(err)
				}
				if err := manager.RegisterAdmitted(context.Background(), pfs, remotepf.Registration{
					NormalizedOwner: user, OwnerGroups: groups,
				}); err != nil {
					t.Fatal(err)
				}
				portForwards[user] = pfs.ID()
			}

			runtime.dispatcher.dispatch(visSnapshot(t,
				visEntry{id: cluster, provider: visibility.ProviderAgent, mode: visibility.ModeGroups, groups: []string{"ops"}}))

			for user := range owners {
				_, findErr := f.wiring.Sessions.FindExec(execs[user])
				execOpen, pfOpen := findErr == nil, manager.IsRemote(portForwards[user])
				wantOpen := user != "alice@example.com"
				if execOpen != wantOpen || pfOpen != wantOpen {
					t.Errorf("%s: exec open %v, port-forward open %v; want %v", user, execOpen, pfOpen, wantOpen)
				}
			}
		})
	}
}

// Without enrollment no credential lifecycle installs the close timeout, so the
// visibility wiring does: the configured bound, not the built-in one.
func TestWireClusterVisibility_InstallsCloseTimeoutWithoutEnrollment(t *testing.T) {
	f := newVisWiringFixture(t, config.ProcessRoleDefault, true)
	f.wiring.Agents.Enrollment.Enabled = false
	f.wiring.Agents.Enrollment.CredentialSessionCloseTimeout = 7 * time.Second
	if _, err := wireClusterVisibility(f.wiring, f.store); err != nil {
		t.Fatal(err)
	}
	if got := f.wiring.Sessions.CredentialSessionCloseTimeout(); got != 7*time.Second {
		t.Fatalf("close timeout = %s, want the configured 7s", got)
	}
}

func TestWireClusterVisibility_MainAdminBackendAndRemoveHook(t *testing.T) {
	f := newVisWiringFixture(t, config.ProcessRoleDefault, true, visSecret(t,
		visEntry{id: "rc-3f2b9c1e", provider: visibility.ProviderAgent, mode: visibility.ModeGroups, groups: []string{"dev"}},
		visEntry{id: "prod", provider: visibility.ProviderDirect, mode: visibility.ModeAdminOnly},
	))
	if _, err := wireClusterVisibility(f.wiring, f.store); err != nil {
		t.Fatal(err)
	}
	// With a backend the admin check runs (no FailedPrecondition).
	if code := f.adminServiceAnswer(t, visUserCtx("dev")); code != codes.PermissionDenied {
		t.Fatalf("non-admin with a backend = %s, want PermissionDenied", code)
	}

	_, err := f.wiring.AgentAdmin.RemoveAgentRegistration(visAdminCtx(), &sescoutv1.RemoveAgentRegistrationRequest{ClusterId: "rc-3f2b9c1e"})
	if err != nil {
		t.Fatal(err)
	}
	secret, err := f.clientset.CoreV1().Secrets(visTestNamespace).Get(context.Background(), visibility.SecretName, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	document := string(secret.Data[visibility.DataKey])
	if strings.Contains(document, "rc-3f2b9c1e") || !strings.Contains(document, `"prod"`) {
		t.Fatalf("after Remove the agent entry must be gone and the direct one kept: %s", document)
	}
}

// TestClusterVisibilityRuntime_FeedsEveryChangeAndStopsClean runs the real
// Store over a fake API with a catalog that is not running (any replica that
// is not the leader): the catalog receives the first snapshot and the next
// change, the change closes the stream it hides, and Stop leaves nothing.
func TestClusterVisibilityRuntime_FeedsEveryChangeAndStopsClean(t *testing.T) {
	log := quietLogger(t)
	cat := newTestCatalog(t, enrollmentConfig(), log)
	keys := newVisClusterManager(t) // its own goroutines predate the baseline
	baseline := goleak.IgnoreCurrent()
	initial := visSecret(t) // no entries: prod is visible to everyone
	clientset := k8sfake.NewClientset(initial)
	store, err := visibility.NewStore(clientset, visTestNamespace, visStoreOptions())
	if err != nil {
		t.Fatal(err)
	}
	calls := &callLog{}
	streams := &fakeStreams{log: calls, open: []oidc.StreamScope{{ClusterID: "prod", User: "alice@example.com", Groups: []string{"dev"}}}}
	sessions := &fakeSessions{log: calls}
	runtime := newClusterVisibilityRuntime(store, newVisibilityDispatcher(dispatcherParts{
		source: store, catalog: cat, streams: streams, sessions: sessions, keys: clusterKeys{keys}, log: log,
	}, visOIDCConfig().IsAdminGroups))

	runtime.Start(context.Background())
	runtime.Start(context.Background()) // idempotent
	waitUntil(t, "the catalog receives the loaded snapshot", func() bool {
		return cat.Policy() != nil && cat.Policy().Revision() == initial.ResourceVersion
	})
	if cat.Running() {
		t.Fatal("the fixture catalog must not be running (a follower)")
	}
	if len(streams.closedClusters()) != 0 {
		t.Fatal("the initial policy hides nothing")
	}

	changed := visSecret(t, visEntry{id: "prod", provider: visibility.ProviderDirect, mode: visibility.ModeGroups, groups: []string{"ops"}})
	if _, err := clientset.CoreV1().Secrets(visTestNamespace).Update(context.Background(), changed, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "the change reaches the catalog and closes the stream", func() bool {
		return cat.Policy().Revision() == changed.ResourceVersion && len(streams.closedClusters()) == 1
	})

	runtime.Stop()
	runtime.Stop() // idempotent
	runtime.Start(context.Background())
	goleak.VerifyNone(t, baseline)
}

func TestClusterVisibilityRuntime_NilAndUnstartedAreNoOps(t *testing.T) {
	var none *clusterVisibilityRuntime
	none.Start(context.Background())
	none.Stop()

	store, err := visibility.NewStore(k8sfake.NewClientset(), visTestNamespace, visStoreOptions())
	if err != nil {
		t.Fatal(err)
	}
	unstarted := newClusterVisibilityRuntime(store, newVisibilityDispatcher(dispatcherParts{source: store}, nil))
	done := make(chan struct{})
	go func() {
		unstarted.Stop()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(visTestWait):
		t.Fatal("Stop of a runtime that never started must not block")
	}
}
