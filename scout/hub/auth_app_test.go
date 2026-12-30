// auth_app_test.go checks the seam of leader election and the OIDC guard
// beyond the links in isolation (auth_test.go):
//   - a real licensed standalone App: the instance's auth links reach the
//     App's gRPC server — a protected RPC without a token is Unauthenticated;
//   - Wire registers HubSessionService where the guard runs:
//     GetSession takes the OIDC path (not all-admin); registration without a
//     guard is sessionadmin_test.go's;
//   - the license and the instance meet in Extension.License: the guard and
//     the perimeter reach the license, the license's seat limit reaches
//     GetSession through Wire;
//   - a started election: the leader starts ClusterManager (cluster-health),
//     and stopping waits for the election to end and leaves nothing running;
//     stepping down on the shutdown signal releases the Lease while the App's
//     context still lives; the election waits for the hub's pod to be Ready;
//   - the license refuses an instance that is not this extension's, and finds
//     the real one through a wrapper.
package hub

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8sfake "k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/app"
	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/enterprise/agentconfig"
	sescoutv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/impersonationconfig"
	"vortilis.com/vorpilot/internal/enterprise/leaderconfig"
	"vortilis.com/vorpilot/internal/enterprise/leadership"
	"vortilis.com/vorpilot/internal/enterprise/licensing"
	"vortilis.com/vorpilot/internal/identity"
	"vortilis.com/vorpilot/internal/kubernetes"
	"vortilis.com/vorpilot/internal/server"
	"vortilis.com/vorpilot/internal/service"
)

// guardedAppExtension is the Server extension with a license that is always in
// force, so a licensed standalone App can be built in a test.
type guardedAppExtension struct {
	Extension
}

func (guardedAppExtension) License(app.LicenseDeps) (app.License, error) {
	return activeLicense{}, nil
}

func TestRealApp_LicensedStandaloneAuthenticatesThroughSELinks(t *testing.T) {
	cfg := app.DefaultConfig()
	cfg.LicensingRequired = true
	setOIDCEnv(t, visOIDCConfig()) // where Prepare reads the guard's settings
	cfg.Server.Host, cfg.Server.Port = "127.0.0.1", freePort(t)
	cm, err := kubernetes.NewClusterManagerWithConfig(&rest.Config{Host: "https://127.0.0.1:1"}, "ctx-a")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cm.Stop() })

	application, err := app.NewWithConfigAndExtension(cfg, cm, guardedAppExtension{})
	if err != nil {
		t.Fatalf("a licensed standalone App with Server: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- application.RunWithContext(ctx) }()
	t.Cleanup(func() {
		cancel()
		<-done
		_ = application.Shutdown()
	})

	conn, err := grpc.NewClient(fmt.Sprintf("127.0.0.1:%d", cfg.Server.Port), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	clusters := pbv1.NewClusterServiceClient(conn)
	var callErr error
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		callCtx, callCancel := context.WithTimeout(context.Background(), time.Second)
		_, callErr = clusters.ListClusters(callCtx, &pbv1.ListClustersRequest{})
		callCancel()
		if status.Code(callErr) != codes.Unavailable { // the server may not listen yet
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if status.Code(callErr) != codes.Unauthenticated {
		t.Fatalf("ListClusters without a token = %v, want Unauthenticated (VorPilot Server's OIDC guard in the chain)", callErr)
	}
}

func TestWire_RegistersHubSession(t *testing.T) {
	log := quietLogger(t)
	cfg := enrollmentConfig()
	parts := guardedParts(t)
	registrar := &recordingRegistrar{}
	cm := newTestClusterManager(t, log, cfg)
	runtime, err := (&instance{
		auth: parts, hub: testHub(), kubeAccess: defaultKubeAccess(), agents: testAgents(*agentconfig.DefaultAgentEnrollmentConfig()),
		impersonation: impersonationconfig.Default(),
	}).Wire(app.Wiring{
		Config: cfg, ClusterManager: cm, Registrar: registrar, Log: log,
		ClusterService:   service.NewClusterService(cm, &cfg.Lifecycle.ClusterManager, time.Minute, nil, log),
		DiscoveryService: service.NewDiscoveryService(cm, &cfg.Topology, time.Minute, log),
		ExposeConfig:     func(string, string) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	defer runtime.Stop()

	if len(registrar.hubSession) != 1 {
		t.Fatalf("HubSessionService registered %d times, want once where the guard runs", len(registrar.hubSession))
	}
	response, err := registrar.hubSession[0].GetSession(context.Background(), &sescoutv1.GetSessionRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if response.GetIsAdmin() {
		t.Fatal("GetSession answered all-admin: the OIDC path was bypassed")
	}
}

// TestLicense_MeetsTheInstanceAndReachesWire: the license and the
// instance meet only in Extension.License — the license takes the instance's
// guard (who may change the license) and perimeter flag (the
// diagnostics), the instance takes the license, whose seat limit Wire hands
// the session admin. A broken link would read as "no seat limit" and pass
// silently, so GetSession must report the license's cap.
func TestLicense_MeetsTheInstanceAndReachesWire(t *testing.T) {
	licensed, _ := isolatedLicensing(t, config.ProcessRoleDefault)
	// The chart's scout.licensing.uiHidden: it must reach the diagnostics.
	t.Setenv("SCOUT_LICENSE_UI_HIDDEN", "true")
	log := quietLogger(t)
	parts := guardedParts(t)
	parts.perimeter = true
	in := &instance{
		auth: parts, hub: testHub(), kubeAccess: defaultKubeAccess(), agents: testAgents(*agentconfig.DefaultAgentEnrollmentConfig()),
		impersonation: &impersonationconfig.Config{GroupPrefix: "vp:"},
	}
	built, err := (Extension{}).License(app.LicenseDeps{Config: licensed, Log: log, Instance: &seamInstance{Instance: in}})
	if err != nil {
		t.Fatal(err)
	}
	license := built.(*licensingLicense)
	if in.license != license || license.guard != parts.oidcCfg || !license.perimeter {
		t.Fatalf("instance license %p (want %p), license guard %p (want %p), perimeter %v",
			in.license, license, license.guard, parts.oidcCfg, license.perimeter)
	}
	diagnostics, err := license.Diagnostics().Diagnostics(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var payload map[string]any
	if err := json.Unmarshal(diagnostics.GetPayload(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload["oidc"] != true {
		t.Fatalf("diagnostics oidc = %v, want the instance's perimeter", payload["oidc"])
	}
	if payload["uiHidden"] != true {
		t.Fatalf("diagnostics uiHidden = %v, want SCOUT_LICENSE_UI_HIDDEN", payload["uiHidden"])
	}

	capped := licensing.NewSeatCappedManagerForTest(licensing.PlanServerStd, 5)
	license.deps.manager, license.deps.resolver = capped, licensing.NewResolver(capped, licensing.ModeStandalone, nil)
	cfg := enrollmentConfig()
	registrar := &recordingRegistrar{}
	cm := newTestClusterManager(t, log, cfg)
	runtime, err := in.Wire(app.Wiring{
		Config: cfg, ClusterManager: cm, Registrar: registrar, Log: log,
		ClusterService:   service.NewClusterService(cm, &cfg.Lifecycle.ClusterManager, time.Minute, nil, log),
		DiscoveryService: service.NewDiscoveryService(cm, &cfg.Topology, time.Minute, log),
		ExposeConfig:     func(string, string) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	defer runtime.Stop()
	// Where the guard runs, the sessions of a user who lost
	// a group close with UserGroups off too — by the token's groups alone.
	if closer := in.auth.sessionGroups.Load(); closer == nil || closer.groups != nil || runtime.(*hubRuntime).sessionGroups != closer {
		t.Fatalf("the sessions' groups closer = %+v, want one installed for the guard, without UserGroups", closer)
	}
	if len(registrar.hubSession) != 1 {
		t.Fatalf("HubSessionService registered %d times, want once", len(registrar.hubSession))
	}
	session, err := registrar.hubSession[0].GetSession(context.Background(), &sescoutv1.GetSessionRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if session.GetMaxSeats() != 5 {
		t.Fatalf("GetSession MaxSeats = %d, want the license's 5", session.GetMaxSeats())
	}

	// The same license decides whom Scout acts as: Wire
	// installs the caller credential over it and the instance's group prefix
	// on ClusterManager, and kubectl access asks the same one.
	cm.SetAppConfig(cfg)
	caller := identity.ContextWithIdentity(context.Background(), "alice@example.com", []string{"dev"})
	if cm.CallerKey(caller) == "" {
		t.Fatal("active license: ClusterManager does not act as the caller")
	}
	if got, ok := in.credential.ImpersonationFor(caller); !ok || got.UserName != "alice@example.com" || len(got.Groups) != 1 || got.Groups[0] != "vp:dev" {
		t.Fatalf("active license: ImpersonationFor = %+v, %v; want alice with vp:dev", got, ok)
	}
	// The license is lost: the hub goes on free, still as the
	// caller, never with its own rights.
	inactive := licensing.NewInactiveManagerForTest(licensing.PlanServerStd)
	license.deps.manager, license.deps.resolver = inactive, licensing.NewResolver(inactive, licensing.ModeStandalone, nil)
	if cm.CallerKey(caller) == "" {
		t.Fatal("free hub: ClusterManager does not act as the caller")
	}
	if got, ok := in.credential.ImpersonationFor(caller); !ok || got.UserName != "alice@example.com" {
		t.Fatalf("free hub: ImpersonationFor = %+v, %v; want alice", got, ok)
	}
	if session, err := registrar.hubSession[0].GetSession(context.Background(), &sescoutv1.GetSessionRequest{}); err != nil || session.GetMaxSeats() != licensing.FreeSeats {
		t.Fatalf("free hub: GetSession MaxSeats = %d, %v; want %d", session.GetMaxSeats(), err, licensing.FreeSeats)
	}
	// Without licensing at all nobody is acted for.
	license.deps.resolver = licensing.NewResolver(nil, licensing.ModeStandalone, nil)
	if key := cm.CallerKey(caller); key != "" {
		t.Fatalf("no licensing: ClusterManager acts as the caller (key %q)", key)
	}
}

// recordingStarter is a ClusterManager stand-in that records its Start.
type recordingStarter struct{ started atomic.Int32 }

func (s *recordingStarter) Start(context.Context) error {
	s.started.Add(1)
	return nil
}

func TestAuthParts_StartedElectionStartsClusterManagerAndStopsClean(t *testing.T) {
	timings := *leaderconfig.Default()
	timings.LeaseDuration = 2 * time.Second
	timings.RenewDeadline = time.Second
	timings.RetryPeriod = 100 * time.Millisecond
	baseline := goleak.IgnoreCurrent()
	parts, err := buildAuthParts(inClusterDeps(app.PrepareDeps{
		Config: enrollmentConfig(), Authenticate: true, Log: quietLogger(t),
	}, k8sfake.NewSimpleClientset(), "vorp"), oidcSettings{guard: visOIDCConfig()}, timings)
	if err != nil {
		t.Fatal(err)
	}
	starter := &recordingStarter{}
	parts.registerClusterHealth(starter, parts.log)
	ctx, cancel := context.WithCancel(context.Background())
	parts.startLeadership(ctx, nil)
	parts.startLeadership(ctx, nil) // once
	deadline := time.Now().Add(10 * time.Second)
	for starter.started.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if starter.started.Load() != 1 {
		t.Fatalf("ClusterManager started %d times on the leader, want 1", starter.started.Load())
	}

	cancel() // the App cancels Run's context before Shutdown
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		parts.stopFront()
		parts.stopSessions()
	}()
	select {
	case <-stopped:
	case <-time.After(10 * time.Second):
		t.Fatal("stopping did not return after the election ended")
	}
	goleak.VerifyNone(t, baseline)
}

// The shutdown signal hands leadership over while the App's context still
// lives (Runtime.BeginShutdown): the Lease is released and the election has
// ended before the shutdown delay, and the later stop does not wait again.
func TestAuthParts_StepDownReleasesTheLeaseBeforeTheContextEnds(t *testing.T) {
	timings := *leaderconfig.Default()
	timings.LeaseDuration = 2 * time.Second
	timings.RenewDeadline = time.Second
	timings.RetryPeriod = 100 * time.Millisecond
	clientset := k8sfake.NewSimpleClientset()
	parts, err := buildAuthParts(inClusterDeps(app.PrepareDeps{
		Config: enrollmentConfig(), Authenticate: true, Log: quietLogger(t),
	}, clientset, "vorp"), oidcSettings{guard: visOIDCConfig()}, timings)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	parts.startLeadership(ctx, nil)
	deadline := time.Now().Add(10 * time.Second)
	for !parts.leases.IsLeader() && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if !parts.leases.IsLeader() {
		t.Fatal("never became the leader")
	}

	parts.stepDown()
	lease, err := clientset.CoordinationV1().Leases("vorp").Get(context.Background(), leadership.DefaultLeaseName, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if holder := lease.Spec.HolderIdentity; holder != nil && *holder != "" {
		t.Fatalf("Lease still held by %q after stepDown", *holder)
	}
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		parts.stopFront()
		parts.stopSessions()
	}()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("stopping waited on an election that had ended")
	}
}

// The hub's election waits for its own pod to be Ready: Envoy routes leader
// calls to the Ready leader pod only.
func TestAuthParts_ElectionWaitsForThePodToBeReady(t *testing.T) {
	t.Setenv("POD_NAME", "scout-new")
	timings := *leaderconfig.Default()
	timings.LeaseDuration = 2 * time.Second
	timings.RenewDeadline = time.Second
	timings.RetryPeriod = 100 * time.Millisecond
	pod := func(ready corev1.ConditionStatus) *corev1.Pod {
		return &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "scout-new", Namespace: "vorp"},
			Status:     corev1.PodStatus{Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: ready}}},
		}
	}
	clientset := k8sfake.NewSimpleClientset(pod(corev1.ConditionFalse))
	parts, err := buildAuthParts(inClusterDeps(app.PrepareDeps{
		Config: enrollmentConfig(), Authenticate: true, Log: quietLogger(t),
	}, clientset, "vorp"), oidcSettings{guard: visOIDCConfig()}, timings)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer func() {
		cancel()
		parts.stopFront()
		parts.stopSessions()
	}()
	parts.startLeadership(ctx, nil)

	time.Sleep(10 * timings.RetryPeriod)
	if parts.leases.IsLeader() {
		t.Fatal("the hub's pod took the Lease before it was Ready")
	}
	if _, err := clientset.CoreV1().Pods("vorp").UpdateStatus(context.Background(), pod(corev1.ConditionTrue), metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for !parts.leases.IsLeader() && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if !parts.leases.IsLeader() {
		t.Fatal("the hub's pod never led once Ready")
	}
}

func TestLicense_RefusesAForeignInstanceAndUnwrapsAWrapper(t *testing.T) {
	cfg := app.DefaultConfig()
	cfg.LicensingRequired = false
	deps := app.LicenseDeps{Config: cfg, Log: quietLogger(t), Instance: foreignInstance{}}
	if _, err := (Extension{}).License(deps); err == nil || !strings.Contains(err.Error(), "not VorPilot Server's") {
		t.Fatalf("a foreign instance: %v, want a refusal", err)
	}
	real := &instance{auth: &authParts{log: deps.Log}}
	if partsOf(&seamInstance{Instance: real}) != real.auth {
		t.Fatal("partsOf must follow Unwrap to the real instance")
	}
	deps.Instance = &seamInstance{Instance: real}
	license, err := (Extension{}).License(deps)
	if err != nil {
		t.Fatalf("a wrapped Server instance: %v", err)
	}
	license.Stop()
}

// foreignInstance is an app.Instance that is not this extension's.
type foreignInstance struct{}

func (foreignInstance) StartsClusterManager() bool { return false }
func (foreignInstance) Interceptors(server.DeploymentPolicy) server.ExtensionInterceptors {
	return server.ExtensionInterceptors{}
}
func (foreignInstance) Wire(app.Wiring) (app.Runtime, error) { return nil, nil }
func (foreignInstance) Release()                             {}
