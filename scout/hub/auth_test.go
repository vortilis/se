// auth_test.go covers the leader election and OIDC guard of the instance
// (auth.go):
//   - leader election on the main Scout inside a cluster only (this
//     extension's decision); Prepare's parts per
//     deployment;
//   - the links: leader routing only with leader election (a leader-only
//     method on a follower is Unavailable), the auth links only with an OIDC
//     guard; the stream gate records the OIDC admin of a
//     scoped stream; the policy's block tears in-flight streams down,
//     nothing is wired without a policy; a blocked user is refused kubectl's
//     methods like any other, and every new stream;
//   - the verifier: an explicit JWKS URL is fetched lazily, a failed
//     discovery leaves nothing open and leaks no provider detail;
//   - the lifecycle: Stop/Release without Start never waits on leader
//     election, Start after Stop does nothing, everything is idempotent.
package hub

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	k8sclient "k8s.io/client-go/kubernetes"
	k8sfake "k8s.io/client-go/kubernetes/fake"

	"vortilis.com/vorpilot/internal/app"
	"vortilis.com/vorpilot/internal/clusteraccess"
	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/enterprise/leaderconfig"
	"vortilis.com/vorpilot/internal/enterprise/oidc"
	"vortilis.com/vorpilot/internal/enterprise/pfconfig"
	"vortilis.com/vorpilot/internal/enterprise/visibility"
	"vortilis.com/vorpilot/internal/identity"
	"vortilis.com/vorpilot/internal/server"
)

// TestBuildAuthParts_LeaderElectionOnTheMainScoutInACluster: this extension
// decides where it runs leader election:
// a main Scout inside a cluster, never scout-pf, never embedded, never outside
// a cluster.
func TestBuildAuthParts_LeaderElectionOnTheMainScoutInACluster(t *testing.T) {
	var noClient k8sclient.Interface
	for name, tc := range map[string]struct {
		mutate    func(*config.Config)
		inCluster k8sclient.Interface
		want      bool
	}{
		"main Scout in a cluster":  {inCluster: k8sfake.NewSimpleClientset(), want: true},
		"main Scout outside":       {inCluster: noClient},
		"scout-pf in a cluster":    {mutate: func(c *config.Config) { c.ProcessRole = pfconfig.Role }, inCluster: k8sfake.NewSimpleClientset()},
		"embedded in a cluster":    {mutate: func(c *config.Config) { c.Embedded = true }, inCluster: k8sfake.NewSimpleClientset()},
		"another role, in cluster": {mutate: func(c *config.Config) { c.ProcessRole = "other-role" }, inCluster: k8sfake.NewSimpleClientset()},
	} {
		cfg := enrollmentConfig()
		if tc.mutate != nil {
			tc.mutate(cfg)
		}
		parts, err := buildAuthParts(inClusterDeps(app.PrepareDeps{Config: cfg, Log: quietLogger(t)}, tc.inCluster, "vorp"),
			oidcSettings{}, *leaderconfig.Default())
		if err != nil {
			t.Fatal(err)
		}
		if got := parts.leases != nil; got != tc.want {
			t.Errorf("%s: leader election = %v, want %v", name, got, tc.want)
		}
		parts.release()
	}
}

// TestPrepare_AuthPartsPerDeployment: a main Scout in a cluster gets leader
// election, an OIDC guard gets its verifier, session registry and stream gate;
// the instance releases them, and Release is idempotent.
func TestPrepare_AuthPartsPerDeployment(t *testing.T) {
	cfg := enrollmentConfig()
	got, err := prepare(prepareDeps(t, cfg, visOIDCConfig(), k8sfake.NewClientset()))
	if err != nil {
		t.Fatal(err)
	}
	in := got.(*instance)
	if !in.StartsClusterManager() || in.auth.leases == nil || in.auth.verifier == nil || in.auth.sessions == nil || in.auth.streams == nil {
		t.Fatalf("main Scout in a cluster with a guard: starts ClusterManager=%v leader=%v verifier=%v sessions=%v streams=%v",
			in.StartsClusterManager(), in.auth.leases != nil, in.auth.verifier != nil, in.auth.sessions != nil, in.auth.streams != nil)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		got.Release()
		got.Release()
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Release waited on a leader election that never started")
	}

	unguarded, err := prepare(prepareDeps(t, cfg, nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	parts := unguarded.(*instance).auth
	if unguarded.StartsClusterManager() || parts.verifier != nil || parts.sessions != nil || parts.streams != nil {
		t.Fatal("outside a cluster without a guard: nothing to build")
	}
	if links := unguarded.Interceptors(nil); len(links.BeforePolicyUnary)+len(links.AuthUnary)+len(links.AuthStream) != 0 {
		t.Fatalf("no leader election and no guard must add no links: %+v", links)
	}
	unguarded.Release()
}

// guardedParts is the OIDC guard of a main Scout without leader election.
func guardedParts(t *testing.T) *authParts {
	t.Helper()
	parts, err := buildAuthParts(outsideCluster(app.PrepareDeps{Config: enrollmentConfig(), Authenticate: true, Log: quietLogger(t)}),
		oidcSettings{guard: visOIDCConfig()}, *leaderconfig.Default())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(parts.release)
	return parts
}

// fakePolicy is a server.DeploymentPolicy whose block the test flips.
type fakePolicy struct {
	mu        sync.Mutex
	blocked   bool
	onBlocked []func()
}

func (p *fakePolicy) UnaryInterceptor() grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		return handler(ctx, req)
	}
}

func (p *fakePolicy) StreamInterceptor() grpc.StreamServerInterceptor {
	return func(srv any, stream grpc.ServerStream, _ *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		return handler(srv, stream)
	}
}

func (p *fakePolicy) Blocked() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.blocked
}

func (p *fakePolicy) OnBlocked(fn func()) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.onBlocked = append(p.onBlocked, fn)
}

func (p *fakePolicy) block() {
	p.mu.Lock()
	p.blocked = true
	callbacks := append([]func(){}, p.onBlocked...)
	p.mu.Unlock()
	for _, fn := range callbacks {
		fn()
	}
}

var _ server.DeploymentPolicy = (*fakePolicy)(nil)

func TestInterceptors_LinksPerPart(t *testing.T) {
	parts := guardedParts(t)
	links := parts.interceptors(nil)
	if len(links.BeforePolicyUnary) != 0 || len(links.BeforePolicyStream) != 0 {
		t.Fatal("leader routing without leader election")
	}
	if !links.Authenticates() || len(links.AuthUnary) != 3 || len(links.AuthStream) != 2 {
		t.Fatalf("auth links = %d unary, %d stream; want the guard and the gate on both, and the new exec session's check", len(links.AuthUnary), len(links.AuthStream))
	}

	cfg := enrollmentConfig()
	elected, err := buildAuthParts(inClusterDeps(app.PrepareDeps{Config: cfg, Log: quietLogger(t)},
		k8sfake.NewSimpleClientset(), "vorp"), oidcSettings{}, *leaderconfig.Default())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(elected.release)
	links = elected.interceptors(nil)
	if len(links.BeforePolicyUnary) != 1 || len(links.BeforePolicyStream) != 1 || links.Authenticates() {
		t.Fatalf("leader election without a guard: %d/%d routing links, auth=%v", len(links.BeforePolicyUnary), len(links.BeforePolicyStream), links.Authenticates())
	}
}

// TestInterceptors_LeaderOnlyMethodOnAFollowerIsUnavailable: the routing link
// refuses a leader-only method on a replica that is not the leader (the
// client retries on the leader) and passes every other method.
func TestInterceptors_LeaderOnlyMethodOnAFollowerIsUnavailable(t *testing.T) {
	parts, err := buildAuthParts(inClusterDeps(app.PrepareDeps{Config: enrollmentConfig(), Log: quietLogger(t)},
		k8sfake.NewSimpleClientset(), "vorp"), oidcSettings{}, *leaderconfig.Default())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(parts.release)
	route := parts.interceptors(nil).BeforePolicyUnary[0]
	handler := func(context.Context, any) (any, error) { return "ok", nil }
	if _, err := route(context.Background(), nil, &grpc.UnaryServerInfo{FullMethod: "/scout.v1.ClusterService/ForceRevalidate"}, handler); status.Code(err) != codes.Unavailable {
		t.Fatalf("leader-only method on a follower: %v, want Unavailable", err)
	}
	if _, err := route(context.Background(), nil, &grpc.UnaryServerInfo{FullMethod: "/scout.v1.ApiService/GetResource"}, handler); err != nil {
		t.Fatalf("any replica may answer a method that is not leader-only: %v", err)
	}
}

// ctxStream is a server stream that only carries a context.
type ctxStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s *ctxStream) Context() context.Context { return s.ctx }

// TestInterceptors_ScopedStreamsRecordTheOIDCAdmin: the stream gate learns the
// OIDC admin decision, so the visibility closure sees which scoped
// streams belong to an admin.
func TestInterceptors_ScopedStreamsRecordTheOIDCAdmin(t *testing.T) {
	parts := guardedParts(t)
	parts.interceptors(&fakePolicy{})
	interceptor := oidc.StreamGateStreamInterceptor(parts.streams, nil, nil, nil, nil)
	identities := map[string][]string{"root@example.com": {visTestAdminGroup}, "alice@example.com": {"dev"}}
	var started, finished sync.WaitGroup
	for user, groups := range identities {
		started.Add(1)
		finished.Add(1)
		ctx := identity.ContextWithIdentity(context.Background(), user, groups)
		go func() {
			defer finished.Done()
			_ = interceptor(nil, &ctxStream{ctx: ctx}, &grpc.StreamServerInfo{FullMethod: "/scout.v1.WatchService/WatchResources"},
				func(_ any, stream grpc.ServerStream) error {
					clusteraccess.ScopeStream(stream.Context(), "prod", nil)
					started.Done()
					<-stream.Context().Done()
					return nil
				})
		}()
	}
	started.Wait()

	var mu sync.Mutex
	admin := map[string]bool{}
	parts.streams.CancelWhere(func(scope oidc.StreamScope) bool {
		mu.Lock()
		defer mu.Unlock()
		admin[scope.User] = scope.Admin
		return true
	})
	finished.Wait()
	if !admin["root@example.com"] || admin["alice@example.com"] || len(admin) != 2 {
		t.Fatalf("admin flags = %v, want only root@example.com", admin)
	}
}

func waitCancelled(flag *atomic.Bool) bool {
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if flag.Load() {
			return true
		}
		time.Sleep(5 * time.Millisecond)
	}
	return flag.Load()
}

func TestInterceptors_DeploymentBlockTearsDownStreams(t *testing.T) {
	parts := guardedParts(t)
	var cancelled atomic.Bool
	parts.streams.Add(func() { cancelled.Store(true) }, "alice@example.com")
	policy := &fakePolicy{}
	parts.interceptors(policy)
	if len(policy.onBlocked) != 1 {
		t.Fatalf("OnBlocked registrations = %d, want 1", len(policy.onBlocked))
	}
	policy.block()
	if !waitCancelled(&cancelled) {
		t.Fatal("the transition into the block must tear down the in-flight stream")
	}
}

func TestInterceptors_NoPolicyNoTeardownWiring(t *testing.T) {
	parts := guardedParts(t)
	var cancelled atomic.Bool
	parts.streams.Add(func() { cancelled.Store(true) }, "alice@example.com")
	parts.interceptors(nil) // must not panic without a policy
	time.Sleep(50 * time.Millisecond)
	if cancelled.Load() {
		t.Fatal("without a deployment policy nothing may tear streams down")
	}
}

// A kick closes kubectl too: nothing of it is exempt.
func TestInterceptors_AKickedUserIsRefusedKubectlsMethodsToo(t *testing.T) {
	parts := guardedParts(t)
	parts.sessions.SetAccessSource(newFakePolicySource(visibility.ParseSnapshot("1",
		[]byte(`{"schemaVersion":1,"access":{"blocked":{"kicked@example.com":{}}}}`))))
	links := parts.interceptors(nil)
	gate := links.AuthUnary[1] // after the OIDC guard: session enforcement
	ctx := identity.ContextWithIdentity(context.Background(), "kicked@example.com", nil)
	handler := func(context.Context, any) (any, error) { return "ok", nil }

	for _, method := range []string{
		"/scout.v1.KubeAccessService/RenewKubeLease",
		"/scout.v1.KubeAccessService/ApproveKubeToken",
		"/scout.v1.KubeAccessService/IssueKubeToken",
		"/scout.v1.KubeAccessService/ListMyKubeTokens",
		"/scout.v1.ClusterService/ListClusters",
	} {
		if _, err := gate(ctx, nil, &grpc.UnaryServerInfo{FullMethod: method}, handler); status.Code(err) != codes.PermissionDenied {
			t.Errorf("%s by a kicked user: %v", method, err)
		}
	}
}

// A kicked user whose token still holds opens no new stream either; anyone
// else does.
func TestInterceptors_AKickedUserOpensNoStream(t *testing.T) {
	parts := guardedParts(t)
	parts.sessions.SetAccessSource(newFakePolicySource(visibility.ParseSnapshot("1",
		[]byte(`{"schemaVersion":1,"access":{"blocked":{"kicked@example.com":{}}}}`))))
	gate := parts.interceptors(nil).AuthStream[1] // after the OIDC guard

	for user, want := range map[string]codes.Code{"kicked@example.com": codes.PermissionDenied, "alice@example.com": codes.OK} {
		for _, method := range []string{"/scout.v1.WatchService/WatchResources", "/scout.v1.SessionService/WatchExecOutput"} {
			opened := false
			stream := &ctxStream{ctx: identity.ContextWithIdentity(context.Background(), user, nil)}
			err := gate(nil, stream, &grpc.StreamServerInfo{FullMethod: method}, func(any, grpc.ServerStream) error {
				opened = true
				return nil
			})
			if status.Code(err) != want || opened != (want == codes.OK) {
				t.Errorf("%s by %s: %v, opened %v; want %v", method, user, err, opened, want)
			}
		}
	}
}

// TestBuildAuthParts_ExplicitJWKSIsLazy: with an explicit JWKS URL the
// verifier is built without a single request to the provider.
func TestBuildAuthParts_ExplicitJWKSIsLazy(t *testing.T) {
	var requests atomic.Int64
	provider := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		http.Error(response, "JWKS should remain lazy", http.StatusInternalServerError)
	}))
	t.Cleanup(provider.Close)
	oidcCfg := visOIDCConfig()
	oidcCfg.JWKSURL = provider.URL + "/jwks"
	parts, err := buildAuthParts(outsideCluster(app.PrepareDeps{Config: enrollmentConfig(), Authenticate: true, Log: quietLogger(t)}),
		oidcSettings{guard: oidcCfg}, *leaderconfig.Default())
	if err != nil {
		t.Fatal(err)
	}
	defer parts.release()
	if parts.verifier == nil {
		t.Fatal("an OIDC guard without a verifier")
	}
	if got := requests.Load(); got != 0 {
		t.Fatalf("explicit-JWKS construction made %d requests, want lazy startup", got)
	}
}

// TestBuildAuthParts_DiscoveryFailureLeavesNothingOpen: a provider whose
// discovery fails refuses Prepare, leaves no goroutine and does not leak the
// provider's address or answer into the error.
func TestBuildAuthParts_DiscoveryFailureLeavesNothingOpen(t *testing.T) {
	provider := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		http.Error(response, "synthetic discovery failure", http.StatusBadGateway)
	}))
	defer provider.Close()
	oidcCfg := visOIDCConfig()
	oidcCfg.Issuer, oidcCfg.JWKSURL = provider.URL, ""

	baseline := goleak.IgnoreCurrent()
	got, err := prepare(prepareDeps(t, enrollmentConfig(), oidcCfg, nil))
	if got != nil {
		got.Release()
		t.Fatal("Prepare returned an instance after a failed discovery")
	}
	if err == nil || !strings.Contains(err.Error(), "OIDC provider discovery failed") {
		t.Fatalf("Prepare error = %v, want the discovery failure", err)
	}
	if strings.Contains(err.Error(), provider.URL) || strings.Contains(err.Error(), "synthetic discovery failure") {
		t.Fatalf("discovery error leaked provider detail: %v", err)
	}
	goleak.VerifyNone(t, baseline)
}

// TestAuthParts_LifecycleIsIdempotent: Stop without Start never waits on
// leader election; Start after Stop runs nothing; every step repeats safely.
func TestAuthParts_LifecycleIsIdempotent(t *testing.T) {
	parts, err := buildAuthParts(inClusterDeps(app.PrepareDeps{
		Config: enrollmentConfig(), Authenticate: true, Log: quietLogger(t),
	}, k8sfake.NewSimpleClientset(), "vorp"), oidcSettings{guard: visOIDCConfig()}, *leaderconfig.Default())
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		parts.stopFront()
		parts.stopFront()
		parts.startLeadership(context.Background(), nil) // after Stop: nothing starts
		parts.stopSessions()
		parts.release()
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("stopping waited on a leader election that never started")
	}
	parts.mu.Lock()
	defer parts.mu.Unlock()
	if parts.leaseDone != nil {
		t.Fatal("leader election started after Stop")
	}
}
