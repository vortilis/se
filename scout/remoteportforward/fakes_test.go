// fakes_test.go provides the doubles this package's tests share: the remote
// port-forward data-plane contract (remotepf.PortForwardAuthority,
// remotepf.PolicyCache), capability tokens, and a wired service (newTestDeps).
package remoteportforward

import (
	"context"
	"os"
	"testing"
	"time"

	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/core/session"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
	"vortilis.com/vorpilot/internal/enterprise/pfconfig"
	"vortilis.com/vorpilot/internal/enterprise/pftoken"
	"vortilis.com/vorpilot/internal/enterprise/remotepf"
	"vortilis.com/vorpilot/internal/kubernetes"
	"vortilis.com/vorpilot/internal/service"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

type fakePortForwardAuthority struct {
	AdmitFunc   func(context.Context, *controlv1.AdmitPortForwardRequest) (*controlv1.AdmitPortForwardResponse, error)
	TouchFunc   func(context.Context, *controlv1.TouchPortForwardsRequest) (*controlv1.TouchPortForwardsResponse, error)
	ReleaseFunc func(context.Context, *controlv1.ReleasePortForwardRequest) (*controlv1.ReleasePortForwardResponse, error)
}

func (f *fakePortForwardAuthority) AdmitPortForward(ctx context.Context, req *controlv1.AdmitPortForwardRequest) (*controlv1.AdmitPortForwardResponse, error) {
	return f.AdmitFunc(ctx, req)
}

func (f *fakePortForwardAuthority) TouchPortForwards(ctx context.Context, req *controlv1.TouchPortForwardsRequest) (*controlv1.TouchPortForwardsResponse, error) {
	return f.TouchFunc(ctx, req)
}

// ReleasePortForward delegates to ReleaseFunc; without one it succeeds.
func (f *fakePortForwardAuthority) ReleasePortForward(ctx context.Context, req *controlv1.ReleasePortForwardRequest) (*controlv1.ReleasePortForwardResponse, error) {
	if f.ReleaseFunc == nil {
		return &controlv1.ReleasePortForwardResponse{}, nil
	}
	return f.ReleaseFunc(ctx, req)
}

// allowTouch is an authority Touch that allows every lease it is asked about.
func allowTouch(_ context.Context, request *controlv1.TouchPortForwardsRequest) (*controlv1.TouchPortForwardsResponse, error) {
	response := &controlv1.TouchPortForwardsResponse{AuthorityEpoch: request.GetAuthorityEpoch()}
	for _, lease := range request.GetLeases() {
		response.Leases = append(response.Leases, &controlv1.PortForwardLeaseStatus{
			SessionId: lease.GetSessionId(), LeaseId: lease.GetLeaseId(), OwnerGeneration: lease.GetOwnerGeneration(),
			Decision: controlv1.PortForwardPolicyDecision_PORT_FORWARD_POLICY_DECISION_ALLOW,
		})
	}
	return response, nil
}

type fakePolicyCache struct {
	CheckNewFunc           func(context.Context, remotepf.NewOperationCheck) error
	ValidateAndPublishFunc func(context.Context, remotepf.NewOperationCheck, func() error, func() error) error
}

// CheckNew delegates to CheckNewFunc; without one it allows.
func (f *fakePolicyCache) CheckNew(ctx context.Context, check remotepf.NewOperationCheck) error {
	if f.CheckNewFunc == nil {
		return nil
	}
	return f.CheckNewFunc(ctx, check)
}

// ValidateAndPublish delegates to ValidateAndPublishFunc; without one it
// checks, validates and publishes in order.
func (f *fakePolicyCache) ValidateAndPublish(ctx context.Context, check remotepf.NewOperationCheck, validate, publish func() error) error {
	if f.ValidateAndPublishFunc != nil {
		return f.ValidateAndPublishFunc(ctx, check, validate, publish)
	}
	if err := f.CheckNew(ctx, check); err != nil {
		return err
	}
	if validate != nil {
		if err := validate(); err != nil {
			return err
		}
	}
	return publish()
}

// fakeTokens issues fixed capabilities; generate replaces issuing.
type fakeTokens struct {
	generate func(sessionID string, ttl time.Duration) (string, error)
}

func (f *fakeTokens) GeneratePortForwardToken(sessionID string, ttl time.Duration) (string, error) {
	if f.generate != nil {
		return f.generate(sessionID, ttl)
	}
	return "token", nil
}

func (f *fakeTokens) ValidatePortForwardToken(string) (string, error) { return "", os.ErrInvalid }

var (
	_ remotepf.PortForwardAuthority = (*fakePortForwardAuthority)(nil)
	_ remotepf.PolicyCache          = (*fakePolicyCache)(nil)
	_ Tokens                        = (*fakeTokens)(nil)
)

func testLogger(t *testing.T) *logpkg.Logger {
	t.Helper()
	logger, err := logpkg.New(&logpkg.Config{Level: logpkg.LevelError, Format: "text", Output: os.DevNull, Component: "remote-pf-test"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = logger.Close() })
	return logger
}

// testDeps is a remote port-forward service wired into a core SessionService
// the way VorPilot Server wires it.
type testDeps struct {
	sessions *session.SessionManager
	core     *service.SessionService
	manager  *remotepf.Manager
	svc      *Service
}

type testOptions struct {
	cm        *kubernetes.ClusterManager
	role      config.ProcessRole
	runtime   *pfconfig.Config
	authority remotepf.PortForwardAuthority
	cache     remotepf.PolicyCache
	tokens    Tokens
	// ownerCheck is Config.OwnerCheck; nil: none.
	ownerCheck func(context.Context) error
}

func newTestDeps(t *testing.T, options testOptions) *testDeps {
	t.Helper()
	if options.runtime == nil {
		options.runtime = pfconfig.Default()
	}
	if options.role == "" {
		options.role = config.ProcessRoleDefault
	}
	if options.tokens == nil {
		tokens, err := pftoken.NewTokenManager()
		if err != nil {
			t.Fatal(err)
		}
		options.tokens = tokens
	}
	sessions := session.NewSessionManager()
	sessions.ConfigureCredentialSessionCloseTimeout(2 * time.Second)
	t.Cleanup(func() { _ = sessions.Shutdown() })
	core := service.NewSessionService(sessions, options.cm, testLogger(t))
	manager, err := remotepf.New(sessions, "pf", *options.runtime, options.cache, options.authority)
	if err != nil {
		t.Fatal(err)
	}
	svc, err := New(Config{
		Targets: core.PortForwardTargets(), Manager: manager, Tokens: options.tokens, Role: options.role,
		Runtime: *options.runtime, InstanceID: "pf", Authority: options.authority, Cache: options.cache,
		OwnerCheck: options.ownerCheck,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := core.SetRemotePortForward(svc); err != nil {
		t.Fatal(err)
	}
	return &testDeps{sessions: sessions, core: core, manager: manager, svc: svc}
}

// authorityRuntime passes the scout-pf validation remotepf.New applies with a
// policy cache.
func authorityRuntime() *pfconfig.Config {
	runtime := pfconfig.Default()
	runtime.Authority.Address = "authority.example.test:50052"
	runtime.Authority.CAFile = "ca.pem"
	runtime.Authority.TLSServerName = "authority.example.test"
	runtime.Authority.TokenFile = "token"
	return runtime
}

// newRemoteSession is an unstarted remote session on an unroutable API server.
func newRemoteSession(t *testing.T, mode session.Mode) *session.PortForwardSession {
	t.Helper()
	pfs, err := session.NewPortForwardSession(context.Background(), &session.PortForwardConfig{
		ClusterName: "cluster", Namespace: "default", PodName: "pod", PodPort: 8080, Mode: mode,
		Clientset: fake.NewClientset(), RestConfig: &rest.Config{Host: "https://127.0.0.1:6443"}, Logger: testLogger(t),
	})
	if err != nil {
		t.Fatal(err)
	}
	return pfs
}
