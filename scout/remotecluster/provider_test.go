// provider_test.go verifies rest.Config shaping, exact-version 401 refresh,
// invalidation forwarding without replaying Kubernetes mutations, and that an
// unregistered agent key reads like a hidden cluster.
package remotecluster

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
	"vortilis.com/vorpilot/internal/enterprise/registry"
	"vortilis.com/vorpilot/internal/kubernetes"
)

type fakeAccessCredentialResolver struct {
	snapshot            registry.CachedAccessCredential
	err                 error
	resolveCalls        int
	refreshCalls        int
	refreshResult       bool
	refreshed           registry.AccessCredentialVersion
	beginErr            error
	beginCalls          int
	activeUses          int
	refreshInUse        bool
	current             *registry.CachedAccessCredential
	handler             registry.AccessCredentialInvalidationFunc
	availabilityHandler func(string)
}

func (r *fakeAccessCredentialResolver) Resolve(context.Context, string) (registry.CachedAccessCredential, error) {
	r.resolveCalls++
	return r.snapshot, r.err
}

func (r *fakeAccessCredentialResolver) Refresh(_ string, version registry.AccessCredentialVersion) bool {
	r.refreshCalls++
	r.refreshed = version
	r.refreshInUse = r.activeUses > 0
	return r.refreshResult
}

// BeginRequest grants the current snapshot, or current when a test has
// published a routine successor, whatever version the client was built for.
func (r *fakeAccessCredentialResolver) BeginRequest(_ string, _ registry.AccessCredentialVersion, _ uint64) (registry.AccessGrant, error) {
	r.beginCalls++
	if r.beginErr != nil {
		return registry.AccessGrant{}, r.beginErr
	}
	r.activeUses++
	granted := r.snapshot
	if r.current != nil {
		granted = *r.current
	}
	return registry.AccessGrant{
		Finish: func() { r.activeUses-- },
		Token:  granted.Credential.GetBearerToken(), Version: granted.Version(), Generation: granted.AuthorizationGeneration,
	}, nil
}

func (r *fakeAccessCredentialResolver) SetInvalidationHandler(handler registry.AccessCredentialInvalidationFunc) {
	r.handler = handler
}

func (r *fakeAccessCredentialResolver) SetAvailabilityHandler(handler func(string)) {
	r.availabilityHandler = handler
}

type fakeTunnelDialerResolver struct {
	dialer        ContextDialer
	err           error
	profiles      []kubernetes.RemoteRestConfigProfile
	invalidations []registry.AccessCredentialInvalidation
	closeCalls    int
}

func (r *fakeTunnelDialerResolver) ResolveDialer(_ context.Context, _ registry.CachedAccessCredential, profile kubernetes.RemoteRestConfigProfile) (ContextDialer, error) {
	r.profiles = append(r.profiles, profile)
	return r.dialer, r.err
}

func (r *fakeTunnelDialerResolver) Invalidate(event registry.AccessCredentialInvalidation) {
	r.invalidations = append(r.invalidations, event)
}

func (r *fakeTunnelDialerResolver) Close() error {
	r.closeCalls++
	return nil
}

type fakeContextDialer struct{}

func (fakeContextDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	left, right := net.Pipe()
	_ = right.Close()
	return left, nil
}

type recordingRoundTripper struct {
	statusCode    int
	transportErr  error
	calls         int
	authorization string
}

type trackedRequestBody struct {
	io.Reader
	closed bool
}

func (b *trackedRequestBody) Close() error {
	b.closed = true
	return nil
}

func (r *recordingRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	r.calls++
	r.authorization = request.Header.Get("Authorization")
	if r.transportErr != nil {
		return nil, r.transportErr
	}
	return &http.Response{
		StatusCode: r.statusCode,
		Status:     http.StatusText(r.statusCode),
		Body:       io.NopCloser(strings.NewReader("")),
		Header:     make(http.Header),
		Request:    request,
	}, nil
}

func TestProvider_BuildsRemoteConfigAndRefreshesOnceWithoutReplay(t *testing.T) {
	snapshot := remoteProviderSnapshot()
	access := &fakeAccessCredentialResolver{snapshot: snapshot, refreshResult: true}
	dialers := &fakeTunnelDialerResolver{dialer: fakeContextDialer{}}
	provider, err := NewProvider(access, dialers)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = provider.Close() })

	config, handled, err := provider.ResolveRemoteRestConfig(context.Background(), "rc-provider", kubernetes.RemoteRestConfigProfileRequest)
	if err != nil || !handled {
		t.Fatalf("ResolveRemoteRestConfig handled/error = %v/%v", handled, err)
	}
	if config.Host != "https://route.remote.test:443" || config.ServerName != "kubernetes.default.svc" || string(config.CAData) != "test-ca" || config.Dial == nil || config.Proxy == nil {
		t.Fatalf("unexpected remote config: %#v", config)
	}
	t.Setenv("HTTPS_PROXY", "http://proxy.example.com:3128")
	if proxy, err := config.Proxy(httptest.NewRequest(http.MethodGet, config.Host, nil)); proxy != nil || err != nil {
		t.Fatalf("the tunnel goes through the hub's proxy: %v, %v", proxy, err)
	}
	if len(dialers.profiles) != 1 || dialers.profiles[0] != kubernetes.RemoteRestConfigProfileRequest {
		t.Fatalf("dialer profiles = %#v", dialers.profiles)
	}

	base := &recordingRoundTripper{statusCode: http.StatusUnauthorized}
	roundTripper := config.WrapTransport(base)
	request, err := http.NewRequestWithContext(context.Background(), http.MethodPost, config.Host+"/api/v1/namespaces", strings.NewReader("mutation"))
	if err != nil {
		t.Fatal(err)
	}
	response, err := roundTripper.RoundTrip(request)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if base.calls != 1 {
		t.Fatalf("mutation was replayed: calls=%d", base.calls)
	}
	if base.authorization != "Bearer secret-token" {
		t.Fatalf("authorization = %q", base.authorization)
	}
	if access.refreshCalls != 1 || access.refreshed != snapshot.Version() || !access.refreshInUse || access.activeUses != 0 {
		t.Fatalf("refresh calls/version = %d/%#v", access.refreshCalls, access.refreshed)
	}

	base.statusCode = http.StatusForbidden
	response, err = roundTripper.RoundTrip(request)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if access.refreshCalls != 1 {
		t.Fatalf("403 poisoned cluster credential: refresh calls=%d", access.refreshCalls)
	}
	ambiguous := errors.New("tunnel closed after request dispatch")
	base.transportErr = ambiguous
	beforeAmbiguous := base.calls
	if _, err := roundTripper.RoundTrip(request); !errors.Is(err, ambiguous) || base.calls != beforeAmbiguous+1 || access.refreshCalls != 1 {
		t.Fatalf("ambiguous mutation was replayed or treated as auth: error=%v calls=%d refresh=%d", err, base.calls-beforeAmbiguous, access.refreshCalls)
	}
	base.transportErr = nil
	access.beginErr = registry.ErrAccessCredentialUnavailable
	before := base.calls
	if _, err := roundTripper.RoundTrip(request); !errors.Is(err, registry.ErrAccessCredentialUnavailable) || base.calls != before {
		t.Fatalf("stale request reached transport: error=%v calls=%d", err, base.calls)
	}
	body := &trackedRequestBody{Reader: strings.NewReader("mutation")}
	staleRequest, err := http.NewRequestWithContext(context.Background(), http.MethodPost, config.Host+"/api/v1/namespaces", body)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := roundTripper.RoundTrip(staleRequest); !errors.Is(err, registry.ErrAccessCredentialUnavailable) || !body.closed || base.calls != before {
		t.Fatalf("stale request cleanup: error=%v body closed=%v calls=%d", err, body.closed, base.calls)
	}
}

// TestProvider_RoutineSuccessorTokenAndForeignAuthorization: a client built
// before a routine renewal sends the current token and a 401 poisons the
// current version; a 401 to an Authorization header someone else set is not
// about our credential.
func TestProvider_RoutineSuccessorTokenAndForeignAuthorization(t *testing.T) {
	snapshot := remoteProviderSnapshot()
	access := &fakeAccessCredentialResolver{snapshot: snapshot, refreshResult: true}
	provider, err := NewProvider(access, &fakeTunnelDialerResolver{dialer: fakeContextDialer{}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = provider.Close() })
	config, _, err := provider.ResolveRemoteRestConfig(context.Background(), "rc-provider", kubernetes.RemoteRestConfigProfileRequest)
	if err != nil {
		t.Fatal(err)
	}
	renewed := snapshot
	renewed.AuthorizationGeneration++
	renewedCredential := proto.Clone(snapshot.Credential).(*controlv1.AgentAccessCredential)
	renewedCredential.AccessRevision++
	renewedCredential.BearerToken = "renewed-token"
	renewed.Credential = renewedCredential
	access.current = &renewed

	base := &recordingRoundTripper{statusCode: http.StatusUnauthorized}
	roundTripper := config.WrapTransport(base)
	request, err := http.NewRequestWithContext(context.Background(), http.MethodGet, config.Host+"/api", nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := roundTripper.RoundTrip(request)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if base.authorization != "Bearer renewed-token" {
		t.Fatalf("authorization = %q, want the current token", base.authorization)
	}
	if access.refreshCalls != 1 || access.refreshed != renewed.Version() {
		t.Fatalf("401 refreshed %#v, want the version whose token was sent", access.refreshed)
	}

	foreign := request.Clone(context.Background())
	foreign.Header.Set("Authorization", "Bearer someone-else")
	response, err = roundTripper.RoundTrip(foreign)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if base.authorization != "Bearer someone-else" || access.refreshCalls != 1 {
		t.Fatalf("a foreign Authorization header: sent %q, refresh calls %d", base.authorization, access.refreshCalls)
	}
}

func TestProvider_DirectNamesAreUnhandledAndInvalidationIsForwarded(t *testing.T) {
	access := &fakeAccessCredentialResolver{snapshot: remoteProviderSnapshot()}
	dialers := &fakeTunnelDialerResolver{dialer: fakeContextDialer{}}
	provider, err := NewProvider(access, dialers)
	if err != nil {
		t.Fatal(err)
	}
	config, handled, err := provider.ResolveRemoteRestConfig(context.Background(), "ordinary-context", kubernetes.RemoteRestConfigProfileRequest)
	if err != nil || handled || config != nil || access.resolveCalls != 0 {
		t.Fatalf("direct resolve = config:%v handled:%v err:%v calls:%d", config, handled, err, access.resolveCalls)
	}

	event := registry.AccessCredentialInvalidation{
		ClusterID:               "rc-provider",
		Previous:                remoteProviderSnapshot().Version(),
		AuthorizationGeneration: remoteProviderSnapshot().AuthorizationGeneration,
		Reason:                  "credential-updated",
	}
	var consumed []registry.AccessCredentialInvalidation
	provider.SetInvalidationHandler(func(got registry.AccessCredentialInvalidation) {
		if len(dialers.invalidations) != 1 {
			t.Fatal("consumer ran before the old dialer was fenced")
		}
		consumed = append(consumed, got)
	})
	access.handler(event)
	if len(dialers.invalidations) != 1 || dialers.invalidations[0] != event {
		t.Fatalf("forwarded invalidations = %#v", dialers.invalidations)
	}
	if len(consumed) != 1 || consumed[0] != event {
		t.Fatalf("consumer invalidations = %#v", consumed)
	}
	access.availabilityHandler("rc-provider")
	if len(dialers.invalidations) != 1 || len(consumed) != 2 || consumed[1].Reason != "credential-available" {
		t.Fatalf("availability must reach lifecycle without fencing a new dialer: dialers=%d consumer=%#v", len(dialers.invalidations), consumed)
	}
	provider.SetInvalidationHandler(nil)
	access.handler(event)
	if len(dialers.invalidations) != 2 || len(consumed) != 2 {
		t.Fatalf("handler detach: dialers=%d consumer=%d", len(dialers.invalidations), len(consumed))
	}
	if err := provider.Close(); err != nil {
		t.Fatal(err)
	}
	if err := provider.Close(); err != nil {
		t.Fatal(err)
	}
	if dialers.closeCalls != 1 {
		t.Fatalf("dialer resolver close calls = %d", dialers.closeCalls)
	}
}

func TestProvider_FailsClosedWithoutTunnelDialer(t *testing.T) {
	access := &fakeAccessCredentialResolver{snapshot: remoteProviderSnapshot()}
	provider, err := NewProvider(access, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, handled, err := provider.ResolveRemoteRestConfig(context.Background(), "rc-provider", kubernetes.RemoteRestConfigProfileLongLived)
	if !handled || !errors.Is(err, ErrTunnelDialerUnavailable) {
		t.Fatalf("nil dialer result handled/error = %v/%v", handled, err)
	}
}

// An agent key the registry has no registration for gets exactly the core's
// missing-cluster error — the text of a hidden cluster's refusal — while any
// other credential failure keeps its own cause.
func TestProvider_UnregisteredClusterReadsAsAbsent(t *testing.T) {
	access := &fakeAccessCredentialResolver{err: fmt.Errorf("resolve access credential for %q: %w", "rc-ghost",
		errors.Join(registry.ErrAccessCredentialUnavailable, fmt.Errorf("initial access credential read: %w", registry.ErrClusterNotRegistered)))}
	provider, err := NewProvider(access, &fakeTunnelDialerResolver{})
	if err != nil {
		t.Fatal(err)
	}
	config, handled, err := provider.ResolveRemoteRestConfig(context.Background(), "rc-ghost", kubernetes.RemoteRestConfigProfileRequest)
	if !handled || config != nil {
		t.Fatalf("handled=%v config=%v, want handled without a config", handled, config)
	}
	if !errors.Is(err, kubernetes.ErrClusterContextNotFound) || err.Error() != kubernetes.NewAccessRefusedError("rc-ghost").Error() {
		t.Fatalf("unregistered: %v, want the refusal's text and ErrClusterContextNotFound", err)
	}

	access.err = registry.ErrAccessCredentialUnavailable
	_, _, err = provider.ResolveRemoteRestConfig(context.Background(), "rc-ghost", kubernetes.RemoteRestConfigProfileRequest)
	if errors.Is(err, kubernetes.ErrClusterContextNotFound) || !errors.Is(err, registry.ErrAccessCredentialUnavailable) {
		t.Fatalf("a registered cluster without its credential stays unavailable: %v", err)
	}
}

// The provider owns exactly the agent key shape — the answer the core's
// IsRemoteClusterKey relies on, since it knows no key format — and declines
// everything else without touching the credential cache.
func TestProvider_OwnsOnlyAgentKeys(t *testing.T) {
	access := &fakeAccessCredentialResolver{snapshot: remoteProviderSnapshot()}
	provider, err := NewProvider(access, nil)
	if err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]bool{"rc-provider": true, "rc-x": true, "rc-": false, "prod": false, "": false, "RC-1": false} {
		if got := provider.OwnsRemoteCluster(id); got != want {
			t.Errorf("OwnsRemoteCluster(%q) = %v, want %v", id, got, want)
		}
		if want {
			continue
		}
		if config, handled, err := provider.ResolveRemoteRestConfig(context.Background(), id, kubernetes.RemoteRestConfigProfileLongLived); handled || config != nil || err != nil {
			t.Errorf("%q: handled=%v config=%v err=%v, want declined", id, handled, config, err)
		}
	}
}

func remoteProviderSnapshot() registry.CachedAccessCredential {
	return registry.CachedAccessCredential{
		RegistrationUID: "uid-provider",
		ResourceVersion: "100",
		Credential: &controlv1.AgentAccessCredential{
			SchemaVersion:       1,
			ClusterId:           "rc-provider",
			State:               controlv1.AccessCredentialState_ACCESS_CREDENTIAL_STATE_CURRENT,
			AccessRevision:      4,
			IdentityRevision:    7,
			LifecycleGeneration: 9,
			RouteHost:           "route.remote.test",
			ApiHost:             "kubernetes.default.svc",
			ApiPort:             443,
			TlsServerName:       "kubernetes.default.svc",
			CaBundlePem:         []byte("test-ca"),
			BearerToken:         "secret-token",
			Audience:            "https://kubernetes.default.svc",
		},
	}
}
