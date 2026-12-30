// kubeproxy_test.go verifies the kubectl half of the kube-proxy role:
// it is not ready until the policy is loaded and the token caches
// synced, its handler 404s any path outside /kube/, a policy change reaches
// the open requests, and it refuses to run without the visibility policy; with
// enrollment a failed build releases the agent consumer and Close waits for
// Run. The probes and the process around it are kubeproxy_process_test.go's.
package hub

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	k8sfake "k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"

	"vortilis.com/vorpilot/internal/enterprise/kubeaccess"
	"vortilis.com/vorpilot/internal/enterprise/kubeaccessconfig"
	"vortilis.com/vorpilot/internal/enterprise/visibility"
	"vortilis.com/vorpilot/internal/enterprise/visibilityconfig"
	"vortilis.com/vorpilot/internal/identity"
	"vortilis.com/vorpilot/internal/kubernetes"
)

func TestKubeProxyRole_ReadinessAndPaths(t *testing.T) {
	settings := visibilityconfig.Default()
	policy, err := visibility.NewStore(k8sfake.NewSimpleClientset(), "vorp-system", visibility.Options{
		WatchRetryMin: settings.WatchRetryMin, WatchRetryMax: settings.WatchRetryMax, WriteTimeout: settings.WriteTimeout,
	})
	if err != nil {
		t.Fatal(err)
	}
	client := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
		kubeaccess.TokenGVR: "KubeAccessTokenList", kubeaccess.GrantGVR: "KubeAccessGrantList",
	})
	tokens, err := kubeaccess.NewStore(client, kubeaccess.StoreOptions{Namespace: "vorp-system", MissLookupQPS: 1})
	if err != nil {
		t.Fatal(err)
	}
	role := &kubeProxyRole{policy: policy, tokens: tokens}
	if role.Ready() {
		t.Fatal("ready before the policy loads and the caches sync")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go tokens.Run(ctx)
	waitUntil(t, "the token caches sync", tokens.HasSynced)
	if role.Ready() {
		t.Fatal("ready before the policy loads: whom to let where is not known yet")
	}
	go policy.Run(ctx)
	waitUntil(t, "the role is ready", role.Ready)
	for _, path := range []string{"/", "/api/v1", "/healthz"} {
		recorder := httptest.NewRecorder()
		role.Handler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, path, nil))
		if recorder.Code != http.StatusNotFound {
			t.Errorf("%s: %d, want 404", path, recorder.Code)
		}
	}
}

// openCluster is the clusters of a kube-proxy with one direct cluster "prod",
// which answers at url and is reached as whoever asks.
type openCluster struct{ url string }

func (openCluster) CheckAccess(context.Context, string) error { return nil }

func (openCluster) AccessKey(id string) (visibility.Key, bool) {
	return visibility.Key{ID: id, Provider: visibility.ProviderDirect}, id == "prod"
}

func (openCluster) ImpersonationFor(ctx context.Context) (rest.ImpersonationConfig, bool) {
	return rest.ImpersonationConfig{UserName: identity.UserFromContext(ctx)}, true
}

func (openCluster) KubeconfigUserAuth(id string) (kubernetes.KubeconfigUserAuth, bool) {
	return kubernetes.KubeconfigUserAuth{Present: true, Token: true}, id == "prod"
}

func (c openCluster) RestConfigOwnCredential(context.Context, string) (*rest.Config, error) {
	return &rest.Config{Host: c.url, BearerToken: "cluster-token"}, nil
}

// TestKubeProxyRole_APolicyChangeReachesOpenRequests: the role hands every
// change of the policy to the proxy, so a watch opened before kubectl was
// switched off for the cluster ends with it.
func TestKubeProxyRole_APolicyChangeReachesOpenRequests(t *testing.T) {
	cluster := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "{}\n")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer cluster.Close()

	document := func(revision, mode string) *corev1.Secret {
		secret := visSecret(t)
		secret.ResourceVersion = revision
		secret.Data[visibility.DataKey] = []byte(`{"schemaVersion":1,"clusters":{},"kubectl":{"defaults":{"direct":{"mode":"` + mode +
			`"},"agent":{"mode":"off"}},"clusters":{},"leaseHours":24,"idleDays":30,"maxLifetimeDays":0}}`)
		return secret
	}
	hub := k8sfake.NewClientset(document("1", "all-authenticated"))
	policy, err := visibility.NewStore(hub, visTestNamespace, visStoreOptions())
	if err != nil {
		t.Fatal(err)
	}
	client := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
		kubeaccess.TokenGVR: "KubeAccessTokenList", kubeaccess.GrantGVR: "KubeAccessGrantList",
	})
	writer, err := kubeaccess.NewWriter(client, kubeaccess.WriterOptions{Namespace: visTestNamespace, MaxTokensPerUser: 1, EmptyGrantGrace: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := writer.Issue(context.Background(), kubeaccess.Identity{User: "alice@example.com", GroupsHash: "h"}, "", visibility.DefaultKubectlSettings())
	if err != nil {
		t.Fatal(err)
	}
	tokens, err := kubeaccess.NewStore(client, kubeaccess.StoreOptions{Namespace: visTestNamespace, MissLookupQPS: 1})
	if err != nil {
		t.Fatal(err)
	}
	proxy, err := kubeaccess.NewProxy(kubeaccess.ProxyOptions{
		Store: tokens, Clusters: kubeaccess.Clusters{ClusterSource: openCluster{cluster.URL}}, Policy: policy,
		IsAdmin: func([]string) bool { return false }, TransportCacheSize: 1,
		Limits: kubeaccess.RegistryLimits{RequestsPerUser: 2, StreamsPerUser: 2, Streams: 2},
	})
	if err != nil {
		t.Fatal(err)
	}
	role := &kubeProxyRole{policy: policy, tokens: tokens, proxy: proxy, useInterval: time.Hour, runDone: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	go role.Run(ctx)
	defer func() {
		cancel()
		<-role.runDone
	}()
	waitUntil(t, "the role is ready", role.Ready)

	front := httptest.NewServer(role.Handler())
	defer front.Close()
	request, err := http.NewRequest(http.MethodGet, front.URL+kubeaccess.PathPrefix+kubeaccess.EncodeClusterID("prod")+"/api/v1/pods?watch=true", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer "+token)
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(response.Body)
		t.Fatalf("watch = %d %s", response.StatusCode, body)
	}
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		_, _ = io.Copy(io.Discard, response.Body)
	}()
	select {
	case <-ended:
		t.Fatal("the watch ended before the policy changed")
	case <-time.After(50 * time.Millisecond):
	}

	if _, err := hub.CoreV1().Secrets(visTestNamespace).Update(ctx, document("2", "off"), metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ended:
	case <-time.After(visTestWait):
		t.Fatal("the watch outlived kubectl being switched off for the cluster")
	}
}

// testKubeProxyDeps is the role's deps with enrollment and the policy: a fake
// in-cluster API, a REST config nothing answers (the token cache only
// retries), the core's ClusterManager.
func testKubeProxyDeps(t *testing.T) kubeProxyDeps {
	t.Helper()
	cfg := enrollmentConfig()
	cfg.ProcessRole = kubeaccessconfig.Role
	log := quietLogger(t)
	return kubeProxyDeps{
		Config: cfg, KubeAccess: kubeaccessconfig.Default(), Enrollment: testEnrollment(), Hub: testHub(), OIDC: visOIDCConfig(),
		ClusterManager: newTestClusterManager(t, log, cfg), Log: log,
		inClusterEnv: inClusterEnv{
			InCluster: k8sfake.NewSimpleClientset(), InClusterConfig: &rest.Config{Host: "https://127.0.0.1:1"},
			PodNamespace: "vorp-system",
		},
	}
}

// TestKubeProxyRole_FailedBuildReleasesTheAgentConsumer: a build
// error after the agent consumer was built leaves nothing of it running.
func TestKubeProxyRole_FailedBuildReleasesTheAgentConsumer(t *testing.T) {
	deps := testKubeProxyDeps(t)
	deps.KubeAccess.CAFile = "/nonexistent/kube-access-ca.crt" // fails after buildAgentEnrollment
	baseline := goleak.IgnoreCurrent()
	role, err := newKubeProxyRole(deps)
	if err == nil || role != nil {
		t.Fatalf("newKubeProxyRole = %v, %v; want the CA file error", role, err)
	}
	goleak.VerifyNone(t, baseline)
}

// TestKubeProxyRole_CloseWaitsForRun: Close blocks until Run
// returned (the agent clients outlive every request Run serves), is
// idempotent, and Run after Close is a no-op.
func TestKubeProxyRole_CloseWaitsForRun(t *testing.T) {
	deps := testKubeProxyDeps(t)
	role, err := newKubeProxyRole(deps)
	if err != nil {
		t.Fatal(err)
	}
	if role.remote.provider == nil {
		t.Fatal("with enrollment the role owns a remote provider")
	}
	// The core classifies agent keys only through the provider installed on
	// its ClusterManager: kubectl access serves agent clusters only then.
	if !deps.ClusterManager.IsRemoteCluster("rc-3f2b9c1e") {
		t.Fatal("the role must install its remote provider on the ClusterManager")
	}
	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		role.Run(ctx)
	}()
	waitUntil(t, "Run started", func() bool {
		role.mu.Lock()
		defer role.mu.Unlock()
		return role.running
	})

	closed := make(chan struct{})
	go func() {
		defer close(closed)
		role.Close()
	}()
	select {
	case <-closed:
		t.Fatal("Close returned while Run was still running")
	case <-time.After(50 * time.Millisecond):
	}
	cancel()
	<-runDone
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("Close did not return after Run did")
	}
	role.Close()

	again := make(chan struct{})
	go func() {
		defer close(again)
		role.Run(context.Background()) // would block forever if it ran
	}()
	select {
	case <-again:
	case <-time.After(3 * time.Second):
		t.Fatal("Run after Close must return at once")
	}
}

func TestKubeProxyRole_NeedsThePolicy(t *testing.T) {
	cfg := enrollmentConfig()
	_, err := newKubeProxyRole(kubeProxyDeps{Config: cfg, KubeAccess: kubeaccessconfig.Default(), Hub: testHub(), OIDC: nil,
		inClusterEnv: inClusterEnv{InCluster: k8sfake.NewSimpleClientset()}, Log: quietLogger(t)})
	if err == nil || !strings.Contains(err.Error(), "needs the cluster visibility policy") {
		t.Fatalf("without an OIDC guard: err = %v", err)
	}
	_, err = newKubeProxyRole(kubeProxyDeps{Config: cfg, KubeAccess: kubeaccessconfig.Default(), OIDC: visOIDCConfig(),
		inClusterEnv: inClusterEnv{InCluster: k8sfake.NewSimpleClientset()}, Log: quietLogger(t)})
	if err == nil || !strings.Contains(err.Error(), "needs its hub settings") {
		t.Fatalf("without hub settings: err = %v", err)
	}
}
