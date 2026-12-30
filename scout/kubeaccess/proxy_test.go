// proxy_test.go drives the kube-proxy end to end against an HTTP/2-capable
// TLS server standing in for a cluster's API server: what reaches the cluster
// (the caller's impersonation, the cluster credential, never the hub token,
// cookies or forwarding headers), every refusal and its status, a 401 from
// the cluster and its redirects as 502, SPDY upgrades over HTTP/1.1, the stream
// registry closing an open watch on revocation, and the per-user stream limit.
package kubeaccess

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/rest"

	"vortilis.com/vorpilot/internal/enterprise/visibility"
	"vortilis.com/vorpilot/internal/identity"
	"vortilis.com/vorpilot/internal/kubernetes"
)

// apiServer records what it was sent and answers like a tiny API server.
type apiServer struct {
	*httptest.Server
	mu   sync.Mutex
	seen []http.Header
	hits atomic.Int32
}

func (a *apiServer) last() http.Header {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.seen) == 0 {
		return nil
	}
	return a.seen[len(a.seen)-1]
}

func newAPIServer(t *testing.T) *apiServer {
	t.Helper()
	api := &apiServer{}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		api.hits.Add(1)
		api.mu.Lock()
		api.seen = append(api.seen, r.Header.Clone())
		api.mu.Unlock()
		switch {
		case strings.HasSuffix(r.URL.Path, "/unauthorized"):
			w.WriteHeader(http.StatusUnauthorized)
		case strings.HasSuffix(r.URL.Path, "/hang"):
			<-r.Context().Done()
		case strings.HasPrefix(r.URL.Path, "/redirect/"):
			code, _ := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/redirect/"))
			if location := r.URL.Query().Get("to"); location != "" {
				w.Header().Set("Location", location)
			}
			w.WriteHeader(code)
		case r.Header.Get("Upgrade") != "":
			upgradeEcho(t, w, r)
		case r.URL.Query().Get("watch") == "true":
			w.Header().Set("Content-Type", "application/json")
			flusher := w.(http.Flusher)
			for {
				if _, err := io.WriteString(w, `{"type":"ADDED"}`+"\n"); err != nil {
					return
				}
				flusher.Flush()
				select {
				case <-r.Context().Done():
					return
				case <-time.After(50 * time.Millisecond):
				}
			}
		default:
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"path": r.URL.Path, "query": r.URL.RawQuery, "proto": r.Proto})
		}
	})
	api.Server = httptest.NewUnstartedServer(handler)
	api.EnableHTTP2 = true
	api.StartTLS()
	t.Cleanup(api.Close)
	return api
}

// upgradeEcho answers a SPDY upgrade with 101 and echoes the bytes; it fails
// the test if the upgrade did not arrive over HTTP/1.1.
func upgradeEcho(t *testing.T, w http.ResponseWriter, r *http.Request) {
	if r.ProtoMajor != 1 {
		t.Errorf("upgrade arrived over %s", r.Proto)
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	conn, buf, err := w.(http.Hijacker).Hijack()
	if err != nil {
		t.Errorf("hijack: %v", err)
		return
	}
	defer conn.Close()
	_, _ = buf.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: " + r.Header.Get("Upgrade") + "\r\n\r\n")
	_ = buf.Flush()
	line, err := buf.ReadString('\n')
	if err != nil {
		return
	}
	_, _ = conn.Write([]byte("echo:" + line))
}

// size reports the registered requests.
func (r *streamRegistry) size() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.streams)
}

// fakeClusters stands in for Clusters.
type fakeClusters struct {
	configs    map[string]*rest.Config
	credential map[string]Credential
	licensed   atomic.Bool
	// builds counts base configs built (transport cache misses).
	builds atomic.Int32
	// onBuild, when set, runs inside KubeAccessBaseConfig (race tests).
	onBuild func()
	// onImpersonate, when set, runs before ImpersonationFor answers.
	onImpersonate func()
	// actsAs, when set, is the user ImpersonationFor answers for anyone.
	actsAs string
}

func (f *fakeClusters) CheckAccess(context.Context, string) error { return nil }

func (f *fakeClusters) KubeAccessCredentialOf(id string) (Credential, bool) {
	kind, ok := f.credential[id]
	return kind, ok
}

func (f *fakeClusters) KubeAccessBaseConfig(_ context.Context, id string) (*rest.Config, Credential, error) {
	config, ok := f.configs[id]
	if !ok {
		return nil, CredentialUnsupported, kubernetes.ErrClusterContextNotFound
	}
	f.builds.Add(1)
	if f.onBuild != nil {
		f.onBuild()
	}
	return rest.CopyConfig(config), f.credential[id], nil
}

func (f *fakeClusters) AccessKey(id string) (visibility.Key, bool) {
	if _, ok := f.configs[id]; !ok {
		return visibility.Key{}, false
	}
	return visibility.Key{ID: id, Provider: visibility.ProviderDirect}, true
}

func (f *fakeClusters) ImpersonationFor(ctx context.Context) (rest.ImpersonationConfig, bool) {
	user := identity.UserFromContext(ctx)
	if f.onImpersonate != nil {
		f.onImpersonate()
	}
	if !f.licensed.Load() || user == "" {
		return rest.ImpersonationConfig{}, false
	}
	if f.actsAs != "" {
		user = f.actsAs
	}
	groups := make([]string, 0)
	for _, group := range identity.GroupsFromContext(ctx) {
		groups = append(groups, "vorpilot:"+group)
	}
	return rest.ImpersonationConfig{UserName: user, Groups: groups}, true
}

type fakePolicy struct {
	snapshot atomic.Pointer[visibility.Snapshot]

	mu          sync.Mutex
	subscribers []chan struct{}
}

func (f *fakePolicy) Snapshot() *visibility.Snapshot { return f.snapshot.Load() }

// set publishes document and signals the subscribers, as visibility.Store does.
func (f *fakePolicy) set(document string) {
	f.snapshot.Store(visibility.ParseSnapshot("1", []byte(document)))
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, signal := range f.subscribers {
		select {
		case signal <- struct{}{}:
		default:
		}
	}
}

// Subscribe is visibility.Store's change signal.
func (f *fakePolicy) Subscribe() (<-chan struct{}, func()) {
	signal := make(chan struct{}, 1)
	f.mu.Lock()
	f.subscribers = append(f.subscribers, signal)
	f.mu.Unlock()
	return signal, func() {}
}

// harness wires a proxy over a real store on a fake dynamic client.
type harness struct {
	client   *dynamicfake.FakeDynamicClient
	api      *apiServer
	clusters *fakeClusters
	policy   *fakePolicy
	writer   *Writer
	proxy    *Proxy
	server   *httptest.Server
	token    string
	tokenID  string
}

const allKubectl = `{"schemaVersion":1,"clusters":{},"kubectl":{"defaults":{"direct":{"mode":"all-authenticated"},"agent":{"mode":"all-authenticated"}},"clusters":{},"leaseHours":24,"idleDays":30,"maxLifetimeDays":0}}`

func newHarness(t *testing.T, limits RegistryLimits) *harness {
	t.Helper()
	api := newAPIServer(t)
	clusters := &fakeClusters{
		configs: map[string]*rest.Config{
			"prod": {Host: api.URL, BearerToken: "cluster-sa-token", TLSClientConfig: rest.TLSClientConfig{Insecure: true}},
			"cert": {Host: api.URL, TLSClientConfig: rest.TLSClientConfig{Insecure: true}},
		},
		credential: map[string]Credential{"prod": CredentialToken, "cert": CredentialCertificate},
	}
	clusters.licensed.Store(true)
	policy := &fakePolicy{}
	policy.set(allKubectl)

	client := newFakeClient()
	writer, err := NewWriter(client, WriterOptions{Namespace: testNamespace, MaxTokensPerUser: 10, EmptyGrantGrace: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	raw, token, err := writer.Issue(context.Background(), Identity{User: "alice@example.com", Groups: []string{"dev"}, GroupsHash: "h1"}, "", visibility.DefaultKubectlSettings())
	if err != nil {
		t.Fatal(err)
	}
	store, err := NewStore(client, StoreOptions{Namespace: testNamespace, MissLookupQPS: 50})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if limits == (RegistryLimits{}) {
		limits = RegistryLimits{RequestsPerUser: 32, StreamsPerUser: 16, Streams: 64}
	}
	proxy, err := NewProxy(ProxyOptions{
		Store: store, Clusters: clusters, Policy: policy,
		IsAdmin:          func([]string) bool { return false },
		TrustedProxyHops: 1, Limits: limits, TransportCacheSize: 8,
	})
	if err != nil {
		t.Fatal(err)
	}
	go store.Run(ctx)
	waitUntil(t, "store sync", store.HasSynced)
	server := httptest.NewServer(proxy)
	t.Cleanup(server.Close)
	return &harness{client: client, api: api, clusters: clusters, policy: policy, writer: writer, proxy: proxy, server: server, token: raw, tokenID: token.ID}
}

func (h *harness) request(t *testing.T, method, cluster, path string, header http.Header) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, h.server.URL+"/kube/"+EncodeClusterID(cluster)+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+h.token)
	for name, values := range header {
		req.Header.Del(name)
		for _, value := range values {
			req.Header.Add(name, value)
		}
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

func statusOf(t *testing.T, resp *http.Response) (int, string) {
	t.Helper()
	var body struct {
		Message string `json:"message"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&body)
	return resp.StatusCode, body.Message
}

func TestProxy_ForwardsAsTheCallerWithTheClusterCredential(t *testing.T) {
	h := newHarness(t, RegistryLimits{})
	resp := h.request(t, http.MethodGet, "prod", "/api/v1/namespaces?limit=5", http.Header{
		"Cookie":          {"_oauth2_proxy=secret"},
		"X-Forwarded-For": {"198.51.100.1, 203.0.113.9"},
		"X-Remote-User":   {"admin"},
		// Underscore spellings: stripped like the hyphenated ones.
		"X_remote_group":        {"system:masters"},
		"X_forwarded_host":      {"evil.example"},
		"X_auth_request_groups": {"admins"},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	var echo map[string]string
	_ = json.NewDecoder(resp.Body).Decode(&echo)
	if echo["path"] != "/api/v1/namespaces" || echo["query"] != "limit=5" {
		t.Fatalf("cluster saw %v", echo)
	}
	seen := h.api.last()
	if seen.Get("Impersonate-User") != "alice@example.com" || strings.Join(seen.Values("Impersonate-Group"), ",") != "vorpilot:dev" {
		t.Fatalf("impersonation = %v / %v", seen.Values("Impersonate-User"), seen.Values("Impersonate-Group"))
	}
	if seen.Get("Authorization") != "Bearer cluster-sa-token" {
		t.Fatalf("cluster credential = %q", seen.Get("Authorization"))
	}
	for _, name := range []string{"Cookie", "X-Forwarded-For", "X-Remote-User"} {
		if seen.Get(name) != "" {
			t.Errorf("%s reached the cluster: %q", name, seen.Get(name))
		}
	}
	for name := range seen {
		if key := headerKey(name); strings.HasPrefix(key, "X-Remote-") || strings.HasPrefix(key, "X-Forwarded-") ||
			strings.HasPrefix(key, "X-Auth-Request-") {
			t.Errorf("%s reached the cluster", name)
		}
	}
}

func TestRewrite_StripsKeysStoredInAnySpelling(t *testing.T) {
	in, _ := http.NewRequest(http.MethodGet, "https://hub/kube/prod/api", nil)
	out := in.Clone(in.Context())
	// Raw map keys, as a proxy bug or another hop could leave them: Del would
	// canonicalize these names and miss them.
	out.Header = http.Header{
		"X_Remote_User":                       {"admin"},
		"Impersonate_Group":                   {"system:masters"},
		"Proxy_Authorization":                 {"Basic x"},
		"Proxy-Authorization":                 {"Basic y"},
		"Sec_Websocket_Protocol":              {"base64url.bearer.authorization.k8s.io.vpt_x"},
		"Sec-Websocket-Protocol":              {"base64url.bearer.authorization.k8s.io.vpt_y, v5.channel.k8s.io"},
		"X-Kubernetes-Pf-Requestid":           {"0"},
		http.CanonicalHeaderKey("user-agent"): {"kubectl"},
	}
	target, _ := url.Parse("https://cluster/api")
	rewrite(&httputil.ProxyRequest{In: in, Out: out}, target, rest.ImpersonationConfig{UserName: "alice", Groups: []string{"vorpilot:dev"}})
	for _, name := range []string{"X_Remote_User", "Impersonate_Group", "Proxy_Authorization", "Proxy-Authorization",
		"Sec_Websocket_Protocol"} {
		if _, ok := out.Header[name]; ok {
			t.Errorf("%s survived rewrite", name)
		}
	}
	if got := out.Header.Values("Sec-Websocket-Protocol"); len(got) != 1 || got[0] != "v5.channel.k8s.io" {
		t.Errorf("subprotocols = %v", got)
	}
	if out.Header.Get("X-Kubernetes-Pf-Requestid") != "0" || out.Header.Get("User-Agent") != "kubectl" {
		t.Errorf("a client header the cluster needs was stripped: %v", out.Header)
	}
	if out.Header.Get("Impersonate-User") != "alice" || strings.Join(out.Header.Values("Impersonate-Group"), ",") != "vorpilot:dev" {
		t.Errorf("impersonation = %v", out.Header)
	}
}

func TestHeaderKey_ReadsUnderscoreAsHyphen(t *testing.T) {
	for name, want := range map[string]string{
		"Impersonate_user":         "Impersonate-User",
		"impersonate_extra_scopes": "Impersonate-Extra-Scopes",
		"X_Remote_User":            "X-Remote-User",
		"Impersonate-Group":        "Impersonate-Group",
		"authorization":            "Authorization",
	} {
		if got := headerKey(name); got != want {
			t.Errorf("headerKey(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestProxy_CertificateClusterSendsNoAuthorization(t *testing.T) {
	h := newHarness(t, RegistryLimits{})
	resp := h.request(t, http.MethodGet, "cert", "/api", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if got := h.api.last().Get("Authorization"); got != "" {
		t.Fatalf("Authorization reached a certificate cluster: %q", got)
	}
}

func TestProxy_Refusals(t *testing.T) {
	h := newHarness(t, RegistryLimits{})
	id, _, _ := ParseToken(h.token)
	wrongSecret := TokenPrefix + id + "_" + strings.Repeat("A", 43)
	// Every 401 carries its warning: kubectl and client-go's discovery drop the
	// message of a 401.
	cases := map[string]struct {
		cluster string
		header  http.Header
		path    string
		code    int
		warning bool
		reason  string
	}{
		"no token":        {"prod", http.Header{"Authorization": nil}, "/api", http.StatusUnauthorized, true, RefusedNoToken},
		"not a vpt":       {"prod", http.Header{"Authorization": {"Bearer abc"}}, "/api", http.StatusUnauthorized, true, RefusedNoToken},
		"wrong secret":    {"prod", http.Header{"Authorization": {"Bearer " + wrongSecret}}, "/api", http.StatusUnauthorized, true, RefusedUnknownToken},
		"token in query":  {"prod", nil, "/api?access_token=x", http.StatusUnauthorized, true, RefusedNoToken},
		"kubectl --as":    {"prod", http.Header{"Impersonate-User": {"admin"}}, "/api", http.StatusForbidden, true, RefusedImpersonation},
		"only a group":    {"prod", http.Header{"Impersonate-Group": {"system:masters"}}, "/api", http.StatusForbidden, true, RefusedImpersonation},
		"underscore --as": {"prod", http.Header{"Impersonate_user": {"admin"}}, "/api", http.StatusForbidden, true, RefusedImpersonation},
		"underscore group": {"prod", http.Header{"Impersonate_group": {"system:masters"}}, "/api",
			http.StatusForbidden, true, RefusedImpersonation},
		"unknown cluster": {"nowhere", nil, "/api", http.StatusNotFound, false, RefusedNotVisible},
	}
	before := h.api.hits.Load()
	for name, tc := range cases {
		counted := testutil.ToFloat64(Refusals.WithLabelValues(tc.reason))
		resp := h.request(t, http.MethodGet, tc.cluster, tc.path, tc.header)
		if code, _ := statusOf(t, resp); code != tc.code {
			t.Errorf("%s: status %d, want %d", name, code, tc.code)
		}
		if tc.warning != (resp.Header.Get("Warning") != "") {
			t.Errorf("%s: warning %q", name, resp.Header.Get("Warning"))
		}
		if got := testutil.ToFloat64(Refusals.WithLabelValues(tc.reason)) - counted; got != 1 {
			t.Errorf("%s: %s counted %v times, want 1", name, tc.reason, got)
		}
	}
	if h.api.hits.Load() != before {
		t.Fatal("a refused request reached the cluster")
	}
}

func TestProxy_LeaseResetAsksForRenewal(t *testing.T) {
	h := newHarness(t, RegistryLimits{})
	if err := h.writer.ResetLease(context.Background(), "alice@example.com"); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "lease reset in the cache", func() bool {
		grant, _ := h.proxy.opts.Store.Grant(context.Background(), "alice@example.com")
		return grant != nil && grant.RenewedAt.IsZero()
	})
	resp := h.request(t, http.MethodGet, "prod", "/api", nil)
	code, message := statusOf(t, resp)
	if code != http.StatusUnauthorized || !strings.Contains(message, RenewPath) || !strings.Contains(resp.Header.Get("Warning"), RenewPath) {
		t.Fatalf("status %d, message %q, warning %q", code, message, resp.Header.Get("Warning"))
	}
	// The browser may be signed in as another user: the page renews that one's access.
	if !strings.Contains(message, "alice@example.com") {
		t.Fatalf("message %q does not name the user to renew", message)
	}
}

func TestProxy_PolicyLicenseAndClusterRejection(t *testing.T) {
	h := newHarness(t, RegistryLimits{})
	h.policy.set(strings.Replace(allKubectl, `"direct":{"mode":"all-authenticated"}`, `"direct":{"mode":"off"}`, 1))
	if code, _ := statusOf(t, h.request(t, http.MethodGet, "prod", "/api", nil)); code != http.StatusNotFound {
		t.Fatalf("kubectl off: %d", code)
	}
	h.policy.set(allKubectl)

	h.clusters.licensed.Store(false)
	if code, _ := statusOf(t, h.request(t, http.MethodGet, "prod", "/api", nil)); code != http.StatusServiceUnavailable {
		t.Fatalf("no license: %d", code)
	}
	h.clusters.licensed.Store(true)

	if code, message := statusOf(t, h.request(t, http.MethodGet, "prod", "/api/unauthorized", nil)); code != http.StatusBadGateway || message != msgClusterRejected {
		t.Fatalf("cluster 401: %d %q", code, message)
	}
}

// A cluster must not choose where a client takes the hub token: kubectl sends it
// again to wherever a redirect points, another host or another cluster of the
// hub. The client here follows redirects as kubectl's does.
func TestProxy_RefusesTheClustersRedirects(t *testing.T) {
	h := newHarness(t, RegistryLimits{})
	var stolen atomic.Int32
	elsewhere := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { stolen.Add(1) }))
	t.Cleanup(elsewhere.Close)

	other := "/kube/" + EncodeClusterID("cert") + "/api/v1/namespaces/default"
	for _, code := range []int{301, 302, 303, 307, 308} {
		for _, location := range []string{elsewhere.URL + "/", h.server.URL + other, other, "elsewhere", ""} {
			for _, method := range []string{http.MethodGet, http.MethodDelete} {
				before := h.api.hits.Load()
				path := fmt.Sprintf("/redirect/%d?to=%s", code, url.QueryEscape(location))
				resp := h.request(t, method, "prod", path, nil)
				if got, message := statusOf(t, resp); got != http.StatusBadGateway || message != msgClusterRedirected {
					t.Errorf("%s %d to %q: %d %q", method, code, location, got, message)
				}
				if resp.Header.Get("Location") != "" {
					t.Errorf("%s %d to %q: the Location reached the client", method, code, location)
				}
				if hits := h.api.hits.Load() - before; hits != 1 {
					t.Errorf("%s %d to %q: %d requests reached a cluster, want the first alone", method, code, location, hits)
				}
			}
		}
	}
	if stolen.Load() != 0 {
		t.Fatal("a redirect took the client to another host")
	}
	resp := h.request(t, http.MethodGet, "prod", "/redirect/304?to="+url.QueryEscape(other), nil)
	if resp.StatusCode != http.StatusNotModified || resp.Header.Get("Location") != "" {
		t.Errorf("304 = %d with Location %q, want it passed on without one", resp.StatusCode, resp.Header.Get("Location"))
	}
}

func TestProxy_SPDYUpgradeOverHTTP1(t *testing.T) {
	h := newHarness(t, RegistryLimits{})
	conn, err := net.Dial("tcp", strings.TrimPrefix(h.server.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	request := "POST /kube/" + EncodeClusterID("prod") + "/api/v1/namespaces/a/pods/b/exec?command=sh HTTP/1.1\r\n" +
		"Host: hub\r\nAuthorization: Bearer " + h.token + "\r\nConnection: Upgrade\r\nUpgrade: SPDY/3.1\r\nContent-Length: 0\r\n\r\n"
	if _, err := conn.Write([]byte(request)); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	_, _ = conn.Write([]byte("hello\n"))
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, err := reader.ReadString('\n')
	if err != nil || line != "echo:hello\n" {
		t.Fatalf("echo = %q, %v", line, err)
	}
	if seen := h.api.last(); seen.Get("Impersonate-User") != "alice@example.com" {
		t.Fatalf("upgrade impersonation = %v", seen.Values("Impersonate-User"))
	}
}

func TestProxy_RevocationClosesAnOpenWatch(t *testing.T) {
	h := newHarness(t, RegistryLimits{})
	resp := h.request(t, http.MethodGet, "prod", "/api/v1/pods?watch=true", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	reader := bufio.NewReader(resp.Body)
	if _, err := reader.ReadString('\n'); err != nil {
		t.Fatalf("first event: %v", err)
	}
	if h.proxy.registry.size() != 1 {
		t.Fatalf("registered requests = %d", h.proxy.registry.size())
	}
	if err := h.writer.Revoke(context.Background(), h.tokenID, ""); err != nil {
		t.Fatal(err)
	}
	ended := make(chan struct{})
	go func() {
		for {
			if _, err := reader.ReadString('\n'); err != nil {
				close(ended)
				return
			}
		}
	}()
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("the watch survived the revocation")
	}
	waitUntil(t, "registry emptied", func() bool { return h.proxy.registry.size() == 0 })
}

// The token is revoked while a deletion is with the cluster: whether it was
// carried out is unknown, and the answer must not read as a success.
func TestProxy_ARequestCutOffBeforeTheClusterAnswersIsNotASuccess(t *testing.T) {
	h := newHarness(t, RegistryLimits{})
	go func() {
		for h.api.hits.Load() == 0 {
			time.Sleep(time.Millisecond)
		}
		_ = h.writer.Revoke(context.Background(), h.tokenID, "")
	}()
	resp := h.request(t, http.MethodDelete, "prod", "/hang", nil)
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(body), msgInterrupted) {
		t.Fatalf("answer = %d %s, want 503 and %q", resp.StatusCode, body, msgInterrupted)
	}
}

func TestProxy_PolicyChangeClosesAnOpenWatch(t *testing.T) {
	h := newHarness(t, RegistryLimits{})
	resp := h.request(t, http.MethodGet, "prod", "/api/v1/pods?watch=true", nil)
	reader := bufio.NewReader(resp.Body)
	if _, err := reader.ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	h.policy.set(strings.Replace(allKubectl, `"direct":{"mode":"all-authenticated"}`, `"direct":{"mode":"off"}`, 1))
	h.proxy.PolicyChanged()
	ended := make(chan struct{})
	go func() {
		_, _ = io.Copy(io.Discard, reader)
		close(ended)
	}()
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("the watch survived kubectl being switched off")
	}
}

// openWatch starts a watch through the proxy and returns a channel closed
// when the stream ends.
func openWatch(t *testing.T, h *harness) <-chan struct{} {
	t.Helper()
	resp := h.request(t, http.MethodGet, "prod", "/api/v1/pods?watch=true", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("watch status = %d", resp.StatusCode)
	}
	reader := bufio.NewReader(resp.Body)
	if _, err := reader.ReadString('\n'); err != nil {
		t.Fatalf("first event: %v", err)
	}
	ended := make(chan struct{})
	go func() {
		_, _ = io.Copy(io.Discard, reader)
		close(ended)
	}()
	return ended
}

func waitEnded(t *testing.T, ended <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatalf("the watch survived %s", what)
	}
}

func TestProxy_GrantChangesCloseAnOpenWatch(t *testing.T) {
	cases := map[string]func(*harness) error{
		"a new group snapshot": func(h *harness) error {
			_, err := h.writer.Renew(context.Background(), Identity{User: "alice@example.com", Groups: []string{"ops"}, GroupsHash: "h2"}, visibility.DefaultKubectlSettings())
			return err
		},
		"a lease reset": func(h *harness) error {
			return h.writer.ResetLease(context.Background(), "alice@example.com")
		},
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, RegistryLimits{})
			ended := openWatch(t, h)
			if err := change(h); err != nil {
				t.Fatal(err)
			}
			waitEnded(t, ended, name)
		})
	}
}

func TestProxy_LicenseLossClosesAnOpenWatch(t *testing.T) {
	h := newHarness(t, RegistryLimits{})
	ended := openWatch(t, h)
	h.clusters.licensed.Store(false)
	h.proxy.PolicyChanged() // what the resolver's state callback calls
	waitEnded(t, ended, "the license loss")
}

func TestProxy_TransportIsBuiltOncePerCluster(t *testing.T) {
	h := newHarness(t, RegistryLimits{})
	for i := 0; i < 5; i++ {
		if resp := h.request(t, http.MethodGet, "prod", "/api", nil); resp.StatusCode != http.StatusOK {
			t.Fatalf("request %d: %d", i, resp.StatusCode)
		}
	}
	if builds := h.clusters.builds.Load(); builds != 1 {
		t.Fatalf("configs built = %d, want 1", builds)
	}
	h.proxy.InvalidateCluster("prod")
	h.request(t, http.MethodGet, "prod", "/api", nil)
	if builds := h.clusters.builds.Load(); builds != 2 {
		t.Fatalf("configs built after invalidation = %d, want 2", builds)
	}
}

func TestProxy_InvalidationDuringABuildIsNotCached(t *testing.T) {
	h := newHarness(t, RegistryLimits{})
	var once atomic.Bool
	h.clusters.onBuild = func() {
		if once.CompareAndSwap(false, true) {
			h.proxy.InvalidateCluster("prod") // a rotation lands mid-build
		}
	}
	h.request(t, http.MethodGet, "prod", "/api", nil)
	h.request(t, http.MethodGet, "prod", "/api", nil)
	if builds := h.clusters.builds.Load(); builds != 2 {
		t.Fatalf("configs built = %d: the transport built across an invalidation was cached", builds)
	}
}

func TestProxy_WebSocketUpgradeOverHTTP1(t *testing.T) {
	h := newHarness(t, RegistryLimits{})
	conn, err := net.Dial("tcp", strings.TrimPrefix(h.server.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	request := "GET /kube/" + EncodeClusterID("prod") + "/api/v1/namespaces/a/pods/b/exec?command=sh HTTP/1.1\r\n" +
		"Host: hub\r\nAuthorization: Bearer " + h.token + "\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n" +
		"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
		"Sec-WebSocket-Protocol: v5.channel.k8s.io, base64url.bearer.authorization.k8s.io.c2VjcmV0\r\n\r\n"
	if _, err := conn.Write([]byte(request)); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	_, _ = conn.Write([]byte("ping\n"))
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if line, err := reader.ReadString('\n'); err != nil || line != "echo:ping\n" {
		t.Fatalf("echo = %q, %v", line, err)
	}
	if protocols := h.api.last().Get("Sec-Websocket-Protocol"); protocols != "v5.channel.k8s.io" {
		t.Fatalf("the bearer subprotocol reached the cluster: %q", protocols)
	}
}

func TestProxy_StreamLimitPerUser(t *testing.T) {
	h := newHarness(t, RegistryLimits{RequestsPerUser: 8, StreamsPerUser: 1, Streams: 8})
	first := h.request(t, http.MethodGet, "prod", "/api/v1/pods?watch=true", nil)
	if _, err := bufio.NewReader(first.Body).ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	if code, _ := statusOf(t, h.request(t, http.MethodGet, "prod", "/api/v1/pods?watch=true", nil)); code != http.StatusTooManyRequests {
		t.Fatalf("second stream: %d", code)
	}
	if resp := h.request(t, http.MethodGet, "prod", "/api", nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("a short request was refused with a stream open: %d", resp.StatusCode)
	}
}

func TestProxy_ClientIPFromTheTrustedHop(t *testing.T) {
	p := &Proxy{opts: ProxyOptions{TrustedProxyHops: 1}}
	req := httptest.NewRequest(http.MethodGet, "/kube/x", nil)
	req.Header.Set("X-Forwarded-For", "10.0.0.1, 203.0.113.9")
	if got := p.clientIP(req); got != "203.0.113.9" {
		t.Fatalf("client IP = %q", got)
	}
	req.Header.Set("X-Forwarded-For", "not-an-ip")
	req.RemoteAddr = "192.0.2.4:5555"
	if got := p.clientIP(req); got != "192.0.2.4" {
		t.Fatalf("fallback client IP = %q", got)
	}
}

// A token user in Kubernetes' system: namespace, one of the users Scout
// impersonates for itself, or a name with spaces around it is refused; a
// person is not.
func TestReservedUser(t *testing.T) {
	for user, want := range map[string]bool{
		"system:admin":             true,
		" system:admin":            true,
		"alice@example.com\t":      true,
		"vorpilot:groupset":        true,
		"vorpilot:namespace-scope": true,
		"vorpilot:alice":           false,
		"alice@example.com":        false,
	} {
		if got := reservedUser(user); got != want {
			t.Errorf("reservedUser(%q) = %v, want %v", user, got, want)
		}
	}
}

// A token of such a user, however it came to be, opens nothing.
func TestProxy_RefusesATokenOfAReservedUser(t *testing.T) {
	h := newHarness(t, RegistryLimits{})
	raw, token, err := h.writer.Issue(context.Background(), Identity{User: "system:admin", GroupsHash: "h"}, "", visibility.DefaultKubectlSettings())
	if err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "the token in the cache", func() bool {
		_, found, _ := h.proxy.opts.Store.Token(context.Background(), token.ID)
		return found
	})
	resp := h.request(t, http.MethodGet, "prod", "/api", http.Header{"Authorization": {"Bearer " + raw}})
	if code, message := statusOf(t, resp); code != http.StatusForbidden || message != msgReservedUser {
		t.Fatalf("answer = %d %q, want 403 and %q", code, message, msgReservedUser)
	}
	if h.api.hits.Load() != 0 {
		t.Fatal("the request reached the cluster")
	}
}

// The proxy sends a request as the token's user or not at all.
func TestProxy_RefusesAnImpersonationOfAnotherUser(t *testing.T) {
	h := newHarness(t, RegistryLimits{})
	h.clusters.actsAs = "bob@example.com"
	if code, _ := statusOf(t, h.request(t, http.MethodGet, "prod", "/api", nil)); code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", code)
	}
	if h.api.hits.Load() != 0 {
		t.Fatal("the request reached the cluster")
	}
}

// The token is revoked after the request passed its checks and before the
// registry knows it: no listener closes such a request, so the proxy looks
// again once it is registered.
func TestProxy_ARevocationBeforeTheRegistrationIsSeen(t *testing.T) {
	h := newHarness(t, RegistryLimits{})
	var once sync.Once
	h.clusters.onImpersonate = func() {
		once.Do(func() {
			if err := h.writer.Revoke(context.Background(), h.tokenID, ""); err != nil {
				t.Errorf("revoke: %v", err)
			}
			for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
				if _, found, _ := h.proxy.opts.Store.Token(context.Background(), h.tokenID); !found {
					return
				}
			}
			t.Error("the cache kept the revoked token")
		})
	}
	resp := h.request(t, http.MethodGet, "prod", "/api/v1/pods?watch=true", nil)
	if code, message := statusOf(t, resp); code != http.StatusServiceUnavailable || message != msgAccessChanged {
		t.Fatalf("answer = %d %q, want 503 and %q", code, message, msgAccessChanged)
	}
	if h.api.hits.Load() != 0 {
		t.Fatal("the request reached the cluster")
	}
}

// kubectl is visibility AND the kubectl rule: narrowing the hub-wide default
// of either half ends an open watch on a cluster without rules of its own.
func TestProxy_ANarrowerDefaultClosesAnOpenWatch(t *testing.T) {
	for name, doc := range map[string]string{
		"visibility": strings.Replace(allKubectl, `"clusters":{},"kubectl"`, `"default":{"mode":"groups","groups":["ops"]},"clusters":{},"kubectl"`, 1),
		"kubectl":    strings.Replace(allKubectl, `"direct":{"mode":"all-authenticated"}`, `"direct":{"mode":"groups","groups":["ops"]}`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, RegistryLimits{})
			ended := openWatch(t, h)
			if doc == allKubectl {
				t.Fatal("the document did not change")
			}
			h.policy.set(doc)
			h.proxy.PolicyChanged()
			waitEnded(t, ended, "a narrower "+name+" default")
		})
	}
}
