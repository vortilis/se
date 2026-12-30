// setup_test.go covers /kube/-/: the kubeconfig of a token's user
// (token checks of the proxy, the lease Warning, the policy's clusters and
// prefix, the hub address from Host; fetching it is not a use of the token),
// a token revoked by its holder (that token only, whatever its lease; unknown
// and wrong secrets refused alike),
// the scripts with the hub address filled in, and the refusals (no setup,
// wrong method, bad Host, unknown path).
package kubeaccess

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"k8s.io/client-go/tools/clientcmd"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/visibility"
)

func withSetup(h *harness, members MemberLister) {
	h.proxy.opts.Setup = &SetupOptions{Members: members, Credentials: h.clusters, CABundle: ""}
}

func staticMembers(members ...*pbv1.Cluster) MemberLister {
	return func(context.Context) ([]*pbv1.Cluster, error) { return members, nil }
}

func setupGet(t *testing.T, h *harness, path, host, token string) *http.Response {
	t.Helper()
	return setupRequest(t, h, http.MethodGet, path, host, token)
}

func setupRequest(t *testing.T, h *harness, method, path, host, token string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, h.server.URL+SetupPathPrefix+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if host != "" {
		req.Host = host
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

func TestSetup_KubeconfigOfTheTokensUser(t *testing.T) {
	h := newHarness(t, RegistryLimits{})
	withSetup(h, staticMembers(
		&pbv1.Cluster{Id: "prod", Context: "prod", Provider: pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT},
		&pbv1.Cluster{Id: "eks", Context: "eks", Provider: pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT},
	))
	resp := setupGet(t, h, "kubeconfig", "hub.example.com", h.token)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get(UserHeader) != "alice@example.com" {
		t.Fatalf("status %d, headers %v", resp.StatusCode, resp.Header)
	}
	// The setup scripts replace same-named entries only under a non-empty
	// prefix: it is the prefix every entry name below starts with.
	if got := resp.Header.Get(NamePrefixHeader); got != "vp-" {
		t.Fatalf("%s = %q, want the policy's prefix vp-", NamePrefixHeader, got)
	}
	raw, _ := io.ReadAll(resp.Body)
	config, err := clientcmd.Load(raw)
	if err != nil {
		t.Fatal(err)
	}
	// eks has no credential the proxy can serve: it stays out.
	if len(config.Clusters) != 1 || config.Clusters["vp-prod"].Server != "https://hub.example.com/kube/"+EncodeClusterID("prod") {
		t.Fatalf("clusters = %v", config.Clusters)
	}
	if config.AuthInfos["vp-hub-example-com"].Token != h.token || config.CurrentContext != "vp-prod" {
		t.Fatalf("user or current context wrong: %+v %q", config.AuthInfos, config.CurrentContext)
	}
	withSetup(h, func(context.Context) ([]*pbv1.Cluster, error) { return nil, errors.New("registry down") })
	if code, _ := statusOf(t, setupGet(t, h, "kubeconfig", "hub.example.com", h.token)); code != http.StatusServiceUnavailable {
		t.Fatalf("members unavailable: %d", code)
	}
	// Without a license the file could not be used: the proxy's reason.
	h.clusters.licensed.Store(false)
	if code, message := statusOf(t, setupGet(t, h, "kubeconfig", "hub.example.com", h.token)); code != http.StatusServiceUnavailable || message != msgNoLicense {
		t.Fatalf("no license: %d %q", code, message)
	}
}

func TestSetup_KubeconfigIsNotAUseOfTheToken(t *testing.T) {
	h := newHarness(t, RegistryLimits{})
	withSetup(h, staticMembers(&pbv1.Cluster{Id: "prod", Context: "prod", Provider: pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT}))
	// The harness store writes no last use; this one does, one write per token
	// an hour: had the download written one, the kubectl request below would
	// be thinned away and its user agent never stored.
	store := newTestStore(t, h.client, 50, time.Hour)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go store.Run(ctx)
	waitUntil(t, "store sync", store.HasSynced)
	h.proxy.opts.Store = store

	if resp := setupGet(t, h, "kubeconfig", "hub.example.com", h.token); resp.StatusCode != http.StatusOK {
		t.Fatalf("kubeconfig: %d", resp.StatusCode)
	}
	if resp := h.request(t, http.MethodGet, "prod", "/api/v1/namespaces", http.Header{"User-Agent": {"kubectl/v1.33.0"}}); resp.StatusCode != http.StatusOK {
		t.Fatalf("kubectl request: %d", resp.StatusCode)
	}
	waitUntil(t, "last use of the kubectl request", func() bool {
		token, _, _ := store.Token(ctx, h.tokenID)
		return token.LastUsedUserAgent == "kubectl/v1.33.0"
	})
}

func TestSetup_KubeconfigRefusals(t *testing.T) {
	h := newHarness(t, RegistryLimits{})
	withSetup(h, staticMembers())
	if code, _ := statusOf(t, setupGet(t, h, "kubeconfig", "", "")); code != http.StatusUnauthorized {
		t.Fatalf("no token: %d", code)
	}
	if code, _ := statusOf(t, setupGet(t, h, "kubeconfig", "", "vpt_0123456789abcdef0123_"+strings.Repeat("A", 43))); code != http.StatusUnauthorized {
		t.Fatalf("unknown token: %d", code)
	}
	// A lease to renew is a 401 the script tells apart by its Warning.
	if err := h.writer.ResetLease(context.Background(), "alice@example.com"); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "reset seen", func() bool {
		return setupGet(t, h, "kubeconfig", "", h.token).Header.Get("Warning") != ""
	})
	if code, _ := statusOf(t, setupGet(t, h, "kubeconfig", "evil host", h.token)); code != http.StatusBadRequest {
		t.Fatalf("bad host: %d", code)
	}
}

func TestSetup_RevokeTheTokenItself(t *testing.T) {
	h := newHarness(t, RegistryLimits{})
	withSetup(h, staticMembers())
	ctx := context.Background()
	alice := Identity{User: "alice@example.com", Groups: []string{"dev"}, GroupsHash: "h1"}
	other, otherToken, err := h.writer.Issue(ctx, alice, "", visibility.DefaultKubectlSettings())
	if err != nil {
		t.Fatal(err)
	}
	revoke := func(token string) int {
		code, _ := statusOf(t, setupRequest(t, h, http.MethodDelete, "token", "", token))
		return code
	}

	// Refused alike: no token, an unknown one, a known id with a wrong secret.
	wrongSecret := "vpt_" + h.tokenID + "_" + strings.Repeat("A", 43)
	for name, token := range map[string]string{"no token": "", "unknown": "vpt_0123456789abcdef0123_" + strings.Repeat("A", 43), "wrong secret": wrongSecret} {
		if code := revoke(token); code != http.StatusUnauthorized {
			t.Fatalf("%s: %d", name, code)
		}
	}
	if code, _ := statusOf(t, setupGet(t, h, "token", "", h.token)); code != http.StatusMethodNotAllowed {
		t.Fatalf("GET: %d", code)
	}

	// Its holder revokes it, even with the lease to renew: only that token goes.
	if err := h.writer.ResetLease(ctx, alice.User); err != nil {
		t.Fatal(err)
	}
	if code := revoke(h.token); code != http.StatusNoContent {
		t.Fatalf("revoke: %d", code)
	}
	waitUntil(t, "revocation seen", func() bool {
		_, found, _ := h.proxy.opts.Store.Token(ctx, h.tokenID)
		return !found
	})
	if code := revoke(h.token); code != http.StatusUnauthorized {
		t.Fatalf("revoked twice: %d", code)
	}
	if _, found, _ := h.proxy.opts.Store.Token(ctx, otherToken.ID); !found {
		t.Fatal("the user's other token was revoked too")
	}
	if code := revoke(other); code != http.StatusNoContent {
		t.Fatalf("the other token: %d", code)
	}
}

func TestSetup_ScriptsCarryTheHubAddress(t *testing.T) {
	h := newHarness(t, RegistryLimits{})
	withSetup(h, staticMembers())
	for _, script := range []string{"setup.sh", "setup.ps1"} {
		resp := setupGet(t, h, script, "hub.example.com:8443", "")
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/plain") {
			t.Fatalf("%s: %d %v", script, resp.StatusCode, resp.Header)
		}
		if strings.Contains(string(body), hubPlaceholder) || !strings.Contains(string(body), "https://hub.example.com:8443") {
			t.Fatalf("%s: placeholder not filled", script)
		}
	}
}

func TestSetup_Refusals(t *testing.T) {
	h := newHarness(t, RegistryLimits{})
	if code, _ := statusOf(t, setupGet(t, h, "setup.sh", "", "")); code != http.StatusNotFound {
		t.Fatalf("without setup options: %d", code)
	}
	withSetup(h, staticMembers())
	if code, _ := statusOf(t, setupGet(t, h, "nothing", "", "")); code != http.StatusNotFound {
		t.Fatalf("unknown path: %d", code)
	}
	resp, err := http.Post(h.server.URL+SetupPathPrefix+"kubeconfig", "text/plain", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST: %d", resp.StatusCode)
	}
	for _, host := range []string{"hub.example.com", "10.0.0.5:8443", "[::1]:8443"} {
		r, _ := http.NewRequest(http.MethodGet, "/", nil)
		r.Host = host
		if _, ok := hubOrigin(r); !ok {
			t.Errorf("%s refused", host)
		}
	}
	for _, host := range []string{"", "evil host", "hub\"; rm -rf ~", "a/b"} {
		r, _ := http.NewRequest(http.MethodGet, "/", nil)
		r.Host = host
		if _, ok := hubOrigin(r); ok {
			t.Errorf("%q accepted", host)
		}
	}
}
