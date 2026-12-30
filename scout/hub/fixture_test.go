// fixture_test.go builds the fixtures of the visibility wiring
// tests: policy Secrets and real visibility.Snapshot values (read by a
// visibility.Store from a fake clientset — the only way the leaf package
// publishes one), OIDC request contexts, and recording fakes of the four
// closure targets of the dispatcher.
package hub

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"vortilis.com/vorpilot/internal/core/session"
	"vortilis.com/vorpilot/internal/enterprise/oidc"
	"vortilis.com/vorpilot/internal/enterprise/oidcconfig"
	"vortilis.com/vorpilot/internal/enterprise/visibility"
	"vortilis.com/vorpilot/internal/identity"
)

const (
	visTestNamespace  = "scout-system"
	visTestAdminGroup = "scout-admins"
	visTestWait       = 3 * time.Second
)

// visTestRevision gives every fixture snapshot a distinct, increasing revision.
var visTestRevision atomic.Uint64

// visEntry is one document entry of a fixture.
type visEntry struct {
	id       string
	provider visibility.Provider
	mode     visibility.Mode
	groups   []string
}

// visDocument encodes a schema-1 document with entries.
func visDocument(t *testing.T, entries ...visEntry) []byte {
	t.Helper()
	clusters := map[string]map[string]any{}
	for _, entry := range entries {
		value := map[string]any{"provider": string(entry.provider), "mode": string(entry.mode)}
		if entry.groups != nil {
			value["groups"] = entry.groups
		}
		clusters[entry.id] = value
	}
	document, err := json.Marshal(map[string]any{"schemaVersion": visibility.SchemaVersion, "clusters": clusters})
	if err != nil {
		t.Fatal(err)
	}
	return document
}

// visSecret is the policy Secret holding entries at a fresh revision.
func visSecret(t *testing.T, entries ...visEntry) *corev1.Secret {
	t.Helper()
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name: visibility.SecretName, Namespace: visTestNamespace,
			ResourceVersion: strconv.FormatUint(visTestRevision.Add(1), 10),
		},
		Data: map[string][]byte{visibility.DataKey: visDocument(t, entries...)},
	}
}

func visStoreOptions() visibility.Options {
	return visibility.Options{WatchRetryMin: time.Millisecond, WatchRetryMax: 10 * time.Millisecond, WriteTimeout: time.Second}
}

// visSnapshot returns the loaded snapshot of a document with entries (none:
// every key gets the built-in default). It runs a Store until the first read.
func visSnapshot(t *testing.T, entries ...visEntry) *visibility.Snapshot {
	t.Helper()
	store, err := visibility.NewStore(fake.NewClientset(visSecret(t, entries...)), visTestNamespace, visStoreOptions())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		store.Run(ctx)
	}()
	defer func() {
		cancel()
		<-done
	}()
	waitUntil(t, "the fixture store loads", func() bool { return store.Snapshot().Loaded() })
	return store.Snapshot()
}

// notLoadedSnapshot is the snapshot of a Store that has not read yet.
func notLoadedSnapshot(t *testing.T) *visibility.Snapshot {
	t.Helper()
	store, err := visibility.NewStore(fake.NewClientset(), visTestNamespace, visStoreOptions())
	if err != nil {
		t.Fatal(err)
	}
	return store.Snapshot()
}

func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(visTestWait)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting until %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

// visOIDCConfig is an OIDC guard config whose verifier Prepare can build
// without the network (an explicit JWKS URL is fetched lazily).
func visOIDCConfig() *oidcconfig.Config {
	cfg := oidcconfig.ForAdminGroups(visTestAdminGroup)
	cfg.Issuer, cfg.Audience, cfg.JWKSURL = "https://issuer.test", "scout-test", "https://issuer.test/jwks"
	return cfg
}

// setOIDCEnv puts oidcCfg's verifier settings and admin groups into the process
// environment, where Prepare reads the guard's settings.
func setOIDCEnv(t *testing.T, oidcCfg *oidcconfig.Config) {
	t.Helper()
	t.Setenv("SCOUT_OIDC_ISSUER", oidcCfg.Issuer)
	t.Setenv("SCOUT_OIDC_AUDIENCE", oidcCfg.Audience)
	t.Setenv("SCOUT_OIDC_JWKS_URL", oidcCfg.JWKSURL)
	t.Setenv("SCOUT_ADMIN_GROUPS", strings.Join(oidcCfg.AdminGroups, ","))
}

func identityCtx(user string, groups ...string) context.Context {
	return identity.ContextWithIdentity(context.Background(), user, groups)
}

func visUserCtx(groups ...string) context.Context { return identityCtx("alice@example.com", groups...) }

func visAdminCtx() context.Context {
	return identity.ContextWithIdentity(context.Background(), "root@example.com", []string{visTestAdminGroup})
}

// --- recording closure targets -------------------------------------------

// callLog records the order in which the dispatcher reaches its targets.
type callLog struct {
	mu    sync.Mutex
	calls []string
}

func (l *callLog) add(call string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.calls = append(l.calls, call)
}

func (l *callLog) snapshot() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.calls...)
}

// fakePolicySource is a latest-wins policy source the test publishes into.
type fakePolicySource struct {
	mu      sync.Mutex
	current *visibility.Snapshot
	signal  chan struct{}
}

func newFakePolicySource(initial *visibility.Snapshot) *fakePolicySource {
	return &fakePolicySource{current: initial, signal: make(chan struct{}, 1)}
}

func (s *fakePolicySource) Snapshot() *visibility.Snapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.current
}

func (s *fakePolicySource) Subscribe() (<-chan struct{}, func()) { return s.signal, func() {} }

// publish mirrors Store.publishLocked: store first, then a non-blocking signal.
func (s *fakePolicySource) publish(next *visibility.Snapshot) {
	s.mu.Lock()
	s.current = next
	s.mu.Unlock()
	select {
	case s.signal <- struct{}{}:
	default:
	}
}

// fakeCatalog records SetPolicy; onSet runs after the recording.
type fakeCatalog struct {
	log       *callLog
	mu        sync.Mutex
	installed []*visibility.Snapshot
	onSet     func(call int)
}

func (c *fakeCatalog) SetPolicy(snapshot *visibility.Snapshot) {
	c.log.add("SetPolicy@" + snapshot.Revision())
	c.mu.Lock()
	c.installed = append(c.installed, snapshot)
	call := len(c.installed)
	c.mu.Unlock()
	if c.onSet != nil {
		c.onSet(call)
	}
}

func (c *fakeCatalog) last() *visibility.Snapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.installed) == 0 {
		return nil
	}
	return c.installed[len(c.installed)-1]
}

// fakeStreams holds open scoped streams; CancelWhere closes the matching ones.
type fakeStreams struct {
	log      *callLog
	mu       sync.Mutex
	open     []oidc.StreamScope
	closed   []oidc.StreamScope
	calls    int
	onCancel func(call int)
}

func (f *fakeStreams) CancelWhere(match func(oidc.StreamScope) bool) int {
	f.log.add("CancelWhere")
	f.mu.Lock()
	f.calls++
	call := f.calls
	var kept []oidc.StreamScope
	n := 0
	for _, scope := range f.open {
		if match(scope) {
			f.closed = append(f.closed, scope)
			n++
			continue
		}
		kept = append(kept, scope)
	}
	f.open = kept
	f.mu.Unlock()
	if f.onCancel != nil {
		f.onCancel(call)
	}
	return n
}

func (f *fakeStreams) closedClusters() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, 0, len(f.closed))
	for _, scope := range f.closed {
		out = append(out, scope.ClusterID+"/"+scope.User)
	}
	return out
}

// fakeSessions holds exec sessions and remote port-forwards by scope.
type fakeSessions struct {
	log          *callLog
	mu           sync.Mutex
	execs        []session.SessionScope
	portForwards []session.SessionScope
	closedExecs  []session.SessionScope
	closedPFs    []session.SessionScope
}

func (f *fakeSessions) CloseExecSessionsWhere(match func(session.SessionScope) bool) int {
	f.log.add("CloseExecSessionsWhere")
	f.mu.Lock()
	defer f.mu.Unlock()
	var n int
	f.execs, f.closedExecs, n = partitionScopes(f.execs, f.closedExecs, match)
	return n
}

func (f *fakeSessions) CloseRemotePortForwardsWhere(match func(session.SessionScope) bool) int {
	f.log.add("CloseRemotePortForwardsWhere")
	f.mu.Lock()
	defer f.mu.Unlock()
	var n int
	f.portForwards, f.closedPFs, n = partitionScopes(f.portForwards, f.closedPFs, match)
	return n
}

func partitionScopes(open, closed []session.SessionScope, match func(session.SessionScope) bool) ([]session.SessionScope, []session.SessionScope, int) {
	var kept []session.SessionScope
	n := 0
	for _, scope := range open {
		if match(scope) {
			closed = append(closed, scope)
			n++
			continue
		}
		kept = append(kept, scope)
	}
	return kept, closed, n
}
