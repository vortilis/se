// dispatch_test.go covers the adapters of dispatch.go:
//   - the access gate (no identity / admin → visible, otherwise the policy;
//     not loaded → OutcomeNotLoaded for a non-admin only);
//   - the closure predicate (only "invisible" closes: never "not loaded",
//     admin or identity-less scopes; keys classified by a real ClusterManager's
//     AccessKey, the method CheckAccess uses);
//   - the dispatcher order Catalog.SetPolicy → StreamGate.CancelWhere → exec →
//     port-forward, one snapshot per round, and a policy flip landing between
//     SetPolicy and CancelWhere — the round in flight finishes with the
//     snapshot it installed and the next round applies the new one.
package hub

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"

	"vortilis.com/vorpilot/internal/clusteraccess"
	"vortilis.com/vorpilot/internal/core/session"
	"vortilis.com/vorpilot/internal/enterprise/catalog"
	"vortilis.com/vorpilot/internal/enterprise/oidc"
	"vortilis.com/vorpilot/internal/enterprise/visibility"
	"vortilis.com/vorpilot/internal/kubernetes"
)

// visKubeconfig has exactly two contexts: "prod" and the direct context
// "rc-direct" (an rc-* name that is a kubeconfig context). The server is
// unroutable; nothing here dials it.
const visKubeconfig = `apiVersion: v1
kind: Config
clusters:
- name: c
  cluster:
    server: https://127.0.0.1:1
users:
- name: u
  user:
    token: test
contexts:
- name: prod
  context: {cluster: c, user: u}
- name: rc-direct
  context: {cluster: c, user: u}
current-context: prod
`

// newVisClusterManager is a real ClusterManager over visKubeconfig with the
// agent's remote provider installed (it owns rc-* keys, as in the hub): the
// dispatcher tests classify keys with the very method CheckAccess uses
// (AccessKey), not with a test double that could drift from it.
func newVisClusterManager(t *testing.T) *kubernetes.ClusterManager {
	t.Helper()
	path := filepath.Join(t.TempDir(), "kubeconfig")
	if err := os.WriteFile(path, []byte(visKubeconfig), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KUBECONFIG", path)
	cm, err := kubernetes.NewClusterManager(nil, quietLogger(t))
	if err != nil {
		t.Fatal(err)
	}
	cm.SetRemoteRestConfigProvider(lifecycleTestRemoteProvider{})
	t.Cleanup(func() { _ = cm.Stop() })
	return cm
}

// TestDispatcherKeys_ClassifyLikeCheckAccess: the closure's classification on
// the fixture manager is the one CheckAccess hands to the gate, seen through
// visibility.KeyOf (the table of AccessKey itself lives in internal/kubernetes).
func TestDispatcherKeys_ClassifyLikeCheckAccess(t *testing.T) {
	cm := newVisClusterManager(t)
	var seen []visibility.Key
	cm.SetAccessGate(kubernetes.AccessGateFunc(func(_ context.Context, key clusteraccess.Key) visibility.Outcome {
		seen = append(seen, policyKey(key))
		return visibility.OutcomeVisible
	}))
	keys := clusterKeys{cm}
	for _, id := range []string{"prod", "rc-direct", "rc-3f2b", "absent", "rc-", ""} {
		seen = nil
		_ = cm.CheckAccess(visUserCtx("dev"), id)
		key, member := keys.AccessKey(id)
		switch {
		case member && (len(seen) != 1 || seen[0] != key):
			t.Errorf("%q: the closure classifies %+v, the gate saw %+v", id, key, seen)
		case !member && len(seen) != 0:
			t.Errorf("%q: not a member for the closure, but the gate was asked %+v", id, seen)
		}
	}
	for id, want := range map[string]visibility.Key{
		"rc-direct": {ID: "rc-direct", Provider: visibility.ProviderDirect, AgentShaped: true},
		"rc-3f2b":   {ID: "rc-3f2b", Provider: visibility.ProviderAgent, AgentShaped: true},
		"prod":      {ID: "prod", Provider: visibility.ProviderDirect},
	} {
		if key, member := keys.AccessKey(id); !member || key != want {
			t.Errorf("%q: key %+v (member %v), want %+v", id, key, member, want)
		}
	}
}

// Without the agent's provider (agents off, or a wiring mistake) an rc-* key
// is no member: nothing is classified as agent, and the gate is never asked —
// fail-closed at the not-found path, never a direct default for an agent
// cluster. A kubeconfig context named rc-* stays agent-shaped, as the catalog
// and the admin service see it, so an agent entry left for it is Mismatched
// (the direct default) in the list and at the gate alike.
func TestDispatcherKeys_NoProviderNoAgentKeys(t *testing.T) {
	cm := newVisClusterManager(t)
	cm.SetRemoteRestConfigProvider(nil)
	if key, member := (clusterKeys{cm}).AccessKey("rc-3f2b"); member || key != (visibility.Key{}) {
		t.Fatalf("no provider: rc-3f2b classified %+v (member %v), want no member", key, member)
	}
	want := visibility.Key{ID: "rc-direct", Provider: visibility.ProviderDirect, AgentShaped: true}
	key, member := (clusterKeys{cm}).AccessKey("rc-direct")
	if !member || key != want {
		t.Fatalf("no provider: the kubeconfig context rc-direct = %+v (member %v), want %+v", key, member, want)
	}
	policy := visSnapshot(t, visEntry{id: "rc-direct", provider: visibility.ProviderAgent, mode: visibility.ModeAdminOnly})
	if got := policy.Effective(key); !got.Mismatched || got.Invalid {
		t.Fatalf("agent entry on the direct rc-direct: %+v, want mismatched (not invalid)", got)
	}
	if got := visibility.Decide(visibility.Identity{Groups: []string{"dev"}}, policy, key); got != visibility.OutcomeVisible {
		t.Fatalf("agent entry on the direct rc-direct: %v, want visible (direct default)", got)
	}
}

// policyKey maps the core's neutral key: remote → agent, a kubeconfig context
// → direct, and the agent shape from the ID itself.
func TestPolicyKey_MapsTheNeutralKey(t *testing.T) {
	for _, tc := range []struct {
		in   clusteraccess.Key
		want visibility.Key
	}{
		{clusteraccess.Key{ID: "prod"}, visibility.Key{ID: "prod", Provider: visibility.ProviderDirect}},
		{clusteraccess.Key{ID: "rc-1", Remote: true}, visibility.Key{ID: "rc-1", Provider: visibility.ProviderAgent, AgentShaped: true}},
		{clusteraccess.Key{ID: "rc-1"}, visibility.Key{ID: "rc-1", Provider: visibility.ProviderDirect, AgentShaped: true}},
		{clusteraccess.Key{ID: "rc-"}, visibility.Key{ID: "rc-", Provider: visibility.ProviderDirect}},
	} {
		if got := policyKey(tc.in); got != tc.want {
			t.Errorf("policyKey(%+v) = %+v, want %+v", tc.in, got, tc.want)
		}
	}
}

func TestVisibilityAccessGate_Decisions(t *testing.T) {
	hideProd := visSnapshot(t, visEntry{id: "prod", provider: visibility.ProviderDirect, mode: visibility.ModeGroups, groups: []string{"ops"}})
	source := newFakePolicySource(notLoadedSnapshot(t))
	gate := newVisibilityAccessGate(source, catalog.OIDCIdentity(visOIDCConfig()))
	prod := clusteraccess.Key{ID: "prod"}

	tests := []struct {
		name string
		ctx  context.Context
		want visibility.Outcome
	}{
		{"system path (no OIDC user)", context.Background(), visibility.OutcomeVisible},
		{"admin before the policy loads", visAdminCtx(), visibility.OutcomeVisible},
		{"non-admin before the policy loads", visUserCtx("dev"), visibility.OutcomeNotLoaded},
	}
	for _, tc := range tests {
		if got := gate.Check(tc.ctx, prod); got != tc.want {
			t.Errorf("%s: outcome %d, want %d", tc.name, got, tc.want)
		}
	}

	source.publish(hideProd) // the gate reads the source on every check
	if got := gate.Check(visUserCtx("dev"), prod); got != visibility.OutcomeInvisible {
		t.Errorf("non-admin outside the groups: outcome %d, want invisible", got)
	}
	if got := gate.Check(visUserCtx("dev", "ops"), prod); got != visibility.OutcomeVisible {
		t.Errorf("non-admin in one of the groups: outcome %d, want visible", got)
	}
	if got := gate.Check(visAdminCtx(), prod); got != visibility.OutcomeVisible {
		t.Errorf("admin: outcome %d, want visible", got)
	}
}

func TestHiddenUnder_ClosesOnlyInvisible(t *testing.T) {
	cm := newVisClusterManager(t)
	policy := visSnapshot(t,
		visEntry{id: "prod", provider: visibility.ProviderDirect, mode: visibility.ModeGroups, groups: []string{"ops"}},
		// An agent entry on a key that is a kubeconfig context does not apply
		// (the key is direct there) — the direct default all-authenticated does.
		visEntry{id: "rc-direct", provider: visibility.ProviderAgent, mode: visibility.ModeAdminOnly},
		visEntry{id: "rc-shared", provider: visibility.ProviderAgent, mode: visibility.ModeGroups, groups: []string{"dev"}},
	)
	hidden := hiddenUnder(policy, clusterKeys{cm})
	tests := []struct {
		name    string
		cluster string
		user    string
		groups  []string
		admin   bool
		want    bool
	}{
		{"direct hidden by groups", "prod", "alice", []string{"dev"}, false, true},
		{"direct visible through a group", "prod", "bob", []string{"ops"}, false, false},
		{"admin is never closed", "prod", "root", nil, true, false},
		{"identity-less scope is never closed", "prod", "", nil, false, false},
		{"direct rc-* keeps the direct default", "rc-direct", "alice", []string{"dev"}, false, false},
		{"agent default admin-only", "rc-3f2b", "alice", []string{"dev"}, false, true},
		{"agent visible through a group", "rc-shared", "alice", []string{"dev"}, false, false},
		{"not a member", "absent", "alice", []string{"dev"}, false, false},
	}
	for _, tc := range tests {
		if got := hidden(tc.cluster, tc.user, tc.groups, tc.admin); got != tc.want {
			t.Errorf("%s: hidden = %v, want %v", tc.name, got, tc.want)
		}
	}

	notLoaded := hiddenUnder(notLoadedSnapshot(t), clusterKeys{cm})
	if notLoaded("rc-3f2b", "alice", []string{"dev"}, false) {
		t.Error("a policy that is not loaded must never close anything")
	}
}

// newRecordingDispatcher wires a dispatcher to recording fakes. The open
// stream and sessions belong to alice (group dev) and to root (the admin
// group) on cluster prod; only alice's may ever close.
func newRecordingDispatcher(t *testing.T, source *fakePolicySource) (*visibilityDispatcher, *callLog, *fakeCatalog, *fakeStreams, *fakeSessions) {
	t.Helper()
	log := &callLog{}
	cat := &fakeCatalog{log: log}
	alice := session.Owner{User: "alice@example.com", Groups: []string{"dev"}}
	root := session.Owner{User: "root@example.com", Groups: []string{visTestAdminGroup}}
	streams := &fakeStreams{log: log, open: []oidc.StreamScope{
		{ClusterID: "prod", User: alice.User, Groups: alice.Groups},
		{ClusterID: "prod", User: root.User, Groups: root.Groups, Admin: true},
	}}
	sessions := &fakeSessions{log: log,
		execs:        []session.SessionScope{{ClusterID: "prod", Owner: alice}, {ClusterID: "prod", Owner: root}},
		portForwards: []session.SessionScope{{ClusterID: "prod", Owner: alice}, {ClusterID: "prod", Owner: root}},
	}
	dispatcher := newVisibilityDispatcher(dispatcherParts{
		source: source, catalog: cat, streams: streams, sessions: sessions, keys: clusterKeys{newVisClusterManager(t)},
	}, visOIDCConfig().IsAdminGroups)
	return dispatcher, log, cat, streams, sessions
}

// Without an admin decision nobody is admin: the admin's sessions close too
// (fail-closed), never everybody's stay.
func TestVisibilityDispatcher_NoAdminDecisionClosesEveryHiddenSession(t *testing.T) {
	hideProd := visSnapshot(t, visEntry{id: "prod", provider: visibility.ProviderDirect, mode: visibility.ModeGroups, groups: []string{"ops"}})
	dispatcher, _, _, _, sessions := newRecordingDispatcher(t, newFakePolicySource(hideProd))
	dispatcher.isAdmin = nil
	dispatcher.dispatch(hideProd)
	if len(sessions.closedExecs) != 2 || len(sessions.closedPFs) != 2 {
		t.Fatalf("closed execs=%d pfs=%d, want 2 and 2", len(sessions.closedExecs), len(sessions.closedPFs))
	}
}

var dispatchRound = []string{"CancelWhere", "CloseExecSessionsWhere", "CloseRemotePortForwardsWhere"}

func roundFor(revision string) []string {
	return append([]string{"SetPolicy@" + revision}, dispatchRound...)
}

func TestVisibilityDispatcher_OrderAndClosure(t *testing.T) {
	hideProd := visSnapshot(t, visEntry{id: "prod", provider: visibility.ProviderDirect, mode: visibility.ModeGroups, groups: []string{"ops"}})
	dispatcher, log, cat, streams, sessions := newRecordingDispatcher(t, newFakePolicySource(hideProd))

	dispatcher.dispatch(hideProd)
	if got, want := log.snapshot(), roundFor(hideProd.Revision()); !reflect.DeepEqual(got, want) {
		t.Fatalf("calls = %v, want %v", got, want)
	}
	if cat.last() != hideProd {
		t.Fatal("the catalog did not receive the snapshot")
	}
	if got := streams.closedClusters(); !reflect.DeepEqual(got, []string{"prod/alice@example.com"}) {
		t.Fatalf("closed streams = %v, want only alice's (the admin stream stays)", got)
	}
	assertOnlyAliceClosed(t, sessions)

	dispatcher.dispatch(hideProd) // the same snapshot again: nothing to apply
	if got := len(log.snapshot()); got != 4 {
		t.Fatalf("a repeated snapshot ran another round: %d calls", got)
	}
}

func TestVisibilityDispatcher_WithoutCatalogStillCloses(t *testing.T) {
	hideProd := visSnapshot(t, visEntry{id: "prod", provider: visibility.ProviderDirect, mode: visibility.ModeGroups, groups: []string{"ops"}})
	dispatcher, log, _, streams, _ := newRecordingDispatcher(t, newFakePolicySource(hideProd))
	dispatcher.catalog = nil // scout-pf

	dispatcher.dispatch(hideProd)
	if got := log.snapshot(); !reflect.DeepEqual(got, dispatchRound) {
		t.Fatalf("calls = %v, want %v", got, dispatchRound)
	}
	if len(streams.closedClusters()) != 1 {
		t.Fatalf("closed streams = %v", streams.closedClusters())
	}
}

// runDispatcher runs d until the returned stop is called.
func runDispatcher(d *visibilityDispatcher, source *fakePolicySource) (stop func()) {
	signal, _ := source.Subscribe()
	ctx, cancel := context.WithCancel(context.Background())
	var done sync.WaitGroup
	done.Add(1)
	go func() {
		defer done.Done()
		d.run(ctx, signal)
	}()
	return func() {
		cancel()
		done.Wait()
	}
}

// TestVisibilityDispatcher_PolicyFlipBetweenSetPolicyAndCancelWhere:
// S2 (hides prod from dev) is published while round S1 sits between
// Catalog.SetPolicy and StreamGate.CancelWhere — once from inside SetPolicy,
// once from inside the first CancelWhere. Round S1 must finish with S1 (the
// snapshot the catalog has: alice's stream is visible under S1 and survives
// it), and the flip's signal must bring round S2 in the same order, which
// installs S2 in the catalog and closes alice's stream, exec and PF.
func TestVisibilityDispatcher_PolicyFlipBetweenSetPolicyAndCancelWhere(t *testing.T) {
	for _, flipIn := range []string{"SetPolicy", "CancelWhere"} {
		t.Run("flip inside "+flipIn, func(t *testing.T) {
			showProd := visSnapshot(t)
			hideProd := visSnapshot(t, visEntry{id: "prod", provider: visibility.ProviderDirect, mode: visibility.ModeGroups, groups: []string{"ops"}})
			source := newFakePolicySource(showProd)
			dispatcher, log, cat, streams, sessions := newRecordingDispatcher(t, source)
			var closedInRoundOne []string
			flip := func(call int) {
				if call == 1 {
					source.publish(hideProd)
				}
			}
			if flipIn == "SetPolicy" {
				cat.onSet = flip
			}
			streams.onCancel = func(call int) {
				if call == 1 {
					closedInRoundOne = streams.closedClusters()
				}
				if flipIn == "CancelWhere" {
					flip(call)
				}
			}

			stop := runDispatcher(dispatcher, source)
			defer stop()
			want := append(roundFor(showProd.Revision()), roundFor(hideProd.Revision())...)
			waitUntil(t, "both rounds ran", func() bool { return len(log.snapshot()) >= len(want) })
			stop()

			if got := log.snapshot(); !reflect.DeepEqual(got, want) {
				t.Fatalf("calls = %v, want %v", got, want)
			}
			if len(closedInRoundOne) != 0 {
				t.Fatalf("round S1 closed %v: it must decide with S1, not the snapshot published during it", closedInRoundOne)
			}
			if cat.last() != hideProd {
				t.Fatal("the catalog must end on the newest snapshot")
			}
			if got := streams.closedClusters(); !reflect.DeepEqual(got, []string{"prod/alice@example.com"}) {
				t.Fatalf("closed streams = %v, want alice's after round S2", got)
			}
			assertOnlyAliceClosed(t, sessions)
		})
	}
}

// assertOnlyAliceClosed: alice's exec session and port-forward were closed,
// the admin root's were not.
func assertOnlyAliceClosed(t *testing.T, sessions *fakeSessions) {
	t.Helper()
	owners := func(scopes []session.SessionScope) []string {
		users := make([]string, 0, len(scopes))
		for _, scope := range scopes {
			users = append(users, scope.Owner.User)
		}
		return users
	}
	want := []string{"alice@example.com"}
	if got := owners(sessions.closedExecs); !reflect.DeepEqual(got, want) {
		t.Fatalf("closed exec sessions of %v, want only alice's (the admin's stay)", got)
	}
	if got := owners(sessions.closedPFs); !reflect.DeepEqual(got, want) {
		t.Fatalf("closed port-forwards of %v, want only alice's (the admin's stay)", got)
	}
}

func TestVisibilityDispatcher_NotLoadedClosesNothing(t *testing.T) {
	source := newFakePolicySource(notLoadedSnapshot(t))
	dispatcher, log, cat, streams, sessions := newRecordingDispatcher(t, source)
	dispatcher.dispatch(source.Snapshot())
	if got := log.snapshot(); len(got) != 4 {
		t.Fatalf("calls = %v, want one full round (the catalog learns 'not loaded')", got)
	}
	if cat.last() == nil || cat.last().Loaded() {
		t.Fatal("the catalog must receive the not-loaded snapshot")
	}
	if len(streams.closedClusters())+len(sessions.closedExecs)+len(sessions.closedPFs) != 0 {
		t.Fatal("'not loaded' must never close streams or sessions")
	}
}

// Narrowing the hub-wide default closes what is open on a cluster without an
// entry of its own, as a change of the cluster's entry does.
func TestVisibilityDispatcher_ANarrowerDefaultClosesOpenSessions(t *testing.T) {
	opsOnly := visibility.ParseSnapshot("9000001", []byte(`{"schemaVersion":1,"default":{"mode":"groups","groups":["ops"]},"clusters":{}}`))
	dispatcher, _, _, streams, sessions := newRecordingDispatcher(t, newFakePolicySource(opsOnly))
	dispatcher.dispatch(opsOnly)
	if got := streams.closedClusters(); !reflect.DeepEqual(got, []string{"prod/alice@example.com"}) {
		t.Fatalf("closed streams = %v, want only alice's", got)
	}
	assertOnlyAliceClosed(t, sessions)

	devToo := visibility.ParseSnapshot("9000002", []byte(`{"schemaVersion":1,"default":{"mode":"groups","groups":["ops","dev"]},"clusters":{}}`))
	dispatcher, _, _, streams, _ = newRecordingDispatcher(t, newFakePolicySource(devToo))
	dispatcher.dispatch(devToo)
	if got := streams.closedClusters(); len(got) != 0 {
		t.Fatalf("closed streams = %v, want none", got)
	}
}
