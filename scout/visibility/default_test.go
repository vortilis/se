// default_test.go covers the hub-wide default: what it
// decides for both providers, that a field nobody can read closes instead of
// falling back to the built-in defaults, and the one write of the visibility
// and kubectl defaults that leaves the rest of the document alone.
package visibility

import (
	"context"
	"errors"
	"strings"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	k8sruntime "k8s.io/apimachinery/pkg/runtime"
	k8stesting "k8s.io/client-go/testing"
)

// defaultDoc is a document with a raw default field and entries.
func defaultDoc(raw, entries string) string {
	return `{"schemaVersion":1,"default":` + raw + `,"clusters":{` + entries + `}}`
}

const devDefault = `{"mode":"groups","groups":["dev"]}`

var qa = Identity{Groups: []string{"qa"}}

func TestDefault_DecidesForClustersWithoutAnEntry(t *testing.T) {
	newAgent := Key{ID: "rc-new", Provider: ProviderAgent, AgentShaped: true}
	for name, tc := range map[string]struct {
		doc      string
		identity Identity
		key      Key
		want     Outcome
	}{
		"agent opens to the group":            {defaultDoc(devDefault, ""), user, newAgent, OutcomeVisible},
		"agent stays closed to others":        {defaultDoc(devDefault, ""), qa, newAgent, OutcomeInvisible},
		"direct opens to the group":           {defaultDoc(devDefault, ""), user, directProd, OutcomeVisible},
		"direct closes to others":             {defaultDoc(devDefault, ""), qa, directProd, OutcomeInvisible},
		"everyone":                            {defaultDoc(`{"mode":"all-authenticated"}`, ""), groupless, newAgent, OutcomeVisible},
		"admins only closes direct":           {defaultDoc(`{"mode":"admin-only"}`, ""), user, directProd, OutcomeInvisible},
		"admin sees everything":               {defaultDoc(`{"mode":"admin-only"}`, ""), admin, directProd, OutcomeVisible},
		"an own entry wins, narrower":         {defaultDoc(devDefault, `"rc-1":{"provider":"agent","mode":"admin-only"}`), user, agentRC1, OutcomeInvisible},
		"an own entry wins, wider":            {defaultDoc(devDefault, `"prod":{"provider":"direct","mode":"all-authenticated"}`), qa, directProd, OutcomeVisible},
		"an invalid entry stays closed":       {defaultDoc(`{"mode":"all-authenticated"}`, `"prod":{"mode":"x"}`), user, directProd, OutcomeInvisible},
		"the other provider's entry: default": {defaultDoc(devDefault, `"rc-1":{"provider":"direct","mode":"admin-only"}`), user, agentRC1, OutcomeVisible},
		"unknown provider stays closed":       {defaultDoc(`{"mode":"all-authenticated"}`, ""), user, Key{ID: "prod", Provider: "other"}, OutcomeInvisible},
	} {
		if got := Decide(tc.identity, snapshotOf(tc.doc), tc.key); got != tc.want {
			t.Errorf("%s: Decide = %v, want %v", name, got, tc.want)
		}
	}
}

func TestDefault_UnreadableFieldClosesAndIsNotAnInvalidEntry(t *testing.T) {
	for name, raw := range map[string]string{
		"null":                   `null`,
		"string":                 `"all-authenticated"`,
		"empty object":           `{}`,
		"unknown mode":           `{"mode":"public"}`,
		"kubectl's off":          `{"mode":"off"}`,
		"groups without a group": `{"mode":"groups"}`,
		"groups with other mode": `{"mode":"all-authenticated","groups":["dev"]}`,
		"unknown member":         `{"mode":"all-authenticated","except":["qa"]}`,
		"per provider":           `{"direct":{"mode":"admin-only"}}`,
	} {
		snapshot := snapshotOf(defaultDoc(raw, `"rc-1":{"provider":"agent","mode":"all-authenticated"}`))
		if _, err := snapshot.Default(); !errors.Is(err, ErrInvalidPolicy) {
			t.Errorf("%s: Default err = %v", name, err)
		}
		if Decide(user, snapshot, directProd).Visible() {
			t.Errorf("%s: a direct cluster opened", name)
		}
		if got := snapshot.Effective(directProd); got.Invalid || got.Explicit {
			t.Errorf("%s: the row is flagged: %+v", name, got)
		}
		if !Decide(user, snapshot, agentRC1).Visible() {
			t.Errorf("%s: a cluster with its own entry closed", name)
		}
	}
}

func TestDefaultFor_UnknownStatesAreAdminOnly(t *testing.T) {
	for name, snapshot := range map[string]*Snapshot{
		"nil": nil, "not loaded": notLoadedSnapshot, "unreadable": snapshotOf(`{`),
	} {
		if got := snapshot.DefaultFor(ProviderDirect); got.Mode != ModeAdminOnly {
			t.Errorf("%s: %+v", name, got)
		}
		if snapshot.DefaultShows(user, ProviderDirect) || !snapshot.DefaultShows(admin, ProviderDirect) {
			t.Errorf("%s: DefaultShows", name)
		}
	}
	open := snapshotOf(defaultDoc(`{"mode":"all-authenticated"}`, ""))
	if got := open.DefaultFor("other"); got.Mode != ModeAdminOnly {
		t.Errorf("unknown provider under an open default: %+v", got)
	}
	if !emptySnapshot().DefaultShows(groupless, ProviderDirect) || emptySnapshot().DefaultShows(user, ProviderAgent) {
		t.Error("the built-in defaults")
	}
}

// The kubectl rule follows visibility: a default that opens clusters opens
// kubectl where the rule lets everyone who sees them in, and closing it closes
// kubectl.
func TestDefault_KubectlNeedsBoth(t *testing.T) {
	doc := func(visible, kubectl string) *Snapshot {
		return snapshotOf(`{"schemaVersion":1,"default":` + visible + `,"clusters":{},"kubectl":{"defaults":{"agent":` + kubectl +
			`,"direct":` + kubectl + `},"clusters":{},"leaseHours":12,"idleDays":30,"maxLifetimeDays":0}}`)
	}
	everyone, adminOnly := `{"mode":"all-authenticated"}`, `{"mode":"admin-only"}`
	if !KubectlDecide(user, doc(devDefault, everyone), agentRC1).Visible() {
		t.Error("seen and allowed, refused")
	}
	if KubectlDecide(qa, doc(devDefault, everyone), agentRC1).Visible() || KubectlDecide(user, doc(devDefault, adminOnly), agentRC1).Visible() ||
		KubectlDecide(user, doc(`null`, everyone), directProd).Visible() {
		t.Error("kubectl without both halves")
	}
}

func TestSetDefault_OneWriteForBothAndTheRestStays(t *testing.T) {
	entry := `{ "provider" : "direct", "mode" : "admin-only" }`
	doc := `{"schemaVersion":1,"meta":{"note" : "kept"},"clusters":{"prod":` + entry + `},"kubectl":` + kubectlSection + `}`
	api := newFakeAPI(t, policySecretObject("100", doc))
	store := newTestStore(t, api)
	ctx := context.Background()
	dev := Policy{Mode: ModeGroups, Groups: []string{"dev"}}
	off := KubectlRule{Off: true}

	if _, err := store.SetDefault(ctx, DefaultChange{Policy: &dev, Kubectl: &off}, "99"); !errors.Is(err, ErrRevisionMismatch) {
		t.Fatalf("stale revision: %v", err)
	}
	if api.updates.Load() != 0 {
		t.Fatal("a stale revision wrote")
	}
	revision, err := store.SetDefault(ctx, DefaultChange{Policy: &dev, Kubectl: &off}, "100")
	if err != nil {
		t.Fatal(err)
	}
	if api.updates.Load() != 1 {
		t.Fatalf("%d writes for one change", api.updates.Load())
	}
	stored := string(api.stored(t).Data[DataKey])
	if !strings.Contains(stored, `"default":`+devDefault) || !strings.Contains(stored, `"meta":{"note" : "kept"}`) || storedRaw(t, api)["prod"] != entry {
		t.Fatalf("stored = %s", stored)
	}
	settings, err := store.Snapshot().Kubectl()
	if err != nil {
		t.Fatal(err)
	}
	before, _ := decodeKubectl([]byte(kubectlSection))
	if !settings.Defaults[ProviderDirect].Off || !settings.Defaults[ProviderAgent].Off ||
		settings.LeaseHours != before.LeaseHours || len(settings.Clusters) != len(before.Clusters) {
		t.Fatalf("kubectl section = %+v", settings)
	}

	// The same again writes nothing; without a kubectl rule the section stays.
	if again, err := store.SetDefault(ctx, DefaultChange{Policy: &dev, Kubectl: &off}, revision); err != nil || again != revision {
		t.Fatalf("identical change: %q %v", again, err)
	}
	section := string(mustDoc(t, api).extra[fieldKubectl])
	reset, err := store.SetDefault(ctx, DefaultChange{}, revision)
	if err != nil {
		t.Fatal(err)
	}
	after := mustDoc(t, api)
	if _, kept := after.extra[fieldDefault]; kept || string(after.extra[fieldKubectl]) != section {
		t.Fatalf("after the reset: %s", api.stored(t).Data[DataKey])
	}
	if again, err := store.SetDefault(ctx, DefaultChange{}, reset); err != nil || again != reset {
		t.Fatalf("reset of nothing: %q %v", again, err)
	}
}

func mustDoc(t *testing.T, api *fakeAPI) *document {
	t.Helper()
	doc, err := decodeDocument(api.stored(t).Data[DataKey])
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

func TestSetDefault_CreatesTheSecretWithoutAKubectlSectionItDoesNotNeed(t *testing.T) {
	api := newFakeAPI(t)
	store := newTestStore(t, api)
	everyone, adminOnly := Policy{Mode: ModeAllAuthenticated}, KubectlRule{Policy: AdminOnly()}
	if _, err := store.SetDefault(context.Background(), DefaultChange{Policy: &everyone, Kubectl: &adminOnly}, ""); err != nil {
		t.Fatal(err)
	}
	if got := string(api.stored(t).Data[DataKey]); got != `{"schemaVersion":1,"clusters":{},"default":{"mode":"all-authenticated"}}` {
		t.Fatalf("stored = %s", got)
	}
}

func TestSetDefault_RefusalsWriteNothing(t *testing.T) {
	everyone, off := Policy{Mode: ModeAllAuthenticated}, KubectlRule{Off: true}
	for name, tc := range map[string]struct {
		doc    string
		change DefaultChange
		want   error
	}{
		"invalid policy":              {docWith(""), DefaultChange{Policy: &Policy{Mode: ModeGroups}}, ErrInvalidPolicy},
		"invalid kubectl rule":        {docWith(""), DefaultChange{Policy: &everyone, Kubectl: &KubectlRule{}}, ErrInvalidKubectlPolicy},
		"unreadable kubectl section":  {kubectlDoc(`{"bogus":true}`), DefaultChange{Policy: &everyone, Kubectl: &off}, ErrKubectlUnreadable},
		"unreadable document":         {`{"schemaVersion":2}`, DefaultChange{Policy: &everyone}, ErrDocumentUnreadable},
		"document of another version": {`{"schemaVersion":2}`, DefaultChange{}, ErrDocumentUnreadable},
	} {
		api := newFakeAPI(t, policySecretObject("100", tc.doc))
		if _, err := newTestStore(t, api).SetDefault(context.Background(), tc.change, "100"); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
		if api.updates.Load() != 0 {
			t.Errorf("%s wrote", name)
		}
	}
	// The visibility half alone does not need the kubectl section.
	api := newFakeAPI(t, policySecretObject("100", kubectlDoc(`{"bogus":true}`)))
	if _, err := newTestStore(t, api).SetDefault(context.Background(), DefaultChange{Policy: &everyone}, "100"); err != nil {
		t.Errorf("visibility alone: %v", err)
	}
	if !strings.Contains(string(api.stored(t).Data[DataKey]), `"kubectl":{"bogus":true}`) {
		t.Error("the unreadable section was rewritten")
	}
}

func TestSetDefault_ALostRaceIsAMismatchWithoutRetry(t *testing.T) {
	api := newFakeAPI(t, policySecretObject("100", docWith("")))
	attempts := 0
	api.cs.PrependReactor("update", "secrets", func(k8stesting.Action) (bool, k8sruntime.Object, error) {
		attempts++
		return true, nil, apierrors.NewConflict(secretsGVR.GroupResource(), SecretName, errors.New("modified"))
	})
	everyone := Policy{Mode: ModeAllAuthenticated}
	if _, err := newTestStore(t, api).SetDefault(context.Background(), DefaultChange{Policy: &everyone}, "100"); !errors.Is(err, ErrRevisionMismatch) || attempts != 1 {
		t.Fatalf("err = %v after %d attempts", err, attempts)
	}
}

// Two different stored defaults become the one asked for, whichever of them
// already says the same; groups are compared, not only the mode.
func TestSetDefault_MakesOneKubectlDefaultOfTwo(t *testing.T) {
	groups := func(names ...string) KubectlRule {
		return KubectlRule{Policy: Policy{Mode: ModeGroups, Groups: names}}
	}
	for name, tc := range map[string]struct{ direct, agent KubectlRule }{
		"direct says it already": {groups("ops"), KubectlRule{Off: true}},
		"agent says it already":  {KubectlRule{Off: true}, groups("ops")},
		"another group":          {groups("ops"), groups("dev")},
		"one group more":         {groups("ops", "dev"), groups("ops")},
	} {
		settings := DefaultKubectlSettings()
		settings.Defaults = map[Provider]KubectlRule{ProviderDirect: tc.direct, ProviderAgent: tc.agent}
		raw, err := encodeKubectl(settings)
		if err != nil {
			t.Fatal(err)
		}
		api := newFakeAPI(t, policySecretObject("100", kubectlDoc(string(raw))))
		store := newTestStore(t, api)
		want := groups("ops")
		if _, err := store.SetDefault(context.Background(), DefaultChange{Kubectl: &want}, "100"); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		stored, err := store.Snapshot().Kubectl()
		if err != nil || !stored.Defaults[ProviderDirect].equal(want) || !stored.Defaults[ProviderAgent].equal(want) {
			t.Errorf("%s: %+v, %v", name, stored.Defaults, err)
		}
	}
}

// An id nobody has now can leave a kubectl rule that would apply to another
// cluster of that name: Forget takes it along, Reset does not.
func TestForget_RemovesTheKubectlRuleWithTheEntry(t *testing.T) {
	doc := strings.Replace(kubectlDoc(kubectlSection), `"clusters":{}`, `"clusters":{"prod":{"provider":"direct","mode":"admin-only"}}`, 1)
	for name, tc := range map[string]struct {
		change Change
		kept   bool
	}{"Reset": {Reset(), true}, "Forget": {Forget(), false}} {
		api := newFakeAPI(t, policySecretObject("100", doc))
		store := newTestStore(t, api)
		if _, err := store.Set(context.Background(), "prod", tc.change, "100"); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		settings, err := store.Snapshot().Kubectl()
		if err != nil {
			t.Fatal(err)
		}
		if _, kept := settings.Clusters["prod"]; kept != tc.kept {
			t.Errorf("%s: kubectl rule kept = %v", name, kept)
		}
		if _, other := settings.Clusters["rc-1"]; !other {
			t.Errorf("%s removed a neighbor's rule", name)
		}
		if _, entry := store.Snapshot().Lookup("prod"); entry {
			t.Errorf("%s kept the entry", name)
		}
	}
}

func TestSetDefault_RepairsAnUnreadableDefault(t *testing.T) {
	everyone := Policy{Mode: ModeAllAuthenticated}
	for name, change := range map[string]DefaultChange{"set": {Policy: &everyone}, "reset": {}} {
		api := newFakeAPI(t, policySecretObject("100", defaultDoc(`null`, "")))
		store := newTestStore(t, api)
		if _, err := store.SetDefault(context.Background(), change, "100"); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := store.Snapshot().Default(); err != nil {
			t.Errorf("%s: still unreadable: %v", name, err)
		}
	}
}

// Every other writer keeps the field byte for byte, one it cannot read too: a
// replica of an older build does the same through the document codec.
func TestDefault_OtherWritesKeepItByteForByte(t *testing.T) {
	ctx := context.Background()
	for _, raw := range []string{`{ "mode" : "groups", "groups" : [ "dev" ] }`, `{"mode":"future", "x" : 1}`, `null`} {
		for name, write := range map[string]func(*Store) error{
			"SetMany": func(s *Store) error {
				_, err := s.Set(ctx, "prod", Assign(directGroupsDev, false), "100")
				return err
			},
			"DeleteIf": func(s *Store) error { _, err := s.DeleteIf(ctx, "rc-1", ProviderAgent); return err },
			"SetKubectl": func(s *Store) error {
				_, err := s.SetKubectl(ctx, DefaultKubectlSettings(), "100")
				return err
			},
			"SetSignIn": func(s *Store) error {
				_, err := s.SetSignIn(ctx, SignInPolicy{Default: SignInObjectRequired}, "100")
				return err
			},
		} {
			api := newFakeAPI(t, policySecretObject("100", defaultDoc(raw, `"rc-1":{"provider":"agent","mode":"admin-only"}`)))
			if err := write(newTestStore(t, api)); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if api.updates.Load() != 1 || !strings.Contains(string(api.stored(t).Data[DataKey]), `"default":`+raw) {
				t.Errorf("%s changed the default: %s", name, api.stored(t).Data[DataKey])
			}
		}
	}
}
