// usergroups_test.go covers the hub's UserGroups wiring:
// the source is built where the OIDC guard runs — a licensed standalone main
// Scout and scout-pf with an in-cluster client — whatever kubectl access says,
// and nowhere else, and Prepare gives it to the guard; the guard's source
// gives the object's groups and, for a user without one, follows the policy's
// sign-in section (fail closed when it is invalid, "starting" before it
// loads); the runtime waits for the first full list before Start returns and
// stops cleanly. The streams side is usergroups_streams_test.go.
package hub

import (
	"context"
	"errors"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"

	"vortilis.com/vorpilot/internal/app"
	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/enterprise/oidc"
	"vortilis.com/vorpilot/internal/enterprise/oidcconfig"
	"vortilis.com/vorpilot/internal/enterprise/pfconfig"
	"vortilis.com/vorpilot/internal/enterprise/usergroups"
	"vortilis.com/vorpilot/internal/enterprise/usergroupsconfig"
	"vortilis.com/vorpilot/internal/enterprise/visibility"
)

func TestUserGroupsApplies_WhereTheGuardRunsInACluster(t *testing.T) {
	on := usergroupsconfig.Config{Enabled: true}
	guard := oidcconfig.ForAdminGroups("admins")
	deps := func(cfg *config.Config, inCluster bool) hubPrepareDeps {
		d := hubPrepareDeps{PrepareDeps: app.PrepareDeps{Config: cfg}}
		if inCluster {
			d.InClusterConfig = &rest.Config{Host: "https://kubernetes.default"}
		}
		return d
	}
	licensed := &config.Config{LicensingRequired: true}
	cases := map[string]struct {
		deps     hubPrepareDeps
		settings usergroupsconfig.Config
		guard    *oidcconfig.Config
		want     bool
	}{
		"main Scout":        {deps(licensed, true), on, guard, true},
		"scout-pf":          {deps(&config.Config{LicensingRequired: true, ProcessRole: pfconfig.Role}, true), on, guard, true},
		"turned off":        {deps(licensed, true), usergroupsconfig.Config{}, guard, false},
		"no guard":          {deps(licensed, true), on, nil, false},
		"outside a cluster": {deps(licensed, false), on, guard, false},
		"unlicensed":        {deps(&config.Config{}, true), on, guard, false},
		"embedded":          {deps(&config.Config{LicensingRequired: true, Embedded: true}, true), on, guard, false},
		"another role":      {deps(&config.Config{LicensingRequired: true, ProcessRole: "kube-proxy"}, true), on, guard, false},
	}
	for name, tc := range cases {
		if got := userGroupsApplies(tc.deps, tc.settings, tc.guard); got != tc.want {
			t.Errorf("%s: applies %t, want %t", name, got, tc.want)
		}
	}
}

// Prepare gives the guard the UserGroups source and the sign-in policy where
// UserGroups are on, and nothing otherwise: the guard then keeps the token's
// groups.
func TestPrepare_TheGuardAsksTheUserGroupsWhereTheyAreOn(t *testing.T) {
	deps := func() hubPrepareDeps {
		d := prepareDeps(t, enrollmentConfig(), visOIDCConfig(), fake.NewClientset())
		d.InClusterConfig = &rest.Config{Host: "https://kubernetes.default"}
		return d
	}
	off, err := prepare(deps())
	if err != nil || off == nil || off.(*instance).auth.groups != nil || off.(*instance).userGroupsSource != nil {
		t.Fatalf("UserGroups off: %v, %v; want no groups source", off, err)
	}
	t.Cleanup(off.Release)
	t.Setenv("SCOUT_USER_GROUPS_ENABLED", "true")
	on, err := prepare(deps())
	if err != nil || on == nil {
		t.Fatalf("UserGroups on: %v, %v", on, err)
	}
	t.Cleanup(on.Release)
	in := on.(*instance)
	groups, ok := in.auth.groups.(signInGroups)
	if !ok || groups.source == nil || groups.source != in.userGroupsSource || groups.policy != in.store || in.store == nil {
		t.Fatalf("the guard's groups source = %#v, want the UserGroups and the policy", in.auth.groups)
	}
}

// runPolicyStore runs a policy Store over a Secret with document (nil: no
// Secret) until the test ends; loaded waits for the first read.
func runPolicyStore(t *testing.T, document []byte, loaded bool) *visibility.Store {
	t.Helper()
	clientset := fake.NewClientset()
	if document != nil {
		clientset = fake.NewClientset(&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: visibility.SecretName, Namespace: visTestNamespace, ResourceVersion: "1"},
			Data:       map[string][]byte{visibility.DataKey: document},
		})
	}
	store, err := visibility.NewStore(clientset, visTestNamespace, visStoreOptions())
	if err != nil {
		t.Fatal(err)
	}
	if !loaded {
		return store
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go store.Run(ctx)
	waitUntil(t, "the policy loads", func() bool { return store.Snapshot().Loaded() })
	return store
}

func TestSignInGroups_TheObjectOrTheSignInPolicy(t *testing.T) {
	client := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{usergroups.GVR: "UserGroupsList"})
	object := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": usergroups.APIGroup + "/" + usergroups.Version, "kind": "UserGroups",
		"metadata": map[string]any{"name": usergroups.Name("alice@example.com"), "namespace": visTestNamespace},
		"spec":     map[string]any{"user": "alice@example.com", "groups": []any{"sre"}},
	}}
	if _, err := client.Resource(usergroups.GVR).Namespace(visTestNamespace).Create(context.Background(), object, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	source, err := usergroups.NewSource(client, visTestNamespace)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go source.Run(ctx)
	if !source.WaitForSync(ctx, 5*time.Second) {
		t.Fatal("no sync")
	}
	required := []byte(`{"schemaVersion":1,"clusters":{},"signIn":{"default":"object-required","users":{"breakglass@example.com":"any"}}}`)
	cases := map[string]struct {
		groups  signInGroups
		user    string
		found   bool
		wantErr error
	}{
		"the object's groups":         {signInGroups{source, runPolicyStore(t, required, true)}, "alice@example.com", true, nil},
		"anyone without a policy":     {signInGroups{source, nil}, "bob@example.com", false, nil},
		"anyone by default":           {signInGroups{source, runPolicyStore(t, nil, true)}, "bob@example.com", false, nil},
		"an object is required":       {signInGroups{source, runPolicyStore(t, required, true)}, "bob@example.com", false, oidc.ErrUserGroupsRequired},
		"an entry lets one user in":   {signInGroups{source, runPolicyStore(t, required, true)}, "breakglass@example.com", false, nil},
		"an invalid section refuses":  {signInGroups{source, runPolicyStore(t, []byte(`{"schemaVersion":1,"clusters":{},"signIn":{"bogus":1}}`), true)}, "bob@example.com", false, oidc.ErrUserGroupsRequired},
		"a policy not loaded is wait": {signInGroups{source, runPolicyStore(t, required, false)}, "bob@example.com", false, errSignInNotLoaded},
	}
	for name, tc := range cases {
		groups, found, err := tc.groups.GroupsOf(tc.user)
		if found != tc.found || !errors.Is(err, tc.wantErr) || (tc.wantErr == nil && err != nil) {
			t.Errorf("%s: %v %t %v", name, groups, found, err)
		}
	}
}

// Without kubectl access the leader writes the objects' status: writeStatus
// registers the writer, which Start hands to leader election.
func TestUserGroupsRuntime_WritesTheStatusOnTheLeader(t *testing.T) {
	source, _ := runUserGroupsSource(t)
	r := newUserGroupsRuntime(signInGroups{source: source}, 5*time.Second, oidc.NewStreamGate(), nil, nil)
	leader := &recordingRunner{}
	settings := usergroupsconfig.Default()
	if err := r.writeStatus(&rest.Config{Host: "https://kubernetes.default"}, *settings, leader); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r.Start(ctx)
	defer r.Stop()
	if len(leader.names) != 1 || leader.names[0] != "user-groups-status" {
		t.Fatalf("leader consumers = %v, want the status writer", leader.names)
	}
	var none *userGroupsRuntime
	if err := none.writeStatus(nil, *settings, leader); err != nil {
		t.Fatalf("no runtime: %v", err)
	}
}

func TestUserGroupsRuntime_StartWaitsForTheFirstList(t *testing.T) {
	client := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{usergroups.GVR: "UserGroupsList"})
	source, err := usergroups.NewSource(client, "vorp-system")
	if err != nil {
		t.Fatal(err)
	}
	if newUserGroupsRuntime(signInGroups{}, time.Second, oidc.NewStreamGate(), nil, nil) != nil {
		t.Fatal("a runtime without a source")
	}
	r := newUserGroupsRuntime(signInGroups{source: source}, 5*time.Second, oidc.NewStreamGate(), nil, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	r.Start(ctx)
	if !source.HasSynced() {
		t.Fatal("Start returned before the first full list")
	}
	r.Start(ctx) // idempotent
	r.Stop()
	r.Stop()
}
