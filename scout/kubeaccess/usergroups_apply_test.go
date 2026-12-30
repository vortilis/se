// usergroups_apply_test.go verifies the leader's applier of
// UserGroups objects on a fake dynamic client and a running store: an
// object applies its groups and renews the lease, a user without tokens
// waits and gets them with the first token, the same generation never
// renews twice (a leader change replays every object), disabled ends the
// lease and its removal brings one back, a removed object releases the grant
// but keeps its groups — and ends the lease where the sign-in policy requires
// an object (one that cannot be read ends none), an invalid object leaves the
// grant as it is, a misnamed one is refused, a grant CRD that prunes the marks
// stops the applier instead of renewing without end, and with the feature off
// the marks are dropped.
package kubeaccess

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	k8stesting "k8s.io/client-go/testing"
	"k8s.io/client-go/util/workqueue"

	"vortilis.com/vorpilot/internal/enterprise/groupshash"
	"vortilis.com/vorpilot/internal/enterprise/usergroups"
)

type applierHarness struct {
	client  *dynamicfake.FakeDynamicClient
	writer  *Writer
	store   *Store
	source  *usergroups.Source
	policy  *fakePolicy
	applier *UserGroupsApplier
	clock   atomic.Int64
	ctx     context.Context
}

// newApplierHarness runs a store and, when enabled, a UserGroups source over
// client; the applier runs only when run is set, otherwise the tests
// reconcile by hand.
func newApplierHarness(t *testing.T, client *dynamicfake.FakeDynamicClient, enabled, run bool) *applierHarness {
	t.Helper()
	h := &applierHarness{client: client, writer: newTestWriter(t, client, 10)}
	h.clock.Store(now.UnixNano())
	store, err := NewStore(client, StoreOptions{Namespace: testNamespace, MissLookupQPS: 50})
	if err != nil {
		t.Fatal(err)
	}
	h.store = store
	if enabled {
		if h.source, err = usergroups.NewSource(client, testNamespace); err != nil {
			t.Fatal(err)
		}
	}
	h.policy = &fakePolicy{}
	h.policy.set(allKubectl)
	if h.applier, err = NewUserGroupsApplier(store, h.source, h.writer, h.policy, time.Hour, 5*time.Second, nil); err != nil {
		t.Fatal(err)
	}
	h.applier.settle = 0 // TestApplier_ANewLeaderRenewsOnceItKnowsTheSeats has it
	h.applier.now = func() time.Time { return time.Unix(0, h.clock.Load()).UTC() }
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	h.ctx = ctx
	go store.Run(ctx)
	go h.source.Run(ctx)
	waitUntil(t, "caches sync", func() bool { return store.HasSynced() && h.source.HasSynced() })
	if run {
		go h.applier.Run(ctx)
	}
	return h
}

func (h *applierHarness) at(instant time.Time) { h.clock.Store(instant.UnixNano()) }

func (h *applierHarness) create(t *testing.T, obj *unstructured.Unstructured) {
	t.Helper()
	if _, err := h.client.Resource(usergroups.GVR).Namespace(testNamespace).Create(context.Background(), obj, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "the object in the cache", func() bool { return h.source.Object(obj.GetName()) != nil })
}

// patchSpec changes an object's spec with the generation bump the API server
// makes, and waits for the cache.
func (h *applierHarness) patchSpec(t *testing.T, user string, generation int64, spec map[string]any) {
	t.Helper()
	data, err := json.Marshal(map[string]any{"metadata": map[string]any{"generation": generation}, "spec": spec})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.client.Resource(usergroups.GVR).Namespace(testNamespace).Patch(context.Background(), usergroups.Name(user), types.MergePatchType, data, metav1.PatchOptions{}); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "the new generation in the cache", func() bool {
		obj := h.source.Object(usergroups.Name(user))
		return obj != nil && obj.GetGeneration() == generation
	})
}

// issue gives user a token (and so a grant) and waits for the cache.
func (h *applierHarness) issue(t *testing.T, identity Identity) {
	t.Helper()
	if _, _, err := h.writer.Issue(context.Background(), identity, "", settingsWith(nil)); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "the grant in the cache", func() bool { return h.store.cachedGrant(identity.User) != nil })
}

// reconcile runs one pass for user, over what the cache holds now.
func (h *applierHarness) reconcile(t *testing.T, user string) {
	t.Helper()
	if err := h.applier.reconcileUser(context.Background(), user); err != nil {
		t.Fatal(err)
	}
}

// grantSynced waits until the cached grant satisfies cond.
func (h *applierHarness) grantSynced(t *testing.T, user, what string, cond func(*Grant) bool) {
	t.Helper()
	waitUntil(t, what, func() bool {
		grant := h.store.cachedGrant(user)
		return grant != nil && cond(grant)
	})
}

func statusState(t *testing.T, client *dynamicfake.FakeDynamicClient, name string) (string, string, int64) {
	t.Helper()
	obj, err := client.Resource(usergroups.GVR).Namespace(testNamespace).Get(context.Background(), name, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	state, _, _ := unstructured.NestedString(obj.Object, "status", "state")
	message, _, _ := unstructured.NestedString(obj.Object, "status", "message")
	observed, _, _ := unstructured.NestedInt64(obj.Object, "status", "observedGeneration")
	return state, message, observed
}

func TestUserGroupsApplier_WaitsForATokenThenAppliesAndRenews(t *testing.T) {
	client := newFakeClient()
	h := newApplierHarness(t, client, true, true)
	h.create(t, newUserGroupsObject(alice.User, 1, []string{"sre", "dev"}, false))
	waitUntil(t, "Waiting", func() bool {
		state, _, observed := statusState(t, client, usergroups.Name(alice.User))
		return state == usergroups.StateWaiting && observed == 1
	})

	h.at(now.Add(time.Hour))
	h.issue(t, alice)
	// The issue's own renewal (the ID token's groups, written without the
	// object's version) drops the marks, so the object applies after it even
	// when the two race.
	var grant *Grant
	waitUntil(t, "the object applied after the issue", func() bool {
		grant = readGrant(t, client, alice.User)
		return grant.UserGroupsGeneration == 1 && strings.Join(grant.Groups, ",") == "sre,dev"
	})
	if grant.GroupsHash != groupshash.Hash([]string{"dev", "sre"}) || !grant.FromUserGroups() {
		t.Fatalf("grant after the application: %+v", grant)
	}
	if !grant.RenewedAt.Equal(now.Add(time.Hour)) || !grant.LeaseExpiresAt.Equal(now.Add(25*time.Hour)) {
		t.Fatalf("lease %s .. %s, want from the application", grant.RenewedAt, grant.LeaseExpiresAt)
	}
	waitUntil(t, "Applied", func() bool {
		state, _, observed := statusState(t, client, usergroups.Name(alice.User))
		return state == usergroups.StateApplied && observed == 1
	})
}

func TestUserGroupsApplier_SameGenerationNeverRenewsTwice(t *testing.T) {
	client := newFakeClient()
	h := newApplierHarness(t, client, true, false)
	h.issue(t, alice)
	h.create(t, newUserGroupsObject(alice.User, 1, []string{"ops"}, false))
	h.reconcile(t, alice.User)
	h.grantSynced(t, alice.User, "applied", func(g *Grant) bool { return g.UserGroupsGeneration == 1 })

	// A later pass, or a new leader replaying every object: nothing to do.
	h.at(now.Add(10 * time.Hour))
	h.reconcile(t, alice.User)
	if grant := readGrant(t, client, alice.User); !grant.RenewedAt.Equal(now) {
		t.Fatalf("the same generation renewed again: renewedAt %s", grant.RenewedAt)
	}

	// The reconciler confirms the same groups: a new generation renews.
	h.patchSpec(t, alice.User, 2, map[string]any{"confirmedAt": now.Add(10 * time.Hour).Format(time.RFC3339)})
	h.reconcile(t, alice.User)
	if grant := readGrant(t, client, alice.User); !grant.RenewedAt.Equal(now.Add(10*time.Hour)) || grant.UserGroupsGeneration != 2 {
		t.Fatalf("a confirmation did not renew: %+v", grant)
	}
}

func TestUserGroupsApplier_DisabledEndsTheLeaseUntilLifted(t *testing.T) {
	client := newFakeClient()
	h := newApplierHarness(t, client, true, false)
	h.issue(t, alice)
	h.create(t, newUserGroupsObject(alice.User, 1, []string{"dev"}, true))
	h.reconcile(t, alice.User)
	grant := readGrant(t, client, alice.User)
	if !grant.Disabled || !grant.RenewedAt.IsZero() || !grant.LeaseExpiresAt.IsZero() {
		t.Fatalf("disabled grant: %+v", grant)
	}
	if got := Evaluate(Token{User: alice.User, CreatedAt: now}, grant, time.Time{}, settingsWith(nil), now).Reason; got != ReasonDisabled {
		t.Fatalf("a disabled user's token: %v", got)
	}

	h.grantSynced(t, alice.User, "disabled in the cache", func(g *Grant) bool { return g.Disabled })
	h.at(now.Add(2 * time.Hour))
	h.patchSpec(t, alice.User, 2, map[string]any{"kubectlDisabled": false})
	h.reconcile(t, alice.User)
	grant = readGrant(t, client, alice.User)
	if grant.Disabled || !grant.RenewedAt.Equal(now.Add(2*time.Hour)) {
		t.Fatalf("lifted grant: %+v", grant)
	}
	if !Evaluate(Token{User: alice.User, CreatedAt: now}, grant, time.Time{}, settingsWith(nil), now.Add(3*time.Hour)).Allowed() {
		t.Fatal("the token does not work once disabled is lifted")
	}
}

func TestUserGroupsApplier_RemovedObjectReleasesTheGrantKeepingItsGroups(t *testing.T) {
	client := newFakeClient()
	h := newApplierHarness(t, client, true, false)
	h.issue(t, alice)
	h.create(t, newUserGroupsObject(alice.User, 1, []string{"ops"}, true))
	h.reconcile(t, alice.User)
	h.grantSynced(t, alice.User, "applied", func(g *Grant) bool { return g.Disabled })

	if err := client.Resource(usergroups.GVR).Namespace(testNamespace).Delete(context.Background(), usergroups.Name(alice.User), metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "the deletion in the cache", func() bool { return h.source.Object(usergroups.Name(alice.User)) == nil })
	h.reconcile(t, alice.User)
	grant := readGrant(t, client, alice.User)
	if grant.Disabled || grant.FromUserGroups() || strings.Join(grant.Groups, ",") != "ops" {
		t.Fatalf("released grant: %+v", grant)
	}
}

// bob is a second user, signed in with the identity provider's groups.
var bob = Identity{User: "bob@example.com", Groups: []string{"dev"}, GroupsHash: "h2"}

// withSignIn is allKubectl with a sign-in section.
func withSignIn(section string) string {
	return strings.TrimSuffix(allKubectl, "}") + `,"signIn":` + section + `}`
}

// A user the sign-in policy requires an object of and who
// has none cannot sign in to renew the lease, so the lease ends now — from an
// object (it was deleted) or from sign-ins (the policy changed); a user the
// policy lets in keeps it.
func TestUserGroupsApplier_NoObjectWhereOneIsRequiredEndsTheLease(t *testing.T) {
	client := newFakeClient()
	h := newApplierHarness(t, client, true, false)
	h.issue(t, alice)
	h.issue(t, bob)
	h.create(t, newUserGroupsObject(alice.User, 1, []string{"ops"}, false))
	h.reconcile(t, alice.User)
	h.grantSynced(t, alice.User, "applied", func(g *Grant) bool { return g.FromUserGroups() })

	h.policy.set(withSignIn(`{"default":"object-required","users":{"` + bob.User + `":"any"}}`))
	h.reconcile(t, alice.User) // alice still has her object
	if grant := readGrant(t, client, alice.User); grant.RenewedAt.IsZero() {
		t.Fatalf("a user with an object lost the lease: %+v", grant)
	}
	if err := client.Resource(usergroups.GVR).Namespace(testNamespace).Delete(context.Background(), usergroups.Name(alice.User), metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "the deletion in the cache", func() bool { return h.source.Object(usergroups.Name(alice.User)) == nil })
	h.reconcile(t, alice.User)
	grant := readGrant(t, client, alice.User)
	if !grant.RenewedAt.IsZero() || !grant.LeaseExpiresAt.IsZero() || grant.FromUserGroups() {
		t.Fatalf("the lease of a user without the object the policy requires: %+v", grant)
	}
	if Evaluate(Token{User: alice.User, CreatedAt: now}, grant, time.Time{}, settingsWith(nil), now).Allowed() {
		t.Fatal("the token still works")
	}
	h.reconcile(t, bob.User) // bob's own entry lets bob in without an object
	if grant := readGrant(t, client, bob.User); grant.RenewedAt.IsZero() {
		t.Fatalf("a user the policy lets in lost the lease: %+v", grant)
	}

	// An unreadable section ends no lease: the guard keeps the users out
	// meanwhile, which fixing the section undoes; an ended lease it would not.
	h.policy.set(withSignIn(`{"bogus":1}`))
	h.reconcile(t, bob.User)
	if grant := readGrant(t, client, bob.User); grant.RenewedAt.IsZero() {
		t.Fatalf("an unreadable sign-in section ended the lease: %+v", grant)
	}
}

// An invalid object meant for the user where sign-in needs an object: the
// guard refuses the user, so the lease ends too; the rest of the grant stays
// (a broken object never lifts disabled).
func TestUserGroupsApplier_AnInvalidObjectWhereOneIsRequiredEndsTheLease(t *testing.T) {
	client := newFakeClient()
	h := newApplierHarness(t, client, true, false)
	h.issue(t, alice)
	h.policy.set(withSignIn(`{"default":"object-required"}`))
	// The job wrote the name in another case: the lookup by name misses it.
	h.create(t, newUserGroupsObject(strings.ToUpper(alice.User), 1, []string{"ops"}, false))
	h.reconcile(t, alice.User)
	grant := readGrant(t, client, alice.User)
	if !grant.RenewedAt.IsZero() || !grant.LeaseExpiresAt.IsZero() {
		t.Fatalf("the lease of a user whose object is invalid: %+v", grant)
	}
	if strings.Join(grant.Groups, ",") != strings.Join(alice.Groups, ",") {
		t.Fatalf("the rest of the grant changed: %+v", grant)
	}
}

// The triggers, with the applier running: a new policy queues every grant, so
// switching to "object required" ends the lease of a user without an object
// without any event of theirs.
func TestUserGroupsApplier_ANewPolicyEndsTheLeasesItNowRequiresAnObjectFor(t *testing.T) {
	client := newFakeClient()
	h := newApplierHarness(t, client, true, true)
	h.issue(t, alice)
	h.grantSynced(t, alice.User, "a live lease", func(g *Grant) bool { return !g.RenewedAt.IsZero() })
	h.policy.set(withSignIn(`{"default":"object-required"}`))
	waitUntil(t, "the lease ended on the new policy", func() bool { return readGrant(t, client, alice.User).RenewedAt.IsZero() })
}

func TestUserGroupsApplier_InvalidObjectLeavesTheGrantAsItIs(t *testing.T) {
	client := newFakeClient()
	h := newApplierHarness(t, client, true, false)
	h.issue(t, alice)
	h.create(t, newUserGroupsObject(alice.User, 1, []string{"dev"}, true))
	h.reconcile(t, alice.User)
	h.grantSynced(t, alice.User, "applied", func(g *Grant) bool { return g.Disabled })

	// A broken write must not lift disabled.
	h.patchSpec(t, alice.User, 2, map[string]any{"groups": []any{"dev", ""}, "kubectlDisabled": false})
	if _, err := h.source.Of(alice.User); !errors.Is(err, usergroups.ErrInvalid) {
		t.Fatalf("Of an invalid object: %v", err)
	}
	h.reconcile(t, alice.User)
	if err := h.applier.reconcileObject(context.Background(), usergroups.Name(alice.User)); err != nil {
		t.Fatal(err)
	}
	if grant := readGrant(t, client, alice.User); !grant.Disabled || grant.UserGroupsGeneration != 1 {
		t.Fatalf("an invalid object changed the grant: %+v", grant)
	}
	if state, message, _ := statusState(t, client, usergroups.Name(alice.User)); state != usergroups.StateInvalid || message == "" {
		t.Fatalf("status %q %q", state, message)
	}
}

func TestUserGroupsApplier_MisnamedObjectIsRefused(t *testing.T) {
	client := newFakeClient()
	h := newApplierHarness(t, client, true, false)
	h.issue(t, alice)
	obj := newUserGroupsObject(alice.User, 1, []string{"admins"}, false)
	obj.SetName("alice")
	h.create(t, obj)
	if err := h.applier.reconcileObject(context.Background(), "alice"); err != nil {
		t.Fatal(err)
	}
	h.reconcile(t, alice.User)
	if state, message, _ := statusState(t, client, "alice"); state != usergroups.StateInvalid || !strings.Contains(message, usergroups.Name(alice.User)) {
		t.Fatalf("status %q %q", state, message)
	}
	if grant := readGrant(t, client, alice.User); grant.FromUserGroups() || strings.Join(grant.Groups, ",") != "dev" {
		t.Fatalf("a misnamed object was applied: %+v", grant)
	}
}

func TestUserGroupsApplier_StopsWhenTheGrantSchemaDropsTheMarks(t *testing.T) {
	client := newFakeClient()
	h := newApplierHarness(t, client, true, false)
	h.issue(t, alice)
	h.create(t, newUserGroupsObject(alice.User, 1, []string{"ops"}, false))
	// An older KubeAccessGrant CRD: the API server prunes the marks.
	patches := 0
	client.PrependReactor("patch", "kubeaccessgrants", func(k8stesting.Action) (bool, runtime.Object, error) {
		patches++
		obj, err := client.Tracker().Get(GrantGVR, testNamespace, GrantName(alice.User))
		return true, obj, err
	})
	if err := h.applier.reconcileUser(context.Background(), alice.User); !errors.Is(err, errGrantSchemaOutdated) {
		t.Fatalf("reconcile on a pruning schema: %v", err)
	}
	queue := workqueue.NewTypedRateLimitingQueue(workqueue.DefaultTypedControllerRateLimiter[string]())
	t.Cleanup(queue.ShutDown)
	queue.Add(userKeyPrefix + alice.User)
	h.applier.processNext(context.Background(), queue)
	before := patches
	queue.Add(userKeyPrefix + alice.User)
	h.applier.processNext(context.Background(), queue)
	if patches != before || queue.Len() != 0 {
		t.Fatalf("the applier kept writing after the schema dropped the marks: %d patches, %d queued", patches-before, queue.Len())
	}
}

func TestUserGroupsApplier_FeatureOffDropsTheMarks(t *testing.T) {
	client := newFakeClient()
	on := newApplierHarness(t, client, true, false)
	on.issue(t, alice)
	on.create(t, newUserGroupsObject(alice.User, 1, []string{"ops"}, true))
	on.reconcile(t, alice.User)
	if grant := readGrant(t, client, alice.User); !grant.Disabled {
		t.Fatal("not applied")
	}

	off := newApplierHarness(t, client, false, false)
	done := make(chan struct{})
	go func() { off.applier.Run(off.ctx); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run with the feature off did not return")
	}
	if grant := readGrant(t, client, alice.User); grant.Disabled || grant.FromUserGroups() || strings.Join(grant.Groups, ",") != "ops" {
		t.Fatalf("grant with the feature off: %+v", grant)
	}
}
