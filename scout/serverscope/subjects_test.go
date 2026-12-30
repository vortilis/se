// subjects_test.go — the informer identity a Server caller gets
// from the bindings of a request's scope, the fallbacks, the change reports
// and the holds on the binding indexes.
package serverscope

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"vortilis.com/vorpilot/internal/enterprise/syntheticusers"
	"vortilis.com/vorpilot/internal/kubernetes/access"
	"vortilis.com/vorpilot/internal/kubernetes/informer"
)

// resourcePools routes each binding resource to its own fake pool.
type resourcePools struct{ rb, crb *fakeBindingPool }

func (p resourcePools) pool(resource string) *fakeBindingPool {
	if resource == resourceClusterRoleBindings {
		return p.crb
	}
	return p.rb
}

// acquire: each pool serves its resource as its own (fakeBindingPool keeps
// clusterrolebindings apart otherwise).
func (p resourcePools) acquire(ctx context.Context, clusterID, resource string) (bindingFeed, error) {
	return p.pool(resource).acquire(ctx, clusterID, resourceRoleBindings)
}

func (p resourcePools) state(feed bindingFeed) (bool, bool) {
	if current, running := p.rb.state(feed); current {
		return current, running
	}
	return p.crb.state(feed)
}

func (p resourcePools) release(feed bindingFeed) {
	if current, _ := p.rb.state(feed); current {
		p.rb.release(feed)
		return
	}
	p.crb.release(feed)
}

func (p resourcePools) suspended(string) bool { return false }

func clusterBinding(name string, subjects ...map[string]interface{}) *unstructured.Unstructured {
	list := make([]interface{}, 0, len(subjects))
	for _, subject := range subjects {
		list = append(list, subject)
	}
	obj := &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding", "subjects": list,
	}}
	obj.SetName(name)
	obj.SetResourceVersion("1")
	return obj
}

func roleBinding(namespace, name, resourceVersion string, subjects ...map[string]interface{}) *unstructured.Unstructured {
	obj := clusterBinding(name, subjects...)
	obj.SetKind("RoleBinding")
	obj.SetNamespace(namespace)
	obj.SetResourceVersion(resourceVersion)
	return obj
}

func group(name string) map[string]interface{} {
	return map[string]interface{}{"kind": "Group", "name": name}
}

func user(name string) map[string]interface{} {
	return map[string]interface{}{"kind": "User", "name": name}
}

func identityOf(t *testing.T, source *Source, ctx context.Context, namespace string) (informer.Identity, access.IdentityDecision) {
	t.Helper()
	waitCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	id, decision, err := source.InformerIdentity(waitCtx, "c1", namespace)
	require.NoError(t, err)
	return id, decision
}

func TestInformerIdentity_RelevantGroupsByScope(t *testing.T) {
	source, pools, _ := newTestSource(t, access.Config{})
	pools.rb.setBinding(roleBinding("team-a", "dev", "1", group("vorpilot:dev")))
	pools.rb.setBinding(roleBinding("team-b", "qa", "1", group("vorpilot:qa")))
	pools.crb.setBinding(clusterBinding("ops", group("vorpilot:ops"), group("system:authenticated")))
	defer source.HoldSubjects("c1")()
	alice := as("alice@example.com", "dev", "qa", "ops", "mail-list")

	id, _ := identityOf(t, source, alice, "team-a")
	assert.Equal(t, informer.Identity{Kind: informer.IdentityShared, User: syntheticusers.InformerGroupsetUser,
		Groups: []string{"dev", "ops"}}, id, "ClusterRoleBindings ∪ RoleBindings of team-a; mail-list and qa are not named there")

	id, _ = identityOf(t, source, alice, "")
	assert.Equal(t, []string{"ops"}, id.Groups, "a cluster-wide informer: ClusterRoleBindings only")

	bob := as("bob@example.com", "mail-list", "dev", "ops")
	bobID, _ := identityOf(t, source, bob, "team-a")
	aliceID, _ := identityOf(t, source, alice, "team-a")
	assert.Equal(t, aliceID.Key(), bobID.Key(), "same named groups, one key")

	nobody, _ := identityOf(t, source, as("carol@example.com", "mail-list"), "team-a")
	assert.Equal(t, informer.IdentityShared, nobody.Kind)
	assert.Empty(t, nobody.Groups, "no named group: the groups-set user alone (system:authenticated rights)")
}

func TestInformerIdentity_PersonalBindingKeepsTheUser(t *testing.T) {
	source, pools, _ := newTestSource(t, access.Config{})
	pools.rb.setBinding(roleBinding("team-a", "alice", "1", user("alice@example.com"), group("vorpilot:dev")))
	defer source.HoldSubjects("c1")()
	alice := as("alice@example.com", "dev")

	id, _ := identityOf(t, source, alice, "team-a")
	assert.Equal(t, informer.Identity{Kind: informer.IdentityPersonal, User: "alice@example.com", Groups: []string{"dev"}}, id)

	elsewhere, _ := identityOf(t, source, alice, "team-b")
	assert.Equal(t, informer.IdentityShared, elsewhere.Kind, "a personal binding counts only in its own scope")

	colleague, _ := identityOf(t, source, as("bob@example.com", "dev"), "team-a")
	assert.Equal(t, informer.IdentityShared, colleague.Kind)
	assert.NotEqual(t, id.Key(), colleague.Key(), "Alice's own bindings never serve a colleague")
}

func TestInformerIdentity_Fallbacks(t *testing.T) {
	t.Run("switch", func(t *testing.T) {
		source, _, _ := newTestSource(t, access.Config{})
		source.tokenIdentity = true
		id, decision := identityOf(t, source, as("alice@example.com", "dev", "mail-list"), "team-a")
		assert.Equal(t, informer.Identity{Kind: informer.IdentityFull, User: "alice@example.com", Groups: []string{"dev", "mail-list"}}, id)
		assert.Equal(t, FallbackDisabled, decision.Fallback)
	})
	for _, tc := range []struct {
		name     string
		refuse   func(resourcePools)
		fallback string
	}{
		{"rolebindings unreadable", func(p resourcePools) { p.rb.unreadable = true }, FallbackRBUnreadable},
		{"clusterrolebindings unreadable", func(p resourcePools) { p.crb.unreadable = true }, FallbackCRBUnreadable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source, pools, _ := newTestSource(t, access.Config{})
			tc.refuse(pools)
			defer source.HoldSubjects("c1")()
			id, decision := identityOf(t, source, as("alice@example.com", "dev"), "team-a")
			assert.Equal(t, informer.IdentityFull, id.Kind, "an index Scout may not read cannot drop groups")
			assert.Equal(t, tc.fallback, decision.Fallback)
		})
	}
}

func TestInformerIdentity_Unavailable(t *testing.T) {
	source, pools, _ := newTestSource(t, access.Config{})
	alice := as("alice@example.com", "dev")

	_, _, err := source.InformerIdentity(alice, "c1", "team-a")
	assert.ErrorIs(t, err, access.ErrSubjectsUnavailable, "not held: no guessed key")

	pools.crb.pending = true // the first list never comes in
	defer source.HoldSubjects("c1")()
	ctx, cancel := context.WithTimeout(alice, 100*time.Millisecond)
	defer cancel()
	_, _, err = source.InformerIdentity(ctx, "c1", "team-a")
	assert.ErrorIs(t, err, access.ErrSubjectsUnavailable, "a cold index is retryable, not a token key")
}

func TestInformerIdentity_NoImpersonation(t *testing.T) {
	source, _, _ := newTestSource(t, access.Config{})
	id, decision, err := source.InformerIdentity(context.Background(), "c1", "team-a")
	require.NoError(t, err)
	assert.Equal(t, informer.Identity{}, id, "a caller Scout does not impersonate reads as Scout")
	assert.Empty(t, decision.Fallback)
}

// Only who is named moves the generation and reaches the listeners: an update
// that names the same subjects does neither. A binding deleted and created
// again, as a new roleRef needs, does both: in between it named nobody.
func TestSubjects_ChangesAndGeneration(t *testing.T) {
	source, pools, _ := newTestSource(t, access.Config{})
	pools.rb.setBinding(roleBinding("team-a", "dev", "1", group("vorpilot:dev")))
	var mu sync.Mutex
	var changes []access.SubjectsChange
	source.OnSubjectsChanged(func(_ string, change access.SubjectsChange) {
		mu.Lock()
		changes = append(changes, change)
		mu.Unlock()
	})
	defer source.HoldSubjects("c1")()
	_, decision := identityOf(t, source, as("alice@example.com", "dev"), "team-a")
	start := decision.Generation

	// reported: a change of the group was reported, in namespace or cluster-wide ("").
	reported := func(group, namespace string) bool {
		mu.Lock()
		defer mu.Unlock()
		for _, change := range changes {
			if change.ClusterWide == (namespace == "") && hasName(change.Groups, group) &&
				(namespace == "" || hasName(change.Namespaces, namespace)) {
				return true
			}
		}
		return false
	}

	// The update of dev goes first: once qa is reported, dev had its turn.
	pools.rb.setBinding(roleBinding("team-a", "dev", "2", group("vorpilot:dev")))
	pools.rb.setBinding(roleBinding("team-a", "qa", "1", group("vorpilot:qa")))
	pools.crb.setBinding(clusterBinding("ops", group("vorpilot:ops")))
	require.Eventually(t, func() bool {
		return reported("vorpilot:qa", "team-a") && reported("vorpilot:ops", "")
	}, 2*time.Second, 10*time.Millisecond)
	now := source.SubjectsGenerationOf("c1")
	assert.Equal(t, start.Namespaced+1, now.Namespaced, "qa named in team-a, and nothing else")
	assert.Equal(t, start.ClusterWide+1, now.ClusterWide, "ops named cluster-wide")
	assert.False(t, reported("vorpilot:dev", "team-a"), "an update that names the same group was reported")

	pools.rb.deleteBinding("team-a", "dev")
	pools.rb.setBinding(roleBinding("team-a", "dev", "3", group("vorpilot:dev")))
	require.Eventually(t, func() bool { return reported("vorpilot:dev", "team-a") }, 2*time.Second, 10*time.Millisecond)
	assert.Equal(t, now.Namespaced+2, source.SubjectsGenerationOf("c1").Namespaced, "dev gone, then named again")
}

func hasName(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}

// Forget (a credential reconcile) keeps the open subscriptions'
// hold, on fresh indexes.
func TestForget_KeepsTheSubjectsHold(t *testing.T) {
	source, pools, _ := newTestSource(t, access.Config{})
	pools.rb.setBinding(roleBinding("team-a", "dev", "1", group("vorpilot:dev")))
	release := source.HoldSubjects("c1")
	defer release()
	identityOf(t, source, as("alice@example.com", "dev"), "team-a")

	source.Forget("c1")
	id, _ := identityOf(t, source, as("alice@example.com", "dev"), "team-a")
	assert.Equal(t, []string{"dev"}, id.Groups, "the held indexes are refilled, not dropped")
}

// The indexes stay RefreshTTL after the last hold and are reused within it.
func TestHoldSubjects_Linger(t *testing.T) {
	source, pools, _ := newTestSource(t, access.Config{RefreshTTL: 100 * time.Millisecond})
	release := source.HoldSubjects("c1")
	identityOf(t, source, as("alice@example.com", "dev"), "team-a")
	release()
	release() // idempotent

	again := source.HoldSubjects("c1")
	acquires, _ := pools.crb.stats()
	assert.Equal(t, 1, acquires, "held again within the linger: the same index")
	again()

	require.Eventually(t, func() bool {
		_, refs := pools.crb.stats()
		rb, crb := source.heldIndexes("c1")
		return refs == 0 && rb == nil && crb == nil
	}, 2*time.Second, 10*time.Millisecond, "closed after the linger")
}

// A refusal of the groups-set user reads as one of the caller's groups; any
// other message, a person's refusal included, is left as it is.
func TestCallerFacingMessage(t *testing.T) {
	source := &Source{}
	assert.Equal(t,
		`pods is forbidden: Your groups cannot list resource "pods" in the namespace "team-a"`,
		source.CallerFacingMessage(`pods is forbidden: User "`+syntheticusers.InformerGroupsetUser+`" cannot list resource "pods" in the namespace "team-a"`))
	for _, message := range []string{
		`pods is forbidden: User "alice@example.com" cannot list resource "pods"`,
		"connection refused",
	} {
		assert.Equal(t, message, source.CallerFacingMessage(message))
	}
}
