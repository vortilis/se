// source_test.go — the Source as the core's access.GrantSource:
// what an attached scope holds and gives back (Forget and Stop included),
// the Problem of grants Scout may not read (an agent's naming the agent), a
// read failing for now, a caller's grants with a cluster-wide one counted only
// once read, and the changes the registry hears.
package serverscope

import (
	"context"
	"errors"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"vortilis.com/vorpilot/internal/identity"
	"vortilis.com/vorpilot/internal/kubernetes/access"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// fakeCallers: the caller from the context, a group prefix.
type fakeCallers struct{ agent bool }

func (fakeCallers) CallerIdentity(ctx context.Context) (string, []string, string, bool) {
	user := identity.UserFromContext(ctx)
	if user == "" {
		return "", nil, "", false
	}
	groups := append([]string(nil), identity.GroupsFromContext(ctx)...)
	sorted := append([]string(nil), groups...)
	sort.Strings(sorted)
	return "set:" + strings.Join(sorted, ","), groups, user, true
}

func (fakeCallers) SubjectGroups(groups []string) []string {
	var out []string
	for _, group := range groups {
		if name := "vorpilot:" + group; !strings.HasPrefix(name, identity.KubernetesReservedPrefix) {
			out = append(out, name)
		}
	}
	return out
}

func (b *fakeCallers) IsRemoteCluster(string) bool { return b.agent }

// grantsLog records what the source reports to the registry.
type grantsLog struct {
	mu      sync.Mutex
	changes []access.GrantsChange
}

func (l *grantsLog) record(_ string, change access.GrantsChange) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.changes = append(l.changes, change)
}

func (l *grantsLog) find(match func(access.GrantsChange) bool) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, change := range l.changes {
		if match(change) {
			return true
		}
	}
	return false
}

func newTestSource(t *testing.T, cfg access.Config) (*Source, resourcePools, *grantsLog) {
	t.Helper()
	if cfg.RefreshTTL == 0 {
		cfg.RefreshTTL = time.Minute
	}
	pools := resourcePools{rb: newFakeBindingPool(), crb: newFakeBindingPool()}
	log := &grantsLog{}
	source := newSource(&fakeCallers{}, pools, cfg, testLogger(t), log.record)
	source.debounceAfter, source.maxDelay = 10*time.Millisecond, 50*time.Millisecond
	t.Cleanup(source.Stop)
	return source, pools, log
}

func as(user string, groups ...string) context.Context {
	return identity.ContextWithIdentity(context.Background(), user, groups)
}

func testLogger(t *testing.T) *logpkg.Logger {
	t.Helper()
	logger, err := logpkg.New(&logpkg.Config{Level: "ERROR", Format: "text", Output: "stdout"})
	if err != nil {
		t.Fatal(err)
	}
	return logger
}

func equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func candidates(t *testing.T, source *Source, subjects ...string) access.Candidates {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	found, err := source.Candidates(ctx, "c1", subjects, 0)
	require.NoError(t, err)
	return found
}

// An attached scope holds both indexes; after its detach they stay
// RefreshTTL, then close. A second detach changes nothing.
func TestSource_AttachHoldsTheIndexesUntilDetached(t *testing.T) {
	source, pools, _ := newTestSource(t, access.Config{RefreshTTL: 50 * time.Millisecond})
	pools.rb.setBinding(roleBinding("team-a", "dev", "1", group("vorpilot:dev")))
	detach := source.Attach("c1")
	assert.Equal(t, []string{"team-a"}, candidates(t, source, "vorpilot:dev").Names)
	rb, crb := source.heldIndexes("c1")
	require.NotNil(t, rb)
	require.NotNil(t, crb)

	detach()
	detach()
	require.Eventually(t, func() bool {
		_, rbRefs := pools.rb.stats()
		_, crbRefs := pools.crb.stats()
		rb, crb := source.heldIndexes("c1")
		return rbRefs == 0 && crbRefs == 0 && rb == nil && crb == nil
	}, 2*time.Second, 10*time.Millisecond, "the indexes outlived their last scope")
	_, err := source.Candidates(context.Background(), "c1", []string{"vorpilot:dev"}, 0)
	assert.ErrorIs(t, err, errScopeStopped, "a detached cluster is not read")
}

// A scope detached after Forget gives back nothing of the fresh indexes the
// cluster's subscriptions keep.
func TestSource_DetachAfterForgetLeavesTheFreshIndexes(t *testing.T) {
	source, pools, _ := newTestSource(t, access.Config{})
	pools.rb.setBinding(roleBinding("team-a", "dev", "1", group("vorpilot:dev")))
	detach := source.Attach("c1")
	release := source.HoldSubjects("c1")
	defer release()
	identityOf(t, source, as("alice@example.com", "dev"), "team-a")

	source.Forget("c1")
	detach()
	id, _ := identityOf(t, source, as("alice@example.com", "dev"), "team-a")
	assert.Equal(t, []string{"dev"}, id.Groups)
	source.mu.Lock()
	refs := source.indexes["c1"].refs
	source.mu.Unlock()
	assert.Equal(t, 1, refs, "only the subscriptions' hold refers to the fresh RoleBinding index")
}

// Forget of a cluster no subscription holds — its scopes detached first —
// leaves no hold, no index and no feed, fresh or old.
func TestSource_ForgetOfAnUnheldClusterLeavesNothing(t *testing.T) {
	source, pools, _ := newTestSource(t, access.Config{})
	detach := source.Attach("c1")
	candidates(t, source, "vorpilot:dev")
	detach() // the hold lingers RefreshTTL
	source.Forget("c1")
	rb, crb := source.heldIndexes("c1")
	assert.Nil(t, rb)
	assert.Nil(t, crb)
	source.mu.Lock()
	indexes := len(source.indexes)
	source.mu.Unlock()
	assert.Zero(t, indexes, "no fresh RoleBinding index for a forgotten cluster")
	require.Eventually(t, func() bool {
		_, rbRefs := pools.rb.stats()
		_, crbRefs := pools.crb.stats()
		return rbRefs == 0 && crbRefs == 0
	}, 2*time.Second, 10*time.Millisecond, "feeds left after Forget")
}

// RoleBindings Scout may not read are the scope's Problem; on an agent
// cluster the Problem names the agent. A read failing
// otherwise is retried by the core.
func TestSource_CandidatesProblems(t *testing.T) {
	t.Run("unreadable", func(t *testing.T) {
		source, pools, _ := newTestSource(t, access.Config{})
		pools.rb.unreadable = true
		defer source.Attach("c1")()
		assert.Equal(t, problemBindings, candidates(t, source, "vorpilot:dev").Problem)
	})
	t.Run("unreadable on an agent cluster", func(t *testing.T) {
		source, pools, _ := newTestSource(t, access.Config{})
		pools.rb.unreadable = true
		source.backend = &fakeCallers{agent: true}
		defer source.Attach("c1")()
		assert.Equal(t, problemAgentBindings, candidates(t, source, "vorpilot:dev").Problem)
	})
	t.Run("failing", func(t *testing.T) {
		source, pools, _ := newTestSource(t, access.Config{})
		pools.rb.failing = true
		defer source.Attach("c1")()
		_, err := source.Candidates(context.Background(), "c1", []string{"vorpilot:dev"}, 0)
		assert.True(t, errors.Is(err, access.ErrSourceUnavailable), "err = %v, want one the core retries", err)
	})
}

// A caller's own namespaces, cut at the limit; a cluster-wide grant counts
// only once the ClusterRoleBindings' first list is in.
func TestSource_CallerGrants(t *testing.T) {
	source, pools, _ := newTestSource(t, access.Config{})
	pools.rb.setBinding(roleBinding("team-b", "alice", "1", user("alice@example.com")))
	pools.rb.setBinding(roleBinding("team-a", "alice", "1", user("alice@example.com")))
	pools.crb.setBinding(clusterBinding("alice-nodes", user("alice@example.com")))
	pools.crb.pending = true
	defer source.Attach("c1")()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	grants, ok := source.CallerGrants(ctx, "c1", "alice@example.com", 1)
	require.True(t, ok)
	assert.Equal(t, access.CallerGrants{Names: []string{"team-a"}, Truncated: true}, grants,
		"the first own namespace, the cluster-wide grant not read yet")

	require.Eventually(t, func() bool { return pools.crb.feed() != nil }, 2*time.Second, 10*time.Millisecond)
	pools.crb.feed().recover() // the first list comes in
	require.Eventually(t, func() bool {
		grants, ok := source.CallerGrants(ctx, "c1", "alice@example.com", 0)
		return ok && grants.ClusterWide && equal(grants.Names, []string{"team-a", "team-b"})
	}, 2*time.Second, 10*time.Millisecond, "the cluster-wide grant once read")

	if _, ok := source.CallerGrants(ctx, "c2", "alice@example.com", 0); ok {
		t.Fatal("a cluster no scope attached to has no grants to read")
	}
}

// The registry hears both indexes' first lists (the RoleBindings' as a
// namespace one), the RoleBindings' changes, and the ClusterRoleBindings' as
// cluster-wide ones.
func TestSource_ReportsGrantsChanges(t *testing.T) {
	source, pools, log := newTestSource(t, access.Config{})
	defer source.Attach("c1")()
	candidates(t, source, "vorpilot:dev")
	require.Eventually(t, func() bool {
		return log.find(func(change access.GrantsChange) bool { return change.ClusterWide && change.FirstFill }) &&
			log.find(func(change access.GrantsChange) bool { return !change.ClusterWide && change.FirstFill && !change.All })
	}, 2*time.Second, 10*time.Millisecond, "both first lists")

	pools.rb.setBinding(roleBinding("team-x", "dev", "1", group("vorpilot:dev")))
	pools.crb.setBinding(clusterBinding("ops", group("vorpilot:ops"), user("alice@example.com")))
	require.Eventually(t, func() bool {
		return log.find(func(change access.GrantsChange) bool {
			_, dev := change.Groups["vorpilot:dev"]
			_, ns := change.Namespaces["team-x"]
			return !change.ClusterWide && dev && ns
		}) && log.find(func(change access.GrantsChange) bool {
			_, ops := change.Groups["vorpilot:ops"]
			_, alice := change.Users["alice@example.com"]
			return change.ClusterWide && !change.FirstFill && ops && alice
		})
	}, 2*time.Second, 10*time.Millisecond)
}

// Stop closes every index; nothing attaches afterwards.
func TestSource_StopClosesEverything(t *testing.T) {
	source, pools, _ := newTestSource(t, access.Config{})
	source.Attach("c1")
	source.HoldSubjects("c2")
	candidates(t, source, "vorpilot:dev")
	source.Stop()
	_, rbRefs := pools.rb.stats()
	_, crbRefs := pools.crb.stats()
	assert.Zero(t, rbRefs+crbRefs, "feeds left after Stop")
	source.Attach("c1")()
	source.HoldSubjects("c1")()
	rb, crb := source.heldIndexes("c1")
	assert.Nil(t, rb)
	assert.Nil(t, crb)
}
