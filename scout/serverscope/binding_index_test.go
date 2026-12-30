// binding_index_test.go — the RoleBinding index:
// candidates by Group subjects, resync and replay that change nothing, the
// debounced report with its bound, a new feed after invalidation, a soft-held
// feed served without revival, a revive reconciled, an unreadable feed (new or
// refused after sync, every episode reported), background runs (one at a time,
// none lost, cancelled by close), close.
package serverscope

import (
	"context"
	"errors"
	"sort"
	"sync"
	"testing"
	"time"
)

type changeRecorder struct {
	mu         sync.Mutex
	changes    []bindingChange
	firstFills int
}

// record keeps the changes; the first-fill report is counted
// apart, in firstFills.
func (r *changeRecorder) record(_ string, change bindingChange) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if change.firstFill && !change.all {
		r.firstFills++
		return
	}
	r.changes = append(r.changes, change)
}

func (r *changeRecorder) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.changes)
}

func (r *changeRecorder) last() bindingChange {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.changes[len(r.changes)-1]
}

func newTestIndex(t *testing.T, pool *fakeBindingPool, debounce, maxDelay time.Duration) (*bindingIndex, *changeRecorder) {
	t.Helper()
	recorder := &changeRecorder{}
	index := newBindingIndex("c1", resourceRoleBindings, pool, time.Hour, testLogger(t), recorder.record)
	index.debounceAfter, index.maxDelay = debounce, maxDelay
	t.Cleanup(index.close)
	if err := index.ensure(context.Background(), true); err != nil {
		t.Fatalf("ensure: %v", err)
	}
	return index, recorder
}

func candidateNames(index *bindingIndex, subjects ...string) []string {
	names, _, _ := index.candidates(subjects, 0)
	sort.Strings(names)
	return names
}

func waitCandidates(t *testing.T, index *bindingIndex, want []string, subjects ...string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !equal(candidateNames(index, subjects...), want) {
		if time.Now().After(deadline) {
			t.Fatalf("candidates = %v, want %v", candidateNames(index, subjects...), want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func seededPool() *fakeBindingPool {
	pool := newFakeBindingPool()
	pool.api["team-a/dev"] = bindingObject("team-a", "dev", "1", "vorpilot:dev")
	pool.api["team-b/ops"] = bindingObject("team-b", "ops", "1", "vorpilot:ops")
	pool.api["team-c/users"] = bindingObject("team-c", "users", "1") // User and ServiceAccount only
	pool.api["public/all"] = bindingObject("public", "all", "1", authenticatedGroup)
	return pool
}

func TestBindingIndex_CandidatesByGroupSubjects(t *testing.T) {
	index, _ := newTestIndex(t, seededPool(), time.Hour, time.Hour)
	names, sharedOnly, truncated := index.candidates([]string{"vorpilot:dev", authenticatedGroup}, 0)
	sort.Strings(names)
	if !equal(names, []string{"public", "team-a"}) || truncated {
		t.Fatalf("candidates = %v truncated=%v, want [public team-a]", names, truncated)
	}
	if !sharedOnly["public"] || sharedOnly["team-a"] {
		t.Fatalf("sharedOnly = %v, want only public", sharedOnly)
	}
	if got := candidateNames(index, "vorpilot:other"); len(got) != 0 {
		t.Fatalf("an unbound group got %v; User and ServiceAccount subjects must not count", got)
	}
	if names, _, truncated := index.candidates([]string{"vorpilot:dev", authenticatedGroup}, 1); len(names) != 1 || !truncated {
		t.Fatalf("limit 1: %v truncated=%v", names, truncated)
	}
}

// A resync (every object as an update to itself) and a registration replay
// (Add of known objects) change nothing.
func TestBindingIndex_ResyncAndReplayChangeNothing(t *testing.T) {
	pool := seededPool()
	index, recorder := newTestIndex(t, pool, 10*time.Millisecond, 50*time.Millisecond)
	pool.current.resync()
	if _, err := pool.current.AddEventHandlerWithRegistration(&bindingHandler{index: index}); err != nil {
		t.Fatal(err)
	}
	// An update that keeps the same groups changes nothing either.
	pool.setBinding(bindingObject("team-a", "dev", "2", "vorpilot:dev"))
	time.Sleep(100 * time.Millisecond)
	if n := recorder.count(); n != 0 {
		t.Fatalf("%d change reports for resync, replay and a same-groups update", n)
	}
	if got := candidateNames(index, "vorpilot:dev"); !equal(got, []string{"team-a"}) {
		t.Fatalf("a replay inflated the index: %v", got)
	}
}

// The first list is reported once, as a first fill alone: what was
// decided without the index may be stale, though nothing changed.
func TestBindingIndex_FirstFillIsReportedOnce(t *testing.T) {
	pool := seededPool()
	index, recorder := newTestIndex(t, pool, 10*time.Millisecond, 50*time.Millisecond)
	index.setNeedSync()
	if err := index.ensure(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	recorder.mu.Lock()
	defer recorder.mu.Unlock()
	if recorder.firstFills != 1 || len(recorder.changes) != 0 {
		t.Fatalf("first fills = %d, changes = %d; want one first fill and no change", recorder.firstFills, len(recorder.changes))
	}
}

func TestBindingIndex_ChangesAreReportedOnceAfterTheDebounce(t *testing.T) {
	pool := seededPool()
	debounce := 200 * time.Millisecond // far more than the three changes take
	index, recorder := newTestIndex(t, pool, debounce, 5*time.Second)
	pool.setBinding(bindingObject("team-d", "dev", "1", "vorpilot:dev"))
	pool.setBinding(bindingObject("team-e", "dev", "1", "vorpilot:dev"))
	pool.deleteBinding("team-b", "ops")
	deadline := time.Now().Add(3 * time.Second)
	for recorder.count() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("no change report")
		}
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(debounce + 100*time.Millisecond)
	if n := recorder.count(); n != 1 {
		t.Fatalf("%d reports for one burst, want 1", n)
	}
	change := recorder.last()
	for _, group := range []string{"vorpilot:dev", "vorpilot:ops"} {
		if _, ok := change.groups[group]; !ok {
			t.Fatalf("report groups %v miss %s", change.groups, group)
		}
	}
	for _, namespace := range []string{"team-d", "team-e", "team-b"} {
		if _, ok := change.namespaces[namespace]; !ok {
			t.Fatalf("report namespaces %v miss %s", change.namespaces, namespace)
		}
	}
	if got := candidateNames(index, "vorpilot:dev"); !equal(got, []string{"team-a", "team-d", "team-e"}) {
		t.Fatalf("candidates = %v", got)
	}
}

// A steady stream of changes is still reported within the max delay: the
// stream never pauses for the debounce, and is reported twice all the same.
func TestBindingIndex_MaxDelayBoundsAStream(t *testing.T) {
	pool := seededPool()
	_, recorder := newTestIndex(t, pool, time.Second, 100*time.Millisecond)
	deadline := time.Now().Add(5 * time.Second)
	for i := 0; recorder.count() < 2; i++ {
		if time.Now().After(deadline) {
			t.Fatalf("%d reports in 5s of changes every 10ms; the max delay must bound the debounce", recorder.count())
		}
		pool.setBinding(bindingObject("stream", "b", string(rune('a'+i%26))+"x", "vorpilot:dev", "g"+string(rune('a'+i%26))))
		time.Sleep(10 * time.Millisecond)
	}
}

// After InvalidateCluster the index takes a new feed; changes made while it
// was gone — an addition and a deletion — show.
func TestBindingIndex_InvalidationTakesANewFeed(t *testing.T) {
	pool := seededPool()
	index, _ := newTestIndex(t, pool, 10*time.Millisecond, 50*time.Millisecond)
	pool.invalidate()
	pool.setBinding(bindingObject("team-x", "dev", "1", "vorpilot:dev"))
	pool.deleteBinding("team-a", "dev")
	index.invalidated()
	waitCandidates(t, index, []string{"team-x"}, "vorpilot:dev")
}

// A soft-held feed (expired credentials) is not revived: the index serves its
// maps until the cluster resumes.
func TestBindingIndex_SuspendedServesWithoutReviving(t *testing.T) {
	pool := seededPool()
	index, _ := newTestIndex(t, pool, time.Hour, time.Hour)
	acquires, _ := pool.stats()
	pool.stop(true)
	if err := index.ensure(context.Background(), true); err != nil {
		t.Fatalf("ensure on a suspended feed: %v", err)
	}
	if again, _ := pool.stats(); again != acquires {
		t.Fatal("a suspended feed must not be revived")
	}
	if got := candidateNames(index, "vorpilot:dev"); !equal(got, []string{"team-a"}) {
		t.Fatalf("a suspended index must keep serving: %v", got)
	}
}

// A stopped feed of a resumed cluster is revived and reconciled: a deletion
// made while it was stopped goes.
func TestBindingIndex_ReviveIsReconciled(t *testing.T) {
	pool := seededPool()
	index, _ := newTestIndex(t, pool, time.Hour, time.Hour)
	pool.stop(false)
	pool.mu.Lock()
	delete(pool.api, "team-a/dev")
	pool.mu.Unlock()
	if err := index.ensure(context.Background(), true); err != nil {
		t.Fatalf("ensure: %v", err)
	}
	if got := candidateNames(index, "vorpilot:dev"); len(got) != 0 {
		t.Fatalf("a deletion made while stopped survived the revive: %v", got)
	}
}

func TestBindingIndex_UnreadableFeed(t *testing.T) {
	pool := seededPool()
	pool.unreadable = true
	index := newBindingIndex("c1", resourceRoleBindings, pool, time.Hour, testLogger(t), func(string, bindingChange) {})
	t.Cleanup(index.close)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := index.ensure(ctx, true); !errors.Is(err, errBindingsUnreadable) {
		t.Fatalf("ensure = %v, want errBindingsUnreadable at once", err)
	}
}

// A feed failing for another reason is a failure for now, not "cannot read
// RoleBindings".
func TestBindingIndex_FailingFeedIsNotAConfigurationProblem(t *testing.T) {
	pool := seededPool()
	pool.failing = true
	index := newBindingIndex("c1", resourceRoleBindings, pool, time.Hour, testLogger(t), func(string, bindingChange) {})
	t.Cleanup(index.close)
	if err := index.ensure(context.Background(), true); !errors.Is(err, errBindingsUnavailable) {
		t.Fatalf("ensure = %v, want errBindingsUnavailable", err)
	}
}

// Once the feed recovers after "cannot read", the first fill reports every
// scope (their evaluations said "no namespaces"), and later changes are
// reported as usual.
func TestBindingIndex_RecoveryAfterUnreadableIsReported(t *testing.T) {
	pool := seededPool()
	pool.unreadable = true
	index, recorder := func() (*bindingIndex, *changeRecorder) {
		recorder := &changeRecorder{}
		index := newBindingIndex("c1", resourceRoleBindings, pool, time.Hour, testLogger(t), recorder.record)
		index.debounceAfter, index.maxDelay = 10*time.Millisecond, 50*time.Millisecond
		t.Cleanup(index.close)
		return index, recorder
	}()
	if err := index.ensure(context.Background(), true); !errors.Is(err, errBindingsUnreadable) {
		t.Fatalf("ensure = %v, want errBindingsUnreadable", err)
	}
	pool.current.recover()
	if err := index.ensure(context.Background(), true); err != nil {
		t.Fatalf("ensure after recovery: %v", err)
	}
	if recorder.count() != 1 || !recorder.last().all {
		t.Fatalf("reports = %d, want one for every scope", recorder.count())
	}
	if got := candidateNames(index, "vorpilot:dev"); !equal(got, []string{"team-a"}) {
		t.Fatalf("candidates after recovery = %v", got)
	}
	pool.setBinding(bindingObject("team-z", "dev", "1", "vorpilot:dev"))
	deadline := time.Now().Add(2 * time.Second)
	for recorder.count() < 2 {
		if time.Now().After(deadline) {
			t.Fatal("a change after the recovery was not reported")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// A sync keeps a binding whose event lands while it lists the cache — the
// listed snapshot does not have it yet.
func TestBindingIndex_SyncKeepsWhatCameDuringTheList(t *testing.T) {
	pool := seededPool()
	index, _ := newTestIndex(t, pool, time.Hour, time.Hour)
	pool.current.mu.Lock()
	pool.current.onList = func() {
		index.apply("team-n/late", bindingObject("team-n", "late", "1", "vorpilot:dev"))
	}
	pool.current.mu.Unlock()
	index.setNeedSync()
	if err := index.ensure(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	if got := candidateNames(index, "vorpilot:dev"); !equal(got, []string{"team-a", "team-n"}) {
		t.Fatalf("candidates = %v: the binding that came during the list was dropped", got)
	}
}

// A sync never rolls back what the handler applied after its snapshot: an
// update keeps its new groups, a deletion is not brought back.
func TestBindingIndex_SyncDoesNotRollBackTheHandler(t *testing.T) {
	pool := seededPool()
	index, _ := newTestIndex(t, pool, time.Hour, time.Hour)
	pool.current.mu.Lock()
	pool.current.onList = func() {
		// After the list was taken: team-a's binding now names another group,
		// and team-b's is deleted.
		index.apply("team-a/dev", bindingObject("team-a", "dev", "9", "vorpilot:other"))
		index.apply("team-b/ops", nil)
	}
	pool.current.mu.Unlock()
	index.setNeedSync()
	if err := index.ensure(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	if got := candidateNames(index, "vorpilot:dev"); len(got) != 0 {
		t.Fatalf("dev candidates = %v: the listed (older) binding rolled the update back", got)
	}
	if got := candidateNames(index, "vorpilot:other"); !equal(got, []string{"team-a"}) {
		t.Fatalf("other candidates = %v", got)
	}
	if got := candidateNames(index, "vorpilot:ops"); len(got) != 0 {
		t.Fatalf("ops candidates = %v: a deletion after the list was brought back", got)
	}
}

// Evaluations of a filled index whose feed is gone answer at once from the
// maps; they start one background run, which waits for a first list that
// never comes, and close cancels it rather than waiting.
func TestBindingIndex_BackgroundWaitBlocksNeitherCloseNorEvaluations(t *testing.T) {
	pool := seededPool()
	index, _ := newTestIndex(t, pool, time.Hour, time.Hour)
	pool.invalidate()
	pool.mu.Lock()
	pool.pending = true
	pool.mu.Unlock()
	acquiresBefore, _ := pool.stats()

	var evaluations sync.WaitGroup
	for i := 0; i < 8; i++ {
		evaluations.Add(1)
		go func() {
			defer evaluations.Done()
			if err := index.ensure(context.Background(), false); err != nil {
				t.Errorf("evaluation ensure = %v", err)
			}
		}()
	}
	answered := make(chan struct{})
	go func() {
		evaluations.Wait()
		close(answered)
	}()
	select {
	case <-answered:
	case <-time.After(time.Second):
		t.Fatal("an evaluation of a filled index waited for the feed")
	}
	if got := candidateNames(index, "vorpilot:dev"); !equal(got, []string{"team-a"}) {
		t.Fatalf("candidates = %v: the maps must keep serving", got)
	}
	deadline := time.Now().Add(2 * time.Second)
	for acquires, _ := pool.stats(); acquires == acquiresBefore; acquires, _ = pool.stats() {
		if time.Now().After(deadline) {
			t.Fatal("no background run took a new feed")
		}
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	if acquires, _ := pool.stats(); acquires != acquiresBefore+1 {
		t.Fatalf("%d feeds taken, want one background run", acquires-acquiresBefore)
	}

	closed := make(chan struct{})
	go func() {
		index.close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("close waited for background work instead of cancelling it")
	}
	deadline = time.Now().Add(2 * time.Second)
	for index.bgRunning.Load() {
		if time.Now().After(deadline) {
			t.Fatal("the background run outlived close")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// An invalidation that lands while a background run syncs is not lost: the
// run goes once more and takes the new feed.
func TestBindingIndex_InvalidationDuringABackgroundRunIsServed(t *testing.T) {
	pool := seededPool()
	index, _ := newTestIndex(t, pool, time.Hour, time.Hour)
	invalidated := make(chan struct{})
	feed := pool.feed()
	feed.mu.Lock()
	feed.onList = func() {
		pool.invalidate()
		index.invalidated()
		close(invalidated)
	}
	feed.mu.Unlock()
	index.setNeedSync()
	index.refreshInBackground()
	<-invalidated

	// Only a feed taken after the invalidation delivers this.
	pool.setBinding(bindingObject("team-z", "dev", "1", "vorpilot:dev"))
	waitCandidates(t, index, []string{"team-a", "team-z"}, "vorpilot:dev")
}

// A filled index whose new feed RBAC refuses answers "unreadable", as an
// empty one does, and the fill that ends it reports every scope.
func TestBindingIndex_FilledIndexReportsANewFeedRefused(t *testing.T) {
	pool := seededPool()
	index, recorder := newTestIndex(t, pool, 10*time.Millisecond, 50*time.Millisecond)
	pool.invalidate()
	pool.mu.Lock()
	pool.unreadable = true
	pool.mu.Unlock()
	index.invalidated()
	waitEnsure(t, index, errBindingsUnreadable)

	pool.feed().recover()
	waitEnsure(t, index, nil)
	waitAllReported(t, recorder, 1)
}

// A feed RBAC refuses after it synced keeps a frozen store: the index answers
// "unreadable" at once and does not rebuild from it.
func TestBindingIndex_FeedRefusedAfterSyncIsReported(t *testing.T) {
	pool := seededPool()
	index, recorder := newTestIndex(t, pool, 10*time.Millisecond, 50*time.Millisecond)
	pool.feed().refuse()
	if err := index.ensure(context.Background(), false); !errors.Is(err, errBindingsUnreadable) {
		t.Fatalf("evaluation ensure = %v, want errBindingsUnreadable", err)
	}
	index.setNeedSync()
	if err := index.ensure(context.Background(), true); !errors.Is(err, errBindingsUnreadable) {
		t.Fatalf("a sync rebuilt from a refused feed: %v", err)
	}

	pool.feed().recover()
	waitEnsure(t, index, nil)
	waitAllReported(t, recorder, 1)
}

// Every refusal episode, not only the first, ends with a report for every
// scope.
func TestBindingIndex_EveryRefusalEpisodeIsReported(t *testing.T) {
	pool := seededPool()
	index, recorder := newTestIndex(t, pool, 10*time.Millisecond, 50*time.Millisecond)
	for episode := 1; episode <= 2; episode++ {
		pool.invalidate()
		pool.mu.Lock()
		pool.unreadable = true
		pool.mu.Unlock()
		if err := index.ensure(context.Background(), true); !errors.Is(err, errBindingsUnreadable) {
			t.Fatalf("episode %d: ensure = %v, want errBindingsUnreadable", episode, err)
		}
		pool.mu.Lock()
		pool.unreadable = false
		pool.mu.Unlock()
		pool.feed().recover()
		if err := index.ensure(context.Background(), true); err != nil {
			t.Fatalf("episode %d: ensure after recovery = %v", episode, err)
		}
		waitAllReported(t, recorder, episode)
	}
}

// waitEnsure waits until an evaluation's ensure answers want.
func waitEnsure(t *testing.T, index *bindingIndex, want error) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		err := index.ensure(context.Background(), false)
		if errors.Is(err, want) || (want == nil && err == nil) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("ensure = %v, want %v", err, want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// waitAllReported waits until n reports for every scope came in.
func waitAllReported(t *testing.T, recorder *changeRecorder, n int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		recorder.mu.Lock()
		all := 0
		for _, change := range recorder.changes {
			if change.all {
				all++
			}
		}
		recorder.mu.Unlock()
		if all == n {
			return
		}
		if all > n || time.Now().After(deadline) {
			t.Fatalf("%d reports for every scope, want %d", all, n)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestBindingIndex_CloseGivesTheFeedBack(t *testing.T) {
	pool := seededPool()
	index, _ := newTestIndex(t, pool, time.Hour, time.Hour)
	index.close()
	index.close()
	if _, refs := pool.stats(); refs != 0 {
		t.Fatalf("%d feed references left after close", refs)
	}
	if err := index.ensure(context.Background(), true); !errors.Is(err, errScopeStopped) {
		t.Fatalf("ensure after close = %v", err)
	}
}
