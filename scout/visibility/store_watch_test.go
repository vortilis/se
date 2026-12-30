// store_watch_test.go covers the Store read contract on a fake clientset:
// Watch from now with the name field selector, then Get; an unchanged Secret
// whose own version is past compaction; NotFound, Forbidden, watch loss, 410,
// Deleted, stale events, publication before signal, latest-wins coalescing
// and a clean Run shutdown.
package visibility

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/watch"
	k8stesting "k8s.io/client-go/testing"
)

const wantSelector = "metadata.name=scout-cluster-visibility"

func TestNewStore_Validation(t *testing.T) {
	api := newFakeAPI(t)
	good := testOptions()
	if _, err := NewStore(nil, testNamespace, good); err == nil {
		t.Error("nil clientset accepted")
	}
	if _, err := NewStore(api.cs, "", good); err == nil {
		t.Error("empty namespace accepted")
	}
	for _, bad := range []Options{
		{WatchRetryMax: time.Second, WriteTimeout: time.Second},
		{WatchRetryMin: time.Second, WatchRetryMax: time.Millisecond, WriteTimeout: time.Second},
		{WatchRetryMin: time.Millisecond, WatchRetryMax: time.Second},
	} {
		if _, err := NewStore(api.cs, testNamespace, bad); err == nil {
			t.Errorf("options %+v accepted", bad)
		}
	}
	store := newTestStore(t, api)
	if store.Snapshot().Loaded() {
		t.Error("a new store must start not loaded")
	}
}

func TestStore_WatchFromNowThenGetWithFieldSelector(t *testing.T) {
	api := newFakeAPI(t, policySecretObject("100", docWith(`"prod":{"provider":"direct","mode":"admin-only"}`)))
	feed := api.controlWatch()
	store := newTestStore(t, api)
	runStore(t, store)

	feed.opened(t)
	snapshot := store.Snapshot()
	if !snapshot.Loaded() || snapshot.Revision() != "100" {
		t.Fatalf("snapshot after Get: loaded=%t rev=%q", snapshot.Loaded(), snapshot.Revision())
	}
	if got := Decide(user, snapshot, directProd); got != OutcomeInvisible {
		t.Errorf("explicit admin-only not applied: %v", got)
	}
	if opts := feed.options(0); opts.FieldSelector != wantSelector || opts.ResourceVersion != "" {
		t.Errorf("watch options = %+v, want the selector and no resourceVersion", opts)
	}
}

// An unchanged Secret's own resourceVersion falls behind etcd compaction; a
// watch from it answers 410 every time. The store must not depend on it: one
// watch, kept open, no loop of 410s and Gets.
func TestStore_UnchangedSecretPastCompactionKeepsOneWatch(t *testing.T) {
	api := newFakeAPI(t, policySecretObject("100", docWith("")))
	var watches, expired atomic.Int32
	live := make(chan *watch.FakeWatcher, 4)
	api.cs.PrependWatchReactor("secrets", func(action k8stesting.Action) (bool, watch.Interface, error) {
		watches.Add(1)
		if rv := action.(k8stesting.WatchActionImpl).GetWatchRestrictions().ResourceVersion; rv != "" {
			expired.Add(1)
			return true, nil, apierrors.NewResourceExpired("too old resource version: " + rv)
		}
		watcher := watch.NewFake()
		live <- watcher
		return true, watcher, nil
	})
	store := newTestStore(t, api)
	runStore(t, store)

	select {
	case watcher := <-live:
		settle(watcher)
	case <-time.After(5 * time.Second):
		t.Fatalf("no working watch: %d watches, %d answered 410", watches.Load(), expired.Load())
	}
	gets := api.gets.Load()
	time.Sleep(10 * testOptions().WatchRetryMax)
	if expired.Load() != 0 || watches.Load() != 1 || api.gets.Load() != gets {
		t.Fatalf("watches=%d expired=%d gets %d→%d: the store loops instead of watching", watches.Load(), expired.Load(), gets, api.gets.Load())
	}
	if !store.Snapshot().Loaded() || store.Snapshot().Revision() != "100" {
		t.Fatalf("snapshot: loaded=%t rev=%q", store.Snapshot().Loaded(), store.Snapshot().Revision())
	}
}

func TestStore_NotFound_LoadsDefaultsAndWatchesWithoutRV(t *testing.T) {
	api := newFakeAPI(t)
	feed := api.controlWatch()
	store := newTestStore(t, api)
	runStore(t, store)

	feed.opened(t)
	snapshot := store.Snapshot()
	if !snapshot.Loaded() || snapshot.Revision() != "" {
		t.Fatalf("missing Secret: loaded=%t rev=%q", snapshot.Loaded(), snapshot.Revision())
	}
	if Decide(user, snapshot, directProd) != OutcomeVisible || Decide(user, snapshot, agentRC1) != OutcomeInvisible {
		t.Error("missing Secret must give the built-in defaults")
	}
	if opts := feed.options(0); opts.FieldSelector != wantSelector || opts.ResourceVersion != "" {
		t.Errorf("watch options = %+v", opts)
	}
}

func TestStore_ForbiddenGet_StaysNotLoadedAndRetries(t *testing.T) {
	api := newFakeAPI(t, policySecretObject("100", docWith("")))
	api.controlWatch()
	var forbid atomic.Bool
	forbid.Store(true)
	api.getFault = func() error {
		if forbid.Load() {
			return apierrors.NewForbidden(secretsGVR.GroupResource(), SecretName, errors.New("rbac"))
		}
		return nil
	}
	store := newTestStore(t, api)
	runStore(t, store)

	waitFor(t, "backoff retries", func() bool { return api.gets.Load() >= 3 })
	if store.Snapshot().Loaded() {
		t.Fatal("Forbidden must leave the policy not loaded")
	}
	if got := Decide(user, store.Snapshot(), directProd); got != OutcomeNotLoaded {
		t.Fatalf("non-admin while Forbidden: %v", got)
	}
	if got := Decide(admin, store.Snapshot(), directProd); got != OutcomeVisible {
		t.Fatalf("admin while Forbidden: %v", got)
	}

	forbid.Store(false)
	waitFor(t, "the recovered Get to load the policy", func() bool { return store.Snapshot().Loaded() })
}

func TestStore_ForbiddenWatch_KeepsSnapshotAndBacksOff(t *testing.T) {
	api := newFakeAPI(t, policySecretObject("100", docWith(`"prod":{"provider":"direct","mode":"admin-only"}`)))
	var watches atomic.Int32
	api.cs.PrependWatchReactor("secrets", func(k8stesting.Action) (bool, watch.Interface, error) {
		watches.Add(1)
		return true, nil, apierrors.NewForbidden(secretsGVR.GroupResource(), SecretName, errors.New("no watch"))
	})
	store := newTestStore(t, api)
	runStore(t, store)

	waitFor(t, "watch retries", func() bool { return watches.Load() >= 3 })
	snapshot := store.Snapshot()
	if !snapshot.Loaded() || snapshot.Revision() != "100" {
		t.Fatalf("a failing watch must keep the Get snapshot: loaded=%t rev=%q", snapshot.Loaded(), snapshot.Revision())
	}
}

func TestStore_WatchLoss_KeepsSnapshotUntilReread(t *testing.T) {
	api := newFakeAPI(t, policySecretObject("100", docWith(`"prod":{"provider":"direct","mode":"admin-only"}`)))
	feed := api.controlWatch()
	var failGets atomic.Bool
	api.getFault = func() error {
		if failGets.Load() {
			return apierrors.NewInternalError(errors.New("apiserver down"))
		}
		return nil
	}
	store := newTestStore(t, api)
	runStore(t, store)

	first := feed.opened(t)
	before := store.Snapshot()
	failGets.Store(true)
	getsBefore := api.gets.Load()
	first.Stop() // the server drops the watch

	waitFor(t, "re-Get attempts", func() bool { return api.gets.Load() >= getsBefore+2 })
	if store.Snapshot() != before {
		t.Fatal("watch loss must keep the published snapshot")
	}

	failGets.Store(false)
	feed.next(t)
	if opts := feed.options(1); opts.FieldSelector != wantSelector || opts.ResourceVersion != "" {
		t.Errorf("re-watch options = %+v", opts)
	}
}

func TestStore_ExpiredWatchEvent_ReGets(t *testing.T) {
	api := newFakeAPI(t, policySecretObject("100", docWith("")))
	feed := api.controlWatch()
	store := newTestStore(t, api)
	runStore(t, store)

	first := feed.opened(t)
	getsBefore := api.gets.Load()
	gone := apierrors.NewResourceExpired("too old resource version")
	first.Error(&gone.ErrStatus)

	feed.opened(t)
	if api.gets.Load() <= getsBefore {
		t.Fatal("410 must be followed by a fresh Get")
	}
	if store.Snapshot().Revision() != "100" {
		t.Fatalf("snapshot after 410: %q", store.Snapshot().Revision())
	}
}

func TestStore_ExpiredWatchOpen_ReGets(t *testing.T) {
	api := newFakeAPI(t, policySecretObject("100", docWith("")))
	var watches atomic.Int32
	api.cs.PrependWatchReactor("secrets", func(k8stesting.Action) (bool, watch.Interface, error) {
		watches.Add(1)
		return true, nil, apierrors.NewGone("gone")
	})
	store := newTestStore(t, api)
	runStore(t, store)

	waitFor(t, "Get after each 410", func() bool { return watches.Load() >= 2 && api.gets.Load() >= 2 })
}

func TestStore_Deleted_LoadsDefaults(t *testing.T) {
	api := newFakeAPI(t, policySecretObject("100", docWith(`"prod":{"provider":"direct","mode":"admin-only"}`)))
	feed := api.controlWatch()
	store := newTestStore(t, api)
	runStore(t, store)

	watcher := feed.opened(t)
	signal, cancel := store.Subscribe()
	defer cancel()
	watcher.Delete(policySecretObject("101", ""))
	settle(watcher)

	snapshot := store.Snapshot()
	if !snapshot.Loaded() || snapshot.Revision() != "" || len(snapshot.Entries()) != 0 {
		t.Fatalf("after Deleted: loaded=%t rev=%q entries=%d", snapshot.Loaded(), snapshot.Revision(), len(snapshot.Entries()))
	}
	if Decide(user, snapshot, directProd) != OutcomeVisible {
		t.Error("after Deleted the direct default applies")
	}
	if pending(signal) != 1 {
		t.Error("Deleted must signal")
	}
}

func TestStore_StaleDeleteAfterNewerState_Dropped(t *testing.T) {
	api := newFakeAPI(t, policySecretObject("100", docWith("")))
	feed := api.controlWatch()
	store := newTestStore(t, api)
	runStore(t, store)

	watcher := feed.opened(t)
	watcher.Modify(policySecretObject("120", docWith(`"prod":{"provider":"direct","mode":"admin-only"}`)))
	watcher.Delete(policySecretObject("110", "")) // an older incarnation's deletion
	settle(watcher)
	if store.Snapshot().Revision() != "120" {
		t.Fatalf("stale deletion applied: rev=%q", store.Snapshot().Revision())
	}
}

func TestStore_WatchEvents_NewerAppliedNotNewerDropped(t *testing.T) {
	api := newFakeAPI(t, policySecretObject("100", docWith("")))
	feed := api.controlWatch()
	store := newTestStore(t, api)
	runStore(t, store)

	watcher := feed.opened(t)
	signal, cancel := store.Subscribe()
	defer cancel()

	watcher.Modify(policySecretObject("101", docWith(`"prod":{"provider":"direct","mode":"admin-only"}`)))
	settle(watcher)
	if store.Snapshot().Revision() != "101" || pending(signal) != 1 {
		t.Fatalf("newer event: rev=%q pending=%d", store.Snapshot().Revision(), pending(signal))
	}
	drain(signal)

	watcher.Modify(policySecretObject("101", docWith("")))
	watcher.Modify(policySecretObject("99", docWith("")))
	watcher.Add(&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "other", Namespace: testNamespace, ResourceVersion: "500"}})
	settle(watcher)
	if store.Snapshot().Revision() != "101" || pending(signal) != 0 {
		t.Fatalf("same / older / foreign events must be dropped: rev=%q pending=%d", store.Snapshot().Revision(), pending(signal))
	}
}

func TestStore_UnreadableDocumentPublishedFailClosed(t *testing.T) {
	api := newFakeAPI(t, policySecretObject("100", `{"schemaVersion":2,"clusters":{}}`))
	feed := api.controlWatch()
	store := newTestStore(t, api)
	runStore(t, store)

	feed.opened(t)
	snapshot := store.Snapshot()
	if !snapshot.Loaded() || !errors.Is(snapshot.Unreadable(), ErrDocumentUnreadable) {
		t.Fatalf("unreadable document: loaded=%t unreadable=%v", snapshot.Loaded(), snapshot.Unreadable())
	}
	if Decide(user, snapshot, directProd) != OutcomeInvisible {
		t.Error("unreadable document must close direct clusters to non-admins")
	}
}

func TestStore_SignalsCoalesceLatestWins(t *testing.T) {
	api := newFakeAPI(t, policySecretObject("100", docWith("")))
	feed := api.controlWatch()
	store := newTestStore(t, api)
	runStore(t, store)

	watcher := feed.opened(t)
	signal, cancel := store.Subscribe()
	defer cancel()
	for _, rv := range []string{"101", "102", "103"} {
		watcher.Modify(policySecretObject(rv, docWith("")))
	}
	settle(watcher)
	if pending(signal) != 1 {
		t.Fatalf("three publications must coalesce into one pending signal, got %d", pending(signal))
	}
	<-signal
	if store.Snapshot().Revision() != "103" {
		t.Fatalf("signal must expose the latest snapshot, got %q", store.Snapshot().Revision())
	}
}

func TestStore_SnapshotPublishedBeforeSignal(t *testing.T) {
	api := newFakeAPI(t, policySecretObject("100", docWith("")))
	feed := api.controlWatch()
	store := newTestStore(t, api)
	runStore(t, store)

	watcher := feed.opened(t)
	signal, cancel := store.Subscribe()
	defer cancel()
	seen := make(chan string, 1)
	go func() {
		<-signal
		seen <- store.Snapshot().Revision()
	}()
	watcher.Modify(policySecretObject("101", docWith("")))
	select {
	case rev := <-seen:
		if rev != "101" {
			t.Fatalf("signaled before publication: saw %q", rev)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no signal")
	}
}

func TestStore_SubscribeCancelStopsSignals(t *testing.T) {
	api := newFakeAPI(t, policySecretObject("100", docWith("")))
	feed := api.controlWatch()
	store := newTestStore(t, api)
	runStore(t, store)

	watcher := feed.opened(t)
	signal, cancel := store.Subscribe()
	cancel()
	cancel() // idempotent
	watcher.Modify(policySecretObject("101", docWith("")))
	settle(watcher)
	if pending(signal) != 0 {
		t.Fatal("cancelled subscription still signaled")
	}
	store.mu.Lock()
	left := len(store.subscribers)
	store.mu.Unlock()
	if left != 0 {
		t.Fatalf("subscriber not removed: %d left", left)
	}
}

func TestStore_RunReturnsOnCancelAndRejectsSecondRun(t *testing.T) {
	api := newFakeAPI(t)
	feed := api.controlWatch()
	store := newTestStore(t, api)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		store.Run(ctx)
	}()
	feed.next(t)

	second := make(chan struct{})
	go func() {
		defer close(second)
		store.Run(ctx)
	}()
	select {
	case <-second:
	case <-time.After(5 * time.Second):
		t.Fatal("a second concurrent Run must return at once")
	}

	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after cancel")
	}
}

func TestStore_RunReturnsOnCancelDuringBackoff(t *testing.T) {
	api := newFakeAPI(t)
	api.getFault = func() error { return apierrors.NewInternalError(errors.New("down")) }
	store, err := NewStore(api.cs, testNamespace, Options{WatchRetryMin: time.Hour, WatchRetryMax: time.Hour, WriteTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		store.Run(ctx)
	}()
	waitFor(t, "first Get", func() bool { return api.gets.Load() >= 1 })
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return while backing off")
	}
}

func TestStore_NextBackoffCapped(t *testing.T) {
	store := &Store{opts: Options{WatchRetryMin: time.Second, WatchRetryMax: 30 * time.Second}}
	steps := []time.Duration{time.Second}
	for i := 0; i < 6; i++ {
		steps = append(steps, store.nextBackoff(steps[len(steps)-1]))
	}
	want := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second, 30 * time.Second, 30 * time.Second}
	for i := range want {
		if steps[i] != want[i] {
			t.Fatalf("backoff steps = %v, want %v", steps, want)
		}
	}
}

func TestIsExpired(t *testing.T) {
	if !isExpired(apierrors.NewResourceExpired("x")) || !isExpired(apierrors.NewGone("x")) {
		t.Error("410 variants not recognized")
	}
	if isExpired(apierrors.NewForbidden(secretsGVR.GroupResource(), SecretName, errors.New("x"))) || isExpired(errors.New("x")) {
		t.Error("non-410 recognized as expired")
	}
}
