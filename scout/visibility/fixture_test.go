// fixture_test.go builds the fake Kubernetes API the Store tests run against.
//
// client-go's fake tracker neither stamps resourceVersion nor enforces
// optimistic concurrency, so create/update reactors (PrependReactor, as in
// licensing/validator_test.go) stamp a monotonically increasing RV and answer
// Conflict on a stale one. A controllable watch (watchFeed) hands
// each Watch call a test-driven watch.FakeWatcher: its unbuffered channel
// makes "the store has handled event N" observable by sending event N+1.
package visibility

import (
	"context"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8sruntime "k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

const testNamespace = "scout-system"

var secretsGVR = corev1.SchemeGroupVersion.WithResource("secrets")

// fakeAPI is a fake clientset with RV stamping and CAS on secrets.
type fakeAPI struct {
	cs      *fake.Clientset
	rv      atomic.Uint64
	gets    atomic.Int32
	updates atomic.Int32
	creates atomic.Int32

	// getFault, when set (before the store runs), may fail a counted Get.
	getFault func() error
}

func newFakeAPI(t *testing.T, objects ...*corev1.Secret) *fakeAPI {
	t.Helper()
	api := &fakeAPI{cs: fake.NewClientset()}
	api.rv.Store(1000)
	for _, obj := range objects {
		if err := api.cs.Tracker().Add(obj); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
	api.cs.PrependReactor("get", "secrets", func(k8stesting.Action) (bool, k8sruntime.Object, error) {
		api.gets.Add(1)
		if api.getFault != nil {
			if err := api.getFault(); err != nil {
				return true, nil, err
			}
		}
		return false, nil, nil
	})
	api.cs.PrependReactor("create", "secrets", api.create)
	api.cs.PrependReactor("update", "secrets", api.update)
	return api
}

func (a *fakeAPI) nextRV() string { return strconv.FormatUint(a.rv.Add(1), 10) }

func (a *fakeAPI) create(action k8stesting.Action) (bool, k8sruntime.Object, error) {
	a.creates.Add(1)
	obj := action.(k8stesting.CreateAction).GetObject().(*corev1.Secret).DeepCopy()
	obj.ResourceVersion = a.nextRV()
	if err := a.cs.Tracker().Create(secretsGVR, obj, action.GetNamespace()); err != nil {
		return true, nil, err
	}
	return true, obj, nil
}

func (a *fakeAPI) update(action k8stesting.Action) (bool, k8sruntime.Object, error) {
	a.updates.Add(1)
	obj := action.(k8stesting.UpdateAction).GetObject().(*corev1.Secret).DeepCopy()
	stored, err := a.cs.Tracker().Get(secretsGVR, action.GetNamespace(), obj.Name)
	if err != nil {
		return true, nil, err
	}
	if stored.(*corev1.Secret).ResourceVersion != obj.ResourceVersion {
		return true, nil, apierrors.NewConflict(secretsGVR.GroupResource(), obj.Name, nil)
	}
	obj.ResourceVersion = a.nextRV()
	if err := a.cs.Tracker().Update(secretsGVR, obj, action.GetNamespace()); err != nil {
		return true, nil, err
	}
	return true, obj, nil
}

// stored returns the Secret as the API holds it (nil when absent).
func (a *fakeAPI) stored(t *testing.T) *corev1.Secret {
	t.Helper()
	obj, err := a.cs.Tracker().Get(secretsGVR, testNamespace, SecretName)
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		t.Fatalf("tracker get: %v", err)
	}
	return obj.(*corev1.Secret)
}

// externalUpdate rewrites the document as another writer would (new RV).
func (a *fakeAPI) externalUpdate(t *testing.T, doc string) *corev1.Secret {
	t.Helper()
	current := a.stored(t).DeepCopy()
	current.Data = map[string][]byte{DataKey: []byte(doc)}
	updated, err := a.cs.CoreV1().Secrets(testNamespace).Update(context.Background(), current, metav1.UpdateOptions{})
	if err != nil {
		t.Fatalf("external update: %v", err)
	}
	return updated
}

func policySecretObject(rv, doc string) *corev1.Secret {
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: SecretName, Namespace: testNamespace, ResourceVersion: rv},
		Data:       map[string][]byte{DataKey: []byte(doc)},
	}
}

// watchFeed replaces the tracker watch with test-driven FakeWatchers.
type watchFeed struct {
	mu       sync.Mutex
	opts     []metav1.ListOptions
	watchers chan *watch.FakeWatcher
}

func (a *fakeAPI) controlWatch() *watchFeed {
	feed := &watchFeed{watchers: make(chan *watch.FakeWatcher, 16)}
	a.cs.PrependWatchReactor("secrets", func(action k8stesting.Action) (bool, watch.Interface, error) {
		restrictions := action.(k8stesting.WatchActionImpl).GetWatchRestrictions()
		feed.mu.Lock()
		feed.opts = append(feed.opts, metav1.ListOptions{
			FieldSelector:   restrictions.Fields.String(),
			ResourceVersion: restrictions.ResourceVersion,
		})
		feed.mu.Unlock()
		watcher := watch.NewFake()
		feed.watchers <- watcher
		return true, watcher, nil
	})
	return feed
}

// next waits for the store's next Watch call.
func (f *watchFeed) next(t *testing.T) *watch.FakeWatcher {
	t.Helper()
	select {
	case watcher := <-f.watchers:
		return watcher
	case <-time.After(5 * time.Second):
		t.Fatal("store did not open a watch")
		return nil
	}
}

// opened waits for the store's next Watch call and for the Get that follows
// it: the store reads the watch only once the Get is applied, so a settled
// bookmark proves both. Only for a watch whose Get succeeds (a failed Get
// stops the watcher).
func (f *watchFeed) opened(t *testing.T) *watch.FakeWatcher {
	t.Helper()
	watcher := f.next(t)
	settle(watcher)
	return watcher
}

func (f *watchFeed) options(i int) metav1.ListOptions {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.opts[i]
}

// settle returns once the store has fully handled every earlier event: the
// FakeWatcher channel is unbuffered and the store receives the next event only
// after handling the previous one, so a received no-op bookmark proves it.
func settle(watcher *watch.FakeWatcher) {
	watcher.Action(watch.Bookmark, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: SecretName}})
}

func testOptions() Options {
	return Options{WatchRetryMin: 5 * time.Millisecond, WatchRetryMax: 20 * time.Millisecond, WriteTimeout: time.Second}
}

func newTestStore(t *testing.T, api *fakeAPI) *Store {
	t.Helper()
	store, err := NewStore(api.cs, testNamespace, testOptions())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	return store
}

// runStore starts Run and stops it (waiting for return) at cleanup.
func runStore(t *testing.T, store *Store) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		store.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("Run did not return after cancel")
		}
	})
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

// pending reports how many signals are queued (0 or 1) without blocking.
func pending(signal <-chan struct{}) int { return len(signal) }

func drain(signal <-chan struct{}) {
	select {
	case <-signal:
	default:
	}
}
