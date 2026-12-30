// binding_fake_test.go — fakes of the RoleBinding feed and pool for the
// index and source tests: an "API" of RoleBindings, a feed
// that replays on registration and rebuilds its store on revive, and a pool
// with a current entry that can be suspended or invalidated.
package serverscope

import (
	"context"
	"sync"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/tools/cache"

	"vortilis.com/vorpilot/internal/kubernetes/informer"
)

// bindingObject builds a RoleBinding with Group subjects groups and one User
// and one ServiceAccount subject, which the index must ignore.
func bindingObject(namespace, name, resourceVersion string, groups ...string) *unstructured.Unstructured {
	subjects := []interface{}{
		map[string]interface{}{"kind": "User", "name": "vorpilot:dev"},
		map[string]interface{}{"kind": "ServiceAccount", "name": "default", "namespace": namespace},
	}
	for _, group := range groups {
		subjects = append(subjects, map[string]interface{}{"kind": "Group", "name": group})
	}
	obj := &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding", "subjects": subjects,
	}}
	obj.SetNamespace(namespace)
	obj.SetName(name)
	obj.SetResourceVersion(resourceVersion)
	return obj
}

type fakeReg struct{}

func (fakeReg) HasSynced() bool { return true }

func (fakeReg) HasSyncedChecker() cache.DoneChecker { return informer.SyncedChecker("fake feed") }

type fakeFeed struct {
	mu       sync.Mutex
	objects  map[string]*unstructured.Unstructured
	handlers map[*fakeReg]informer.EventHandler
	inError  bool
	// refused: the error is an RBAC refusal (else a failure for now).
	refused bool
	// synced: a first list came in; it stays, as client-go's HasSynced does,
	// through a later error.
	synced bool
	// onList, when set, runs once while ListCachedObjects lists — an event
	// landing between the list and the index's pass.
	onList func()
}

func newFakeFeed(objects map[string]*unstructured.Unstructured) *fakeFeed {
	feed := &fakeFeed{objects: map[string]*unstructured.Unstructured{}, handlers: map[*fakeReg]informer.EventHandler{}}
	for key, obj := range objects {
		feed.objects[key] = projectBindingSubjects(obj)
	}
	return feed
}

func (f *fakeFeed) AddEventHandlerWithRegistration(handler informer.EventHandler) (cache.ResourceEventHandlerRegistration, error) {
	f.mu.Lock()
	reg := &fakeReg{}
	f.handlers[reg] = handler
	objects := f.snapshotLocked()
	f.mu.Unlock()
	for _, obj := range objects {
		handler.OnAdd(obj)
	}
	return reg, nil
}

func (f *fakeFeed) RemoveEventHandler(registration cache.ResourceEventHandlerRegistration) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if reg, ok := registration.(*fakeReg); ok {
		delete(f.handlers, reg)
	}
	return nil
}

func (f *fakeFeed) ListCachedObjects() []interface{} {
	f.mu.Lock()
	out := make([]interface{}, 0, len(f.objects))
	for _, obj := range f.snapshotLocked() {
		out = append(out, obj)
	}
	hook := f.onList
	f.onList = nil
	f.mu.Unlock()
	if hook != nil {
		hook()
	}
	return out
}

func (f *fakeFeed) HasSynced() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.synced
}

func (f *fakeFeed) IsInError() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.inError
}

func (f *fakeFeed) RefusedByRBAC() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.inError && f.refused
}

// recover ends the feed's error: its list comes in.
func (f *fakeFeed) recover() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.inError = false
	f.synced = true
}

// refuse: RBAC now refuses the feed's re-list; its store stays as it was.
func (f *fakeFeed) refuse() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.inError, f.refused = true, true
}

func (f *fakeFeed) snapshotLocked() []*unstructured.Unstructured {
	out := make([]*unstructured.Unstructured, 0, len(f.objects))
	for _, obj := range f.objects {
		out = append(out, obj.DeepCopy())
	}
	return out
}

func (f *fakeFeed) handlerList() []informer.EventHandler {
	out := make([]informer.EventHandler, 0, len(f.handlers))
	for _, handler := range f.handlers {
		out = append(out, handler)
	}
	return out
}

// put stores obj and delivers Add or Update.
func (f *fakeFeed) put(obj *unstructured.Unstructured) {
	projected := projectBindingSubjects(obj)
	key := obj.GetNamespace() + "/" + obj.GetName()
	f.mu.Lock()
	old, existed := f.objects[key]
	f.objects[key] = projected
	handlers := f.handlerList()
	f.mu.Unlock()
	for _, handler := range handlers {
		if existed {
			handler.OnUpdate(old.DeepCopy(), projected.DeepCopy())
		} else {
			handler.OnAdd(projected.DeepCopy())
		}
	}
}

func (f *fakeFeed) remove(key string) {
	f.mu.Lock()
	old, existed := f.objects[key]
	delete(f.objects, key)
	handlers := f.handlerList()
	f.mu.Unlock()
	if !existed {
		return
	}
	for _, handler := range handlers {
		handler.OnDelete(old.DeepCopy())
	}
}

// resync delivers every object as an update to itself, like client-go's resync.
func (f *fakeFeed) resync() {
	f.mu.Lock()
	objects := f.snapshotLocked()
	handlers := f.handlerList()
	f.mu.Unlock()
	for _, handler := range handlers {
		for _, obj := range objects {
			handler.OnUpdate(obj, obj.DeepCopy())
		}
	}
}

// rebuild replaces the store with api, as a revive does, and replays it as
// Adds: deletions in between are not delivered.
func (f *fakeFeed) rebuild(api map[string]*unstructured.Unstructured) {
	f.mu.Lock()
	f.objects = map[string]*unstructured.Unstructured{}
	for key, obj := range api {
		f.objects[key] = projectBindingSubjects(obj)
	}
	objects := f.snapshotLocked()
	handlers := f.handlerList()
	f.mu.Unlock()
	for _, handler := range handlers {
		for _, obj := range objects {
			handler.OnAdd(obj)
		}
	}
}

type fakeBindingPool struct {
	mu          sync.Mutex
	api         map[string]*unstructured.Unstructured
	current     *fakeFeed
	running     bool
	isSuspended bool
	// unreadable: a new feed is refused by RBAC; failing: it fails otherwise;
	// pending: its first list never comes in.
	unreadable bool
	failing    bool
	pending    bool
	acquires   int
	refs       int
	// crb serves clusterrolebindings, separately (an evaluated
	// scope holds that index too), so the RoleBinding pool's API, feed and
	// counts stay its own; issued: the feeds this pool handed out.
	crb    *fakeBindingPool
	issued map[bindingFeed]bool
}

func newFakeBindingPool() *fakeBindingPool {
	return &fakeBindingPool{api: map[string]*unstructured.Unstructured{}, issued: map[bindingFeed]bool{}}
}

// clusterPool is the clusterrolebindings pool, created on first use.
func (p *fakeBindingPool) clusterPool() *fakeBindingPool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.crb == nil {
		p.crb = newFakeBindingPool()
	}
	return p.crb
}

// owner is the pool that issued feed: this one or its clusterrolebindings pool.
func (p *fakeBindingPool) owner(feed bindingFeed) *fakeBindingPool {
	p.mu.Lock()
	crb := p.crb
	p.mu.Unlock()
	if crb != nil {
		crb.mu.Lock()
		issued := crb.issued[feed]
		crb.mu.Unlock()
		if issued {
			return crb
		}
	}
	return p
}

func (p *fakeBindingPool) acquire(ctx context.Context, clusterID, resource string) (bindingFeed, error) {
	if resource == resourceClusterRoleBindings {
		return p.clusterPool().acquire(ctx, clusterID, resourceRoleBindings)
	}
	p.mu.Lock()
	p.acquires++
	p.refs++
	if p.current == nil {
		p.current = newFakeFeed(p.api)
		p.current.inError = p.unreadable || p.failing
		p.current.refused = p.unreadable
		p.current.synced = !p.current.inError && !p.pending
		p.running = true
		feed := p.current
		p.issued[feed] = true
		p.mu.Unlock()
		return feed, nil
	}
	revive := !p.running && !p.isSuspended
	if revive {
		p.running = true
	}
	feed, api := p.current, p.copyAPILocked()
	p.mu.Unlock()
	if revive {
		feed.rebuild(api)
	}
	return feed, nil
}

func (p *fakeBindingPool) state(feed bindingFeed) (bool, bool) {
	if owner := p.owner(feed); owner != p {
		return owner.state(feed)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if feed != bindingFeed(p.current) || p.current == nil {
		return false, false
	}
	return true, p.running
}

func (p *fakeBindingPool) release(feed bindingFeed) {
	if owner := p.owner(feed); owner != p {
		owner.release(feed)
		return
	}
	p.mu.Lock()
	p.refs--
	p.mu.Unlock()
}

func (p *fakeBindingPool) suspended(string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.isSuspended
}

func (p *fakeBindingPool) copyAPILocked() map[string]*unstructured.Unstructured {
	out := make(map[string]*unstructured.Unstructured, len(p.api))
	for key, obj := range p.api {
		out[key] = obj.DeepCopy()
	}
	return out
}

// setBinding changes the API; a running feed delivers it.
func (p *fakeBindingPool) setBinding(obj *unstructured.Unstructured) {
	p.mu.Lock()
	p.api[obj.GetNamespace()+"/"+obj.GetName()] = obj
	feed, running := p.current, p.running
	p.mu.Unlock()
	if feed != nil && running {
		feed.put(obj)
	}
}

func (p *fakeBindingPool) deleteBinding(namespace, name string) {
	key := namespace + "/" + name
	p.mu.Lock()
	delete(p.api, key)
	feed, running := p.current, p.running
	p.mu.Unlock()
	if feed != nil && running {
		feed.remove(key)
	}
}

// stop soft-holds the entry (suspended) or just stops it.
func (p *fakeBindingPool) stop(suspend bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.running = false
	p.isSuspended = suspend
}

// invalidate drops the current entry, as InvalidateCluster does.
func (p *fakeBindingPool) invalidate() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.current = nil
	p.running = false
}

// feed is the pool's current entry.
func (p *fakeBindingPool) feed() *fakeFeed {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.current
}

func (p *fakeBindingPool) stats() (acquires, refs int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.acquires, p.refs
}
