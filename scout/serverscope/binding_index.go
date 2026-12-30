// binding_index.go — bindingIndex: one Server cluster's RoleBindings reduced to
// "which namespaces bind which groups". A Server scope asks the authorizer only
// in namespaces where a RoleBinding names one of its groups (as impersonated,
// mapped) or every authenticated user — a binding only says where to ask; the
// SelfSubjectRulesReview there decides, and the API server authorizes every
// read. Cluster-wide bindings show in the scope's baseline review instead.
//
// The source is a projection entry of the informer pool, read with Scout's own
// credential, whose store keeps only names and group subjects.
// The index keeps its own maps, per object, so it serves while
// the entry is soft-held, survives a revive's replay, and is reconciled with
// the cache after every new feed and on a TTL. An RBAC refusal of Scout's
// credential is answered as such, filled maps or not. A change debounced per
// cluster is reported once to the source (source.go), which tells the core's
// registry and the informer identities' listeners.
//
// Lock order: the source never calls the index under s.mu; the index calls
// the source (onChange) without its own locks.
package serverscope

import (
	"context"
	"errors"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/tools/cache"

	"vortilis.com/vorpilot/internal/enterprise/syntheticusers"
	"vortilis.com/vorpilot/internal/kubernetes/access"
	"vortilis.com/vorpilot/internal/kubernetes/informer"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// authenticatedGroup is the group Kubernetes adds to every authenticated
// request, an impersonated one included.
const authenticatedGroup = "system:authenticated"

// Debounce of RoleBinding changes per cluster: a burst (a namespace created
// with its bindings, a Helm release) is reported once, at the latest
// bindingMaxDelay after its first change.
const (
	bindingDebounce = 2 * time.Second
	bindingMaxDelay = 10 * time.Second
)

// errBindingsUnreadable: RBAC refuses Scout's own credential the list of
// RoleBindings — a configuration problem, reported in the scope as
// problemBindings.
var errBindingsUnreadable = errors.New("rolebindings cannot be listed with Scout's credential")

// errScopeStopped: the index (or its source) is closed — as the core's scope
// says it, the evaluation that asked gets it.
var errScopeStopped = errors.New("access scope stopped")

// errBindingsUnavailable: the RoleBinding feed fails for another reason (the
// API server, the network) — the evaluation fails now and is retried: it
// is an access.ErrSourceUnavailable.
var errBindingsUnavailable error = sourceUnavailable("rolebindings are not available right now")

// sourceUnavailable is a message that counts as access.ErrSourceUnavailable,
// so the core retries it without the message changing.
type sourceUnavailable string

func (e sourceUnavailable) Error() string        { return string(e) }
func (e sourceUnavailable) Is(target error) bool { return target == access.ErrSourceUnavailable }

// problemBindings is the scope Problem for errBindingsUnreadable on a direct
// cluster; problemAgentBindings on an agent cluster, where the agent's access
// identity reads them and the agent chart grants that.
const (
	problemBindings      = "Scout cannot read RoleBindings in this cluster; allow its ServiceAccount to list and watch them"
	problemAgentBindings = "The agent of this cluster cannot read RoleBindings; upgrade the agent to the hub's version"
)

// bindingFeed is what the index reads from its pool entry.
type bindingFeed interface {
	AddEventHandlerWithRegistration(informer.EventHandler) (cache.ResourceEventHandlerRegistration, error)
	RemoveEventHandler(cache.ResourceEventHandlerRegistration) error
	ListCachedObjects() []interface{}
	HasSynced() bool
	IsInError() bool
	// RefusedByRBAC: the feed's error is an RBAC refusal.
	RefusedByRBAC() bool
}

// Resources an index can be fed from.
const (
	resourceRoleBindings        = "rolebindings"
	resourceClusterRoleBindings = "clusterrolebindings"
)

// bindingPool is what the index needs from the informer pool (poolBindings in
// production, a fake in tests).
type bindingPool interface {
	acquire(ctx context.Context, clusterID, resource string) (bindingFeed, error)
	// state: the feed is still the pool's entry (current) and its reflector runs.
	state(feed bindingFeed) (current, running bool)
	release(feed bindingFeed)
	suspended(clusterID string) bool
}

// poolBindings adapts *informer.InformerPool.
type poolBindings struct{ pool *informer.InformerPool }

func (p poolBindings) acquire(ctx context.Context, clusterID, resource string) (bindingFeed, error) {
	return p.pool.AcquireProjection(ctx, clusterID, resource, "subjects", projectBindingSubjects)
}

func (p poolBindings) state(feed bindingFeed) (bool, bool) {
	return p.pool.EntryState(feed.(*informer.ManagedInformer))
}

func (p poolBindings) release(feed bindingFeed) {
	_ = p.pool.ReleaseInformer(feed.(*informer.ManagedInformer))
}

func (p poolBindings) suspended(clusterID string) bool { return p.pool.IsSuspended(clusterID) }

// bindingEntry is one binding as the index knows it (namespace "" for a
// ClusterRoleBinding).
type bindingEntry struct {
	namespace       string
	resourceVersion string
	groups          map[string]struct{}
	users           map[string]struct{}
	// gen: the index generation that last changed the entry; a
	// reconciliation removes only entries older than its snapshot.
	gen int64
}

// bindingChange is what a debounced batch of changes touched; all: every
// scope of the cluster (the index became readable after it was not); users:
// the User subjects (the personal informer keys); firstFill: the index's first
// list is in — nothing changed, but what was decided without it may be stale.
type bindingChange struct {
	groups     map[string]struct{}
	users      map[string]struct{}
	namespaces map[string]struct{}
	all        bool
	firstFill  bool
}

func newBindingChange() bindingChange {
	return bindingChange{groups: map[string]struct{}{}, users: map[string]struct{}{}, namespaces: map[string]struct{}{}}
}

type bindingIndex struct {
	clusterID string
	// resource: rolebindings or clusterrolebindings.
	resource string
	pool     bindingPool
	logger   *logpkg.Logger
	ttl      time.Duration
	onChange func(clusterID string, change bindingChange)
	// debounceAfter, maxDelay: bindingDebounce and bindingMaxDelay unless the
	// source sets others (tests). Set before use, never changed.
	debounceAfter, maxDelay time.Duration

	// acquireMu serializes taking and syncing a feed; never held with mu while
	// calling out.
	acquireMu sync.Mutex
	// bgCtx bounds the background work (refreshInBackground: after
	// invalidation, on the tick, for an evaluation of a filled index); close
	// cancels it before it waits for acquireMu. bgRunning keeps
	// that work one at a time; bgAgain: a request the running work has not
	// served yet.
	bgCtx     context.Context
	bgCancel  context.CancelFunc
	bgRunning atomic.Bool
	bgAgain   atomic.Bool

	mu      sync.Mutex
	feed    bindingFeed
	reg     cache.ResourceEventHandlerRegistration
	objects map[string]bindingEntry
	byGroup map[string]map[string]int
	byUser  map[string]map[string]int
	gen     int64
	// subjectsGen moves whenever a subject starts or stops being named in a
	// namespace (byGroup / byUser membership), not on every resync: an
	// informer identity computed at one value is stale once it moves.
	subjectsGen int64
	// deletedAt: during a sync, when each key was deleted.
	deletedAt map[string]int64
	// refs: attached scopes and subject holds of the cluster using the
	// index; guarded by the source's s.mu, not mu.
	refs     int
	closed   bool
	warnedAt time.Time
	// warnedGroupsetAt rate-limits warnReservedBindingLocked.
	warnedGroupsetAt time.Time
	// needSync: the maps must be (re)built from the feed's cache once it is
	// synced — a new feed, a revived one, a first list that has not come in,
	// a refusal (its store is frozen; the rebuild comes once it reads again).
	needSync bool
	// filled: a first list is in. Until then nothing is reported: the
	// evaluation that took the index reads it anyway. unreadableSeen: a feed
	// was refused by RBAC since the last fill — evaluations of the filled
	// index get errBindingsUnreadable, and the next fill reports
	// every scope of the cluster.
	filled         bool
	unreadableSeen bool

	pending      bindingChange
	debounce     *time.Timer
	firstPending time.Time
	tick         *time.Timer
}

func newBindingIndex(clusterID, resource string, pool bindingPool, ttl time.Duration, logger *logpkg.Logger, onChange func(string, bindingChange)) *bindingIndex {
	bgCtx, bgCancel := context.WithCancel(context.Background())
	return &bindingIndex{
		clusterID: clusterID, resource: resource, pool: pool, logger: logger, ttl: ttl, onChange: onChange,
		debounceAfter: bindingDebounce, maxDelay: bindingMaxDelay,
		bgCtx: bgCtx, bgCancel: bgCancel,
		objects: make(map[string]bindingEntry),
		byGroup: make(map[string]map[string]int), byUser: make(map[string]map[string]int),
		pending: newBindingChange(),
	}
}

// ensure makes the index serve: a live feed whose store is synced into the
// maps, within ctx. A feed the pool no longer holds (InvalidateCluster) is
// replaced; a soft-held one (SuspendCluster, expired credentials) is not
// revived — the index serves its maps until the cluster resumes.
// errBindingsUnreadable when RBAC refuses the feed, errBindingsUnavailable when
// it fails otherwise.
//
// An evaluation (wait=false) of a filled index never waits for a feed: it
// answers at once — from the maps, or errBindingsUnreadable while Scout's
// credential is refused — and whatever the feed needs — a new
// one, a revive, a rebuild — runs in the background, one at a time.
// Only the first fill is waited for.
func (b *bindingIndex) ensure(ctx context.Context, wait bool) error {
	if !wait {
		if served, err := b.serveFilled(); served {
			return err
		}
	}
	b.acquireMu.Lock()
	defer b.acquireMu.Unlock()
	return b.ensureLocked(ctx)
}

// serveFilled answers an evaluation without waiting when the index is filled
// (or closed): the maps, or the refusal; the feed's work goes to the
// background. served=false: the first fill is still to be waited for.
func (b *bindingIndex) serveFilled() (served bool, err error) {
	b.mu.Lock()
	filled, closed := b.filled, b.closed
	b.mu.Unlock()
	if closed {
		return true, errScopeStopped
	}
	if !filled {
		return false, nil
	}
	unreadable := b.unreadable() // first: a refusal it records needs a rebuild
	if b.needsWork() {
		b.refreshInBackground()
	}
	if unreadable {
		return true, errBindingsUnreadable
	}
	return true, nil
}

// needsWork: the feed is gone, stopped while the cluster is not soft-held, or
// the maps await a rebuild.
func (b *bindingIndex) needsWork() bool {
	b.mu.Lock()
	feed, needSync := b.feed, b.needSync
	b.mu.Unlock()
	if feed == nil || needSync {
		return true
	}
	current, running := b.pool.state(feed)
	return !current || (!running && !b.pool.suspended(b.clusterID))
}

// refreshInBackground runs ensure in the background, bounded and cancelled by
// close. One run at a time: a request that comes while one runs makes it run
// once more when done — the run may have looked at the feed before an
// invalidation. Requests coalesce; nothing loops on its own.
func (b *bindingIndex) refreshInBackground() {
	b.bgAgain.Store(true)
	if !b.bgRunning.CompareAndSwap(false, true) {
		return
	}
	go b.runBackground()
}

// runBackground serves the requests refreshInBackground left, until none is
// left or the index closes.
func (b *bindingIndex) runBackground() {
	for {
		for b.bgCtx.Err() == nil && b.bgAgain.Swap(false) {
			b.refreshOnce()
		}
		b.bgRunning.Store(false)
		// A request between the last Swap and the Store saw a run going and left
		// itself to it: take it back unless another goroutine already has.
		if b.bgCtx.Err() != nil || !b.bgAgain.Load() || !b.bgRunning.CompareAndSwap(false, true) {
			return
		}
	}
}

// refreshOnce is one background ensure. A refusal is not logged here:
// warnUnreadable has said it, and evaluations answer it as a Problem.
func (b *bindingIndex) refreshOnce() {
	ctx, cancel := context.WithTimeout(b.bgCtx, time.Minute)
	defer cancel()
	err := b.ensure(ctx, true)
	if err != nil && !errors.Is(err, errScopeStopped) && !errors.Is(err, context.Canceled) &&
		!errors.Is(err, errBindingsUnreadable) {
		b.logger.TypedWithFields(logpkg.LogTypeKubernetes, map[string]any{
			"cluster": b.clusterID, "error": err.Error(),
		}).Debug("Access scope: RoleBinding index not refreshed; the maps keep serving, retried on next use")
	}
}

// ensureLocked is ensure's work. Requires acquireMu.
func (b *bindingIndex) ensureLocked(ctx context.Context) error {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return errScopeStopped
	}
	feed, reg := b.feed, b.reg
	b.mu.Unlock()

	if feed != nil {
		current, running := b.pool.state(feed)
		switch {
		case current && running:
		case current && b.pool.suspended(b.clusterID):
			return nil
		case current:
			// Stopped but not soft-held (the cluster resumed): re-acquiring the
			// same entry revives it in place; the handler stays registered.
			// The maps are rebuilt from the new store (deletions in between).
			if revived, err := b.pool.acquire(ctx, b.clusterID, b.resource); err == nil {
				b.pool.release(revived)
			}
			b.setNeedSync()
		default:
			b.dropFeed(feed, reg)
			feed = nil
		}
	}
	if feed == nil {
		var err error
		if feed, err = b.takeFeed(ctx); err != nil {
			return err
		}
	}
	if err := b.feedReady(ctx, feed); err != nil {
		return err
	}
	b.mu.Lock()
	rebuild := b.needSync
	b.mu.Unlock()
	if rebuild {
		b.syncFromFeed(feed)
	}
	return nil
}

func (b *bindingIndex) setNeedSync() {
	b.mu.Lock()
	b.needSync = true
	b.mu.Unlock()
}

// takeFeed acquires a new feed and registers the handler. Requires acquireMu.
func (b *bindingIndex) takeFeed(ctx context.Context) (bindingFeed, error) {
	feed, err := b.pool.acquire(ctx, b.clusterID, b.resource)
	if err != nil {
		return nil, err
	}
	reg, err := feed.AddEventHandlerWithRegistration(&bindingHandler{index: b, feed: feed})
	if err != nil {
		b.pool.release(feed)
		return nil, err
	}
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		_ = feed.RemoveEventHandler(reg)
		b.pool.release(feed)
		return nil, errScopeStopped
	}
	b.feed, b.reg = feed, reg
	b.needSync = true
	b.armTickLocked()
	b.mu.Unlock()
	return feed, nil
}

// feedReady waits until the feed's store is synced; a feed in error answers
// at once — a configuration problem when RBAC refuses it, a failure for now
// otherwise.
func (b *bindingIndex) feedReady(ctx context.Context, feed bindingFeed) error {
	for {
		// A refusal first: a feed refused after it synced keeps a frozen store,
		// and rebuilding from it would hide the refusal.
		if b.refused(feed) {
			return errBindingsUnreadable
		}
		if feed.HasSynced() {
			return nil
		}
		if feed.IsInError() {
			return errBindingsUnavailable
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// syncFromFeed builds the maps from the feed's synced store, against the
// handler running alongside: the store moves first and the handler follows,
// so the listed snapshot may be older than what the handler applied since.
// A key the handler changed or deleted after the
// snapshot is left alone; what the store no longer has goes, decided and
// removed under one lock. Then the index is filled; the first fill after an
// "unreadable" answer — of any episode — reports every scope.
// Requires acquireMu.
func (b *bindingIndex) syncFromFeed(feed bindingFeed) {
	b.mu.Lock()
	snapshot := b.gen
	b.deletedAt = make(map[string]int64)
	b.mu.Unlock()
	present := make(map[string]struct{})
	for _, raw := range feed.ListCachedObjects() {
		if obj, ok := raw.(*unstructured.Unstructured); ok {
			key := obj.GetNamespace() + "/" + obj.GetName()
			present[key] = struct{}{}
			b.applyListed(key, obj, snapshot)
		}
	}
	b.mu.Lock()
	for key, entry := range b.objects {
		if _, ok := present[key]; !ok && entry.gen <= snapshot {
			b.removeLocked(key, entry)
		}
	}
	b.deletedAt = nil
	b.needSync = false
	reportAll := b.unreadableSeen
	firstFill := !b.filled
	b.filled = true
	b.unreadableSeen = false
	b.mu.Unlock()
	if reportAll || firstFill {
		b.onChange(b.clusterID, bindingChange{all: reportAll, firstFill: firstFill})
	}
}

// applyListed applies a listed object unless the handler changed or deleted
// the key after the snapshot.
func (b *bindingIndex) applyListed(key string, obj *unstructured.Unstructured, snapshot int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return
	}
	if entry, ok := b.objects[key]; ok && entry.gen > snapshot {
		return
	}
	if deleted, ok := b.deletedAt[key]; ok && deleted > snapshot {
		return
	}
	b.applyLocked(key, obj)
}

// refused reports an RBAC refusal of the feed and records it: the maps wait
// for a rebuild, and the fill that ends the episode reports every scope.
func (b *bindingIndex) refused(feed bindingFeed) bool {
	if !feed.IsInError() || !feed.RefusedByRBAC() {
		return false
	}
	b.mu.Lock()
	b.unreadableSeen = true
	b.needSync = true
	b.mu.Unlock()
	b.warnUnreadable()
	return true
}

// unreadable: Scout's credential is refused the RoleBindings — a refusal
// since the last fill, or the current feed refused now. A filled index then
// answers as an empty one does, so the answer does not depend on what this
// replica saw before.
func (b *bindingIndex) unreadable() bool {
	b.mu.Lock()
	seen, feed := b.unreadableSeen, b.feed
	b.mu.Unlock()
	return seen || (feed != nil && b.refused(feed))
}

func (b *bindingIndex) warnUnreadable() {
	b.mu.Lock()
	warn := time.Since(b.warnedAt) >= b.ttl
	if warn {
		b.warnedAt = time.Now()
	}
	b.mu.Unlock()
	if warn {
		b.logger.TypedWithFields(logpkg.LogTypeKubernetes, map[string]any{"cluster": b.clusterID}).
			Warn(unreadableWarning(b.resource))
	}
}

// unreadableWarning says what an index Scout may not read costs.
func unreadableWarning(resource string) string {
	if resource == resourceClusterRoleBindings {
		return "Scout cannot list ClusterRoleBindings; users' lists on this cluster read with every group of the token (one copy per user)"
	}
	return "Access scope: Scout cannot list RoleBindings; namespace-limited users see none of their namespaces, " +
		"and users' lists read with every group of the token"
}

// dropFeed forgets a feed the pool no longer holds. Requires acquireMu.
func (b *bindingIndex) dropFeed(feed bindingFeed, reg cache.ResourceEventHandlerRegistration) {
	b.mu.Lock()
	if b.feed == feed {
		b.feed, b.reg = nil, nil
	}
	b.mu.Unlock()
	if reg != nil {
		_ = feed.RemoveEventHandler(reg)
	}
	b.pool.release(feed) // a no-op for an entry the pool already removed
}

// invalidated is the pool listener: the cluster's entries are gone. The index
// takes a new feed in the background; evaluations keep serving the filled maps
// meanwhile.
func (b *bindingIndex) invalidated() {
	b.refreshInBackground()
}

// candidates returns the namespaces where a RoleBinding names one of subjects
// (impersonated group names, authenticatedGroup among them for every real
// scope), sorted, at most limit (truncated), and the ones bound only through
// every authenticated user.
func (b *bindingIndex) candidates(subjects []string, limit int) (names []string, sharedOnly map[string]bool, truncated bool) {
	b.mu.Lock()
	own := make(map[string]struct{})
	shared := false
	for _, group := range subjects {
		if group == authenticatedGroup {
			shared = true
			continue
		}
		for namespace := range b.byGroup[group] {
			own[namespace] = struct{}{}
		}
	}
	sharedOnly = make(map[string]bool)
	if shared {
		for namespace := range b.byGroup[authenticatedGroup] {
			if _, mine := own[namespace]; !mine {
				sharedOnly[namespace] = true
			}
		}
	}
	b.mu.Unlock()
	for namespace := range own {
		names = append(names, namespace)
	}
	for namespace := range sharedOnly {
		names = append(names, namespace)
	}
	sort.Strings(names)
	if limit > 0 && len(names) > limit {
		return names[:limit], sharedOnly, true
	}
	return names, sharedOnly, false
}

// apply records obj (nil: deleted) under key and notes what changed.
func (b *bindingIndex) apply(key string, obj *unstructured.Unstructured) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return
	}
	b.applyLocked(key, obj)
}

// removeLocked deletes key's entry, and during a sync records when.
// Requires mu.
func (b *bindingIndex) removeLocked(key string, entry bindingEntry) {
	b.gen++
	delete(b.objects, key)
	if b.deletedAt != nil {
		b.deletedAt[key] = b.gen
	}
	b.unindexLocked(entry)
	b.noteLocked(entry)
}

// applyLocked is apply under mu.
func (b *bindingIndex) applyLocked(key string, obj *unstructured.Unstructured) {
	previous, existed := b.objects[key]
	if obj == nil {
		if existed {
			b.removeLocked(key, previous)
		}
		return
	}
	b.gen++
	next := bindingEntry{
		namespace: obj.GetNamespace(), resourceVersion: obj.GetResourceVersion(),
		groups: groupSubjects(obj), users: userSubjects(obj), gen: b.gen,
	}
	if existed && (previous.resourceVersion == next.resourceVersion ||
		(sameGroups(previous.groups, next.groups) && sameGroups(previous.users, next.users))) {
		// A resync, a replay, or a change that names the same subjects (a new
		// roleRef is a delete and a create): nothing for the scopes nor
		// for informer keys.
		previous.resourceVersion = next.resourceVersion
		previous.gen = next.gen
		b.objects[key] = previous
		return
	}
	if existed {
		b.unindexLocked(previous)
		b.noteLocked(previous)
	}
	b.objects[key] = next
	b.indexLocked(next)
	b.noteLocked(next)
	for _, reserved := range []string{syntheticusers.InformerGroupsetUser, syntheticusers.AccessReviewUser} {
		if _, named := next.users[reserved]; named {
			b.warnReservedBindingLocked(key, reserved)
		}
	}
}

// warnReservedBindingLocked: a binding names a user only Scout impersonates —
// the groups-set user (every groups-set informer of its scope reads with what
// it grants) or the access-review user (every groups set's scope counts it, a
// caller's own review does not). Rate-limited per index (ttl). Requires mu.
func (b *bindingIndex) warnReservedBindingLocked(key, user string) {
	if time.Since(b.warnedGroupsetAt) < b.ttl {
		return
	}
	b.warnedGroupsetAt = time.Now()
	message := "A binding names " + syntheticusers.InformerGroupsetUser + ", the user VorPilot's shared lists read as: " +
		"every user whose named groups match reads with what it grants"
	if user == syntheticusers.AccessReviewUser {
		message = "A binding names " + syntheticusers.AccessReviewUser + ", the user VorPilot's namespace scopes are reviewed as: " +
			"every groups set's scope counts what it grants"
	}
	b.logger.TypedWithFields(logpkg.LogTypeKubernetes, map[string]any{
		"cluster": b.clusterID, "resource": b.resource, "binding": key,
	}).Warn(message)
}

func (b *bindingIndex) indexLocked(entry bindingEntry) {
	b.countLocked(b.byGroup, entry.groups, entry.namespace, 1)
	b.countLocked(b.byUser, entry.users, entry.namespace, 1)
}

func (b *bindingIndex) unindexLocked(entry bindingEntry) {
	b.countLocked(b.byGroup, entry.groups, entry.namespace, -1)
	b.countLocked(b.byUser, entry.users, entry.namespace, -1)
}

// countLocked adds delta to each subject's binding count in namespace; a
// subject that starts or stops being named there moves subjectsGen.
func (b *bindingIndex) countLocked(index map[string]map[string]int, subjects map[string]struct{}, namespace string, delta int) {
	for subject := range subjects {
		namespaces := index[subject]
		if namespaces == nil {
			namespaces = make(map[string]int)
			index[subject] = namespaces
		}
		before := namespaces[namespace]
		after := before + delta
		if after <= 0 {
			delete(namespaces, namespace)
		} else {
			namespaces[namespace] = after
		}
		if (before > 0) != (after > 0) {
			b.subjectsGen++
		}
		if len(namespaces) == 0 {
			delete(index, subject)
		}
	}
}

// subjects returns the groups and users named in namespace's bindings ("" — a
// ClusterRoleBinding index's), as named there (groups prefixed), and the
// generation they were read at.
func (b *bindingIndex) subjects(namespace string) (groups, users map[string]struct{}, gen int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return namedIn(b.byGroup, namespace), namedIn(b.byUser, namespace), b.subjectsGen
}

func namedIn(index map[string]map[string]int, namespace string) map[string]struct{} {
	out := make(map[string]struct{})
	for subject, namespaces := range index {
		if namespaces[namespace] > 0 {
			out[subject] = struct{}{}
		}
	}
	return out
}

// namespacesOfUser returns the namespaces whose RoleBindings name user,
// sorted (a personal layer's namespaces). The caller has had the
// index filled (ensure) first.
func (b *bindingIndex) namespacesOfUser(user string) []string {
	b.mu.Lock()
	names := make([]string, 0, len(b.byUser[user]))
	for namespace := range b.byUser[user] {
		names = append(names, namespace)
	}
	b.mu.Unlock()
	sort.Strings(names)
	return names
}

// namesUser reports whether a ClusterRoleBinding index names user; false
// until the first list is in or while Scout may not read the index — what
// cannot be read is not counted.
func (b *bindingIndex) namesUser(user string) bool {
	b.mu.Lock()
	named := b.filled && !b.unreadableSeen && b.byUser[user][""] > 0
	b.mu.Unlock()
	return named
}

// generation is subjectsGen.
func (b *bindingIndex) generation() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.subjectsGen
}

// noteLocked adds entry's change to the pending batch and (re)arms the
// debounce, bounded by maxDelay from the batch's first change.
func (b *bindingIndex) noteLocked(entry bindingEntry) {
	if (len(entry.groups) == 0 && len(entry.users) == 0) || !b.filled {
		return
	}
	namespace := entry.namespace
	for group := range entry.groups {
		b.pending.groups[group] = struct{}{}
	}
	for user := range entry.users {
		b.pending.users[user] = struct{}{}
	}
	b.pending.namespaces[namespace] = struct{}{}
	now := time.Now()
	if b.debounce == nil {
		b.firstPending = now
		b.debounce = time.AfterFunc(b.debounceAfter, b.flush)
		return
	}
	wait := b.debounceAfter
	if remaining := b.maxDelay - now.Sub(b.firstPending); remaining < wait {
		wait = remaining
	}
	if wait < 0 {
		wait = 0
	}
	b.debounce.Reset(wait)
}

// flush reports the pending batch, without index locks.
func (b *bindingIndex) flush() {
	b.mu.Lock()
	change := b.pending
	b.pending = newBindingChange()
	b.debounce = nil
	closed := b.closed
	b.mu.Unlock()
	if closed || (len(change.groups) == 0 && len(change.users) == 0) {
		return
	}
	b.onChange(b.clusterID, change)
}

// armTickLocked schedules the periodic liveness check and reconciliation.
func (b *bindingIndex) armTickLocked() {
	if b.tick != nil || b.closed {
		return
	}
	b.tick = time.AfterFunc(b.ttl, b.onTick)
}

func (b *bindingIndex) onTick() {
	b.mu.Lock()
	b.tick = nil
	closed := b.closed
	b.mu.Unlock()
	if closed {
		return
	}
	// Rebuild from the cache once per TTL: deletions a revive in place cannot
	// report.
	b.setNeedSync()
	b.refreshInBackground()
	b.mu.Lock()
	b.armTickLocked()
	b.mu.Unlock()
}

// close stops the index and gives its feed back. Idempotent.
func (b *bindingIndex) close() {
	// Background work holding acquireMu (waiting for a list) ends first: close
	// runs on the cluster watcher's worker and on shutdown.
	b.bgCancel()
	b.acquireMu.Lock()
	defer b.acquireMu.Unlock()
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return
	}
	b.closed = true
	feed, reg := b.feed, b.reg
	b.feed, b.reg = nil, nil
	if b.debounce != nil {
		b.debounce.Stop()
		b.debounce = nil
	}
	if b.tick != nil {
		b.tick.Stop()
		b.tick = nil
	}
	b.objects, b.byGroup, b.byUser = nil, nil, nil
	b.mu.Unlock()
	if feed != nil {
		if reg != nil {
			_ = feed.RemoveEventHandler(reg)
		}
		b.pool.release(feed)
	}
}

func sameGroups(a, b map[string]struct{}) bool {
	if len(a) != len(b) {
		return false
	}
	for group := range a {
		if _, ok := b[group]; !ok {
			return false
		}
	}
	return true
}

// bindingHandler feeds the index from its pool entry.
type bindingHandler struct {
	index *bindingIndex
	feed  bindingFeed
}

func (h *bindingHandler) OnAdd(obj interface{}) { h.record(obj) }

func (h *bindingHandler) OnUpdate(_, newObj interface{}) { h.record(newObj) }

// DeclinesResync: a binding applied again with its resourceVersion changes no
// scope (applyLocked), and the maps are rebuilt from the store whenever they
// may have missed something (needSync) — a resync repairs nothing.
func (h *bindingHandler) DeclinesResync() bool { return true }

func (h *bindingHandler) OnDelete(obj interface{}) {
	if tombstone, ok := obj.(cache.DeletedFinalStateUnknown); ok {
		h.index.apply(tombstone.Key, nil)
		return
	}
	if u, ok := obj.(*unstructured.Unstructured); ok {
		h.index.apply(u.GetNamespace()+"/"+u.GetName(), nil)
	}
}

func (h *bindingHandler) record(obj interface{}) {
	if u, ok := obj.(*unstructured.Unstructured); ok {
		h.index.apply(u.GetNamespace()+"/"+u.GetName(), u)
	}
}
