// discovery.go is the catalog's discovery seam for agent members:
// the per-epoch member tracker shared by WatchKubernetesApiDiscovery
// streams (DiscoveryWatch) and the leader-side populator
// (discovery_populator.go).
//
// MEMBERSHIP. The tracker mirrors the agent members of the canonical view:
// every view mutation passes publishLocked, which hands the canonical changes
// to observe. A member's generation bumps on every phase change and on its
// removal, so a stale population or a stale attachment is recognized by
// comparing generations, never by timing. A removed member stays as a
// tombstone until nothing references it any more.
//
// SERIALIZATION. Attaching a stream to a member's cache (Attach), detaching it
// (Detach), installing a population and removing the cache all run under the
// tracker lock and re-read the member's phase and generation there. Hence:
//   - a stream attaches only to a cache populated for the CURRENT generation of
//     an ACTIVE member, and attaching never creates a cache (lookup only), so a
//     stream late to a revocation cannot resurrect it;
//   - a population fetched before a phase change is discarded, not installed;
//   - the populator removes a cache only while no stream is attached — every
//     attached stream has Unsubscribed from its notifier — so removal never
//     closes a channel under a live stream.
//
// Streams send outside the lock; the populator never waits for a send. The
// wait for detachment is a separate goroutine bounded by the epoch.
//
// LOCK ORDER. Catalog.mu → tracker.mu → ClusterManager discovery locks
// (discovery cache map, cache, notifier). The tracker never calls back into
// the catalog, and ClusterManager never calls into the tracker.
package catalog

import (
	"context"
	"fmt"
	"sync"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/kubernetes"
)

// DiscoveryState is where an agent member's discovery stream stands.
type DiscoveryState int

const (
	// DiscoveryPopulating: the member is ACTIVE but its cache is not populated
	// for the current generation yet. Wait for Changed; send nothing (the
	// client stays in its loading state, heartbeats keep the stream alive).
	DiscoveryPopulating DiscoveryState = iota
	// DiscoveryAttached: Cache and Notify are set; serve snapshots from Cache.
	DiscoveryAttached
	// DiscoveryInactive: the member is PENDING / REVOKED / ERROR (or a phase
	// this Scout does not know). Send an empty snapshot, then wait for Changed.
	DiscoveryInactive
	// DiscoveryRemoved: the member left the catalog. End with NotFound.
	DiscoveryRemoved
	// DiscoveryEnded: the leadership epoch ended. End with Unavailable.
	DiscoveryEnded
)

// DiscoveryAttachment is the result of DiscoveryWatch.Attach.
type DiscoveryAttachment struct {
	State DiscoveryState
	// Cache and Notify are set only for DiscoveryAttached. Notify is the
	// cache notifier's subscriber channel; it is closed if the cache is
	// removed under the stream (epoch end), which the caller must answer by
	// calling Attach again — never by ending the stream OK.
	Cache  *kubernetes.DiscoveryCache
	Notify <-chan struct{}
	// Changed is closed on the next change of the member (phase, generation,
	// population, attachment, epoch end). Set for every live state.
	Changed <-chan struct{}
}

// discoveryTracker is one epoch's agent-member state. Guarded by mu.
type discoveryTracker struct {
	caches DiscoveryCaches // nil: population disabled (members never populate)

	mu             sync.Mutex
	members        map[string]*agentMember
	nextGen        uint64
	nextSubscriber uint64
	dirty          map[string]struct{} // members the populator must reconcile
	closed         bool

	wake chan struct{} // cap 1: coalescing populator wake-up
	done chan struct{} // closed by close()
}

// agentMember is one agent member (or its tombstone). Guarded by tracker.mu.
type agentMember struct {
	key     string
	present bool
	phase   pbv1.ClusterPhase
	gen     uint64 // bumps on every phase change and on removal

	populatedGen uint64 // generation whose population is installed; 0 = none
	failedGen    uint64 // generation whose fill gave up (no watchers left)
	refresh      bool   // a subscription asked for a (re)fill
	working      bool   // a fill is in flight (single-flight)
	workGen      uint64 // generation the in-flight fill serves
	cancelWork   context.CancelFunc
	removing     bool // a remover waits for the streams to detach
	installed    bool // the populator installed a cache that is not removed yet
	// client is the member's idle reusable discovery client (populator
	// CLIENTS), built for generation clientGen: nil when none is built yet,
	// after a failure, or while a fill holds it.
	client    kubernetes.DiscoveryClient
	clientGen uint64
	// credential counts this replica's access-credential notifications of the
	// member (credentialChanged); clientCredential is the count the idle client
	// was built at. A client of an older count is never reused: a routine
	// predecessor's client stops being admitted once its own token expires,
	// and the populator would otherwise keep one across fills.
	credential       uint64
	clientCredential uint64

	attached int // streams subscribed to the cache notifier
	watchers int // open discovery streams (attached or not)

	changed chan struct{} // closed and replaced on every change
}

func newDiscoveryTracker(caches DiscoveryCaches) *discoveryTracker {
	return &discoveryTracker{
		caches:  caches,
		members: map[string]*agentMember{},
		dirty:   map[string]struct{}{},
		wake:    make(chan struct{}, 1),
		done:    make(chan struct{}),
	}
}

// observe mirrors canonical changes into the tracker. Called by publishLocked
// under Catalog.mu for EVERY view mutation. An agent record that became a
// direct one (key collision) is a removal of the agent member. Cache ownership
// is independent of this view transition: the populator touches only agent
// discovery, and the legacy path touches only direct discovery.
func (t *discoveryTracker) observe(changes []change) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return
	}
	for _, c := range changes {
		switch {
		case isAgentRecord(c.new):
			t.setPhaseLocked(c.key, c.new.GetPhase())
		case isAgentRecord(c.old):
			t.removeLocked(c.key)
		}
	}
}

func isAgentRecord(record *pbv1.Cluster) bool {
	return record != nil && record.GetProvider() == pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE
}

func (t *discoveryTracker) setPhaseLocked(key string, phase pbv1.ClusterPhase) {
	m := t.members[key]
	if m == nil {
		m = &agentMember{key: key, changed: make(chan struct{})}
		t.members[key] = m
	}
	if m.present && m.phase == phase {
		return // name-only change: nothing discovery-relevant moved
	}
	m.present, m.phase = true, phase
	t.bumpGenLocked(m)
}

func (t *discoveryTracker) removeLocked(key string) {
	m := t.members[key]
	if m == nil || !m.present {
		return
	}
	m.present = false
	t.bumpGenLocked(m)
}

func (t *discoveryTracker) bumpGenLocked(m *agentMember) {
	t.nextGen++
	m.gen = t.nextGen
	t.signalLocked(m)
	t.markDirtyLocked(m.key)
}

// signalLocked wakes everyone waiting on the member's Changed channel.
func (t *discoveryTracker) signalLocked(m *agentMember) {
	close(m.changed)
	m.changed = make(chan struct{})
}

func (t *discoveryTracker) markDirtyLocked(key string) {
	if t.closed {
		return
	}
	t.dirty[key] = struct{}{}
	select {
	case t.wake <- struct{}{}:
	default:
	}
}

// forgetIfIdleLocked drops a tombstone nobody references any more.
func (t *discoveryTracker) forgetIfIdleLocked(m *agentMember) {
	// A member still holding a discovery client stays until reconciliation or
	// shutdown takes the client from it, so no client is ever dropped unclosed.
	if m.present || m.watchers > 0 || m.attached > 0 || m.working || m.removing || m.installed || m.client != nil {
		return
	}
	if t.members[m.key] == m {
		delete(t.members, m.key)
	}
}

// detachClientLocked takes the member's idle discovery client (nil if none)
// out of the member; the caller owns it and closes it — outside the lock,
// because closing closes its tunnel connections. A client held by an in-flight
// fill is not here: that fill closes it. CALLER HOLDS tracker.mu.
func (m *agentMember) detachClientLocked() kubernetes.DiscoveryClient {
	client := m.client
	m.client, m.clientGen, m.clientCredential = nil, 0, 0
	return client
}

// credentialChanged records an access-credential change of key on this
// replica (any notification but availability): the member's idle client is
// dropped, and a client a fill holds now is not handed back (finishLocked).
// It returns the dropped client for the caller to close after unlocking.
func (t *discoveryTracker) credentialChanged(key string) kubernetes.DiscoveryClient {
	t.mu.Lock()
	defer t.mu.Unlock()
	m := t.members[key]
	if m == nil || t.closed {
		return nil
	}
	m.credential++
	return m.detachClientLocked()
}

// close ends the epoch for every stream (Attach answers DiscoveryEnded) and
// releases the populator. Called by endEpoch under Catalog.mu. Idempotent.
func (t *discoveryTracker) close() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return
	}
	t.closed = true
	for _, m := range t.members {
		t.signalLocked(m)
	}
	close(t.done)
}

// watch registers a discovery stream of an agent member. The subscription is
// itself a population trigger: a member never filled — or whose
// fill gave up for lack of watchers — is filled again, a filled one is
// refreshed (there is no periodic pass). An in-flight fill
// already serves the new watcher: it sees watchers > 0 before giving up.
func (t *discoveryTracker) watch(key string) (*DiscoveryWatch, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return nil, ErrNotRunning
	}
	m := t.members[key]
	if m == nil || !m.present {
		return nil, ErrNotFound
	}
	m.watchers++
	if !m.working {
		m.refresh = true
	}
	t.markDirtyLocked(key)
	t.nextSubscriber++
	return &DiscoveryWatch{
		tracker:      t,
		member:       m,
		subscriberID: fmt.Sprintf("catalog-discovery-%s-%d", key, t.nextSubscriber),
	}, nil
}

// DiscoveryWatch is one WatchKubernetesApiDiscovery stream of an agent member.
// Its methods are meant for the single stream goroutine; Close must be called
// exactly when the stream ends (defer).
type DiscoveryWatch struct {
	tracker      *discoveryTracker
	member       *agentMember
	subscriberID string

	// Guarded by tracker.mu.
	attachedGen uint64 // 0 = detached
	notifier    *kubernetes.DiscoveryNotifier
	closed      bool
}

// Attach re-reads the member under the tracker lock and, when it is ACTIVE and
// populated for its current generation, subscribes to the cache notifier. A
// previous attachment is detached first. It never creates a cache.
func (w *DiscoveryWatch) Attach() DiscoveryAttachment {
	t, m := w.tracker, w.member
	t.mu.Lock()
	defer t.mu.Unlock()
	w.detachLocked()
	switch {
	case t.closed || w.closed:
		return DiscoveryAttachment{State: DiscoveryEnded}
	case !m.present:
		return DiscoveryAttachment{State: DiscoveryRemoved}
	case m.phase != pbv1.ClusterPhase_CLUSTER_PHASE_ACTIVE:
		return DiscoveryAttachment{State: DiscoveryInactive, Changed: m.changed}
	case m.populatedGen != m.gen:
		return DiscoveryAttachment{State: DiscoveryPopulating, Changed: m.changed}
	}
	cache, notify, ok := w.subscribeLocked()
	if !ok {
		// The installed cache vanished outside the populator: fill it again.
		m.populatedGen, m.installed, m.refresh = 0, false, !m.working
		t.markDirtyLocked(m.key)
		return DiscoveryAttachment{State: DiscoveryPopulating, Changed: m.changed}
	}
	return DiscoveryAttachment{State: DiscoveryAttached, Cache: cache, Notify: notify, Changed: m.changed}
}

func (w *DiscoveryWatch) subscribeLocked() (*kubernetes.DiscoveryCache, <-chan struct{}, bool) {
	cache, ok := w.tracker.caches.LookupRemoteDiscoveryCache(w.member.key)
	if !ok {
		return nil, nil, false
	}
	notifier := cache.GetNotifier()
	if notifier == nil {
		return nil, nil, false
	}
	notify := notifier.Subscribe(w.subscriberID)
	if notify == nil {
		return nil, nil, false // stopped notifier: the cache is being removed
	}
	w.member.attached++
	w.attachedGen, w.notifier = w.member.gen, notifier
	return cache, notify, true
}

// Current reports whether the attachment returned by the last Attach is still
// valid, and the member's current Changed channel. Call it when Changed fires
// while attached: false means Detach and Attach again.
func (w *DiscoveryWatch) Current() (bool, <-chan struct{}) {
	t, m := w.tracker, w.member
	t.mu.Lock()
	defer t.mu.Unlock()
	valid := w.attachedGen != 0 && !t.closed && m.present &&
		m.phase == pbv1.ClusterPhase_CLUSTER_PHASE_ACTIVE && m.gen == w.attachedGen && m.populatedGen == m.gen
	return valid, m.changed
}

// Detach unsubscribes from the cache notifier — the stream's reaction to a
// phase change the populator waits for before it removes the cache.
// Idempotent.
func (w *DiscoveryWatch) Detach() {
	w.tracker.mu.Lock()
	defer w.tracker.mu.Unlock()
	w.detachLocked()
}

func (w *DiscoveryWatch) detachLocked() {
	if w.attachedGen == 0 {
		return
	}
	w.notifier.Unsubscribe(w.subscriberID)
	w.attachedGen, w.notifier = 0, nil
	w.member.attached--
	w.tracker.signalLocked(w.member)
}

// Close detaches and unregisters the stream. Idempotent.
func (w *DiscoveryWatch) Close() {
	t := w.tracker
	t.mu.Lock()
	defer t.mu.Unlock()
	w.detachLocked()
	if w.closed {
		return
	}
	w.closed = true
	w.member.watchers--
	t.forgetIfIdleLocked(w.member)
}

// directOnly is the waiting viewer of a key that cannot be an agent key: such
// a key is never an agent member, so the read never waits for the registry.
// Everything else — notably whether the read waits for the visibility policy
// (awaitsPolicy) — is the real viewer's: a non-admin must not skip the policy
// wait just because the key is direct.
type directOnly struct{ Viewer }

func (directOnly) SeesProvider(provider pbv1.ClusterProvider) bool {
	return provider == pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT
}

func (d directOnly) awaitsPolicy() bool { return awaitsPolicy(d.Viewer) }

// OpenDiscovery resolves key for WatchKubernetesApiDiscovery against the
// catalog seen by viewer (it waits for readiness like Get). Results:
//   - (nil, nil): key is a visible DIRECT member (a kubeconfig context,
//     including one literally named rc-*): serve its cache as before;
//   - (watch, nil): key is a visible agent member: follow its phase through
//     the watch (the caller must Close it);
//   - clusteraccess.ErrVisibilityNotLoaded: the viewer is a non-admin whose
//     decision needs the policy, which is not loaded (→ Unavailable) — for a
//     direct key too;
//   - ErrNotReady: an agent key the viewer could see, but agent members are
//     not loaded in this epoch yet (→ Unavailable);
//   - ErrNotFound: unknown key, or a member the viewer may not see;
//   - ErrNotRunning / ctx errors: as for every catalog read.
func (c *Catalog) OpenDiscovery(ctx context.Context, viewer Viewer, key string) (*DiscoveryWatch, error) {
	waitViewer := viewer
	if !IsAgentKey(key) {
		waitViewer = directOnly{viewer}
	}
	state, err := c.waitReady(ctx, waitViewer)
	if err != nil {
		return nil, err
	}
	c.mu.RLock()
	if c.state != state {
		c.mu.RUnlock()
		return nil, ErrNotRunning
	}
	record := state.view[key]
	checkErr := checkRecord(viewer, record)
	agentsReady := state.providerReadyLocked(pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE)
	c.mu.RUnlock()

	switch {
	case checkErr == nil && record.GetProvider() == pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT:
		return nil, nil
	case checkErr == nil:
		return state.discovery.watch(key)
	case isNotLoaded(checkErr):
		return nil, checkErr
	case IsAgentKey(key) && viewer.SeesProvider(pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE) && !agentsReady:
		return nil, ErrNotReady
	default:
		return nil, ErrNotFound
	}
}

// providerReadyLocked reports whether every source of provider delivered its
// first snapshot (true when no source provides it). CALLER HOLDS mu.
func (s *epochState) providerReadyLocked(provider pbv1.ClusterProvider) bool {
	for _, source := range s.sources {
		if source.descriptor.Provider == provider && !source.isReady {
			return false
		}
	}
	return true
}
