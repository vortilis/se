// discovery_populator.go is the leader-side discovery populator of agent
// clusters. It runs inside Catalog.Run, one per epoch, over
// the epoch's discovery tracker (discovery.go).
//
// WHEN IT FILLS. A member's discovery cache is filled through the remote
// provider when the member appears ACTIVE, on PENDING→ACTIVE (every phase
// change is a new generation) and on every WatchKubernetesApiDiscovery
// subscription (a refresh when already filled: there is no periodic
// pass). A fill never changes the published status, which only the
// health monitor sets (health_monitor.go).
//
// HOW. Reconciliation is level-triggered: the tracker marks members dirty and
// wakes the populator, which re-reads each dirty member. Fills are
// single-flight per member and bounded by Parallelism slots, held only for the
// fetch itself. A failed fill is retried with a capped doubling delay while
// the member is ACTIVE in the same generation AND has subscribers; otherwise
// it gives up until the next trigger. A fetch that completed after the member
// changed generation is discarded (installed only under the tracker lock).
//
// CLIENTS. Building a discovery client for an agent cluster
// creates a transport (its rest.Config carries the tunnel Dial), so a fill does
// not build one per fetch: each member keeps one DiscoveryClient for the epoch
// (agentMember.client, guarded by the tracker lock) and every fill reuses it.
// The client is dropped — and the next fill builds a new one — when a fetch
// fails (a rotated access credential, a 401, a dead tunnel), when the
// member's access credential changes in any way but becoming available
// (NotifyAgentCredential; a client still in a fill is not handed back), when a
// fill's result belongs to a stale generation, when the member leaves ACTIVE or
// the catalog, and at the end of the epoch. Hence at most one client per member,
// never one per subscription. A client serves one generation of its member: a
// fill takes it out of the member for the duration of the fetch and hands it
// back only if the member is still ACTIVE in the same generation. Whoever
// takes a client out of a member closes it, and always outside the tracker
// lock (closing closes tunnel connections).
//
// REMOVAL. On REVOKED / ERROR / PENDING / REMOVED the fill is cancelled and a
// remover goroutine waits — outside the slots, bounded by the epoch — until
// every attached stream has Detached (Unsubscribed from the notifier), then
// removes the cache. A member that is ACTIVE again before that keeps its cache
// (the next fill overwrites it; streams attach only after it). At the end of
// the epoch every agent cache is removed on this (former) leader. Agent and
// direct caches have separate owners even when their rc-* keys collide.
package catalog

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/kubernetes"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// DiscoveryCaches is the ClusterManager slice the populator and the discovery
// seam drive. *kubernetes.ClusterManager implements it.
//
// NewDiscoveryClient is the only way the populator fetches:
// it holds the returned client per member and reuses it across fills (see
// CLIENTS above). There is deliberately no one-shot fetch in this interface —
// a fetch per fill would build a transport per fill.
type DiscoveryCaches interface {
	NewDiscoveryClient(ctx context.Context, clusterID string) (kubernetes.DiscoveryClient, error)
	InstallRemoteDiscovery(clusterID string, snapshot *kubernetes.DiscoverySnapshot) *kubernetes.DiscoveryCache
	LookupRemoteDiscoveryCache(clusterID string) (*kubernetes.DiscoveryCache, bool)
	RemoveRemoteDiscoveryCache(clusterID string)
}

var _ DiscoveryCaches = (*kubernetes.ClusterManager)(nil)

// DiscoveryOptions parameterize the populator. A nil Caches disables it: agent
// members are then never filled (their discovery streams stay populating).
type DiscoveryOptions struct {
	Caches DiscoveryCaches
	// Parallelism bounds concurrent fetches (SCOUT_CATALOG_DISCOVERY_PARALLELISM).
	Parallelism int
	// RetryMin / RetryMax bound the doubling delay between failed fills of a
	// watched member (SCOUT_CATALOG_DISCOVERY_RETRY_MIN / _MAX).
	RetryMin time.Duration
	RetryMax time.Duration
}

func (o DiscoveryOptions) validate() error {
	if o.Caches == nil {
		return nil
	}
	switch {
	case o.Parallelism <= 0:
		return fmt.Errorf("catalog: discovery Parallelism must be positive, got %d", o.Parallelism)
	case o.RetryMin <= 0:
		return fmt.Errorf("catalog: discovery RetryMin must be positive, got %s", o.RetryMin)
	case o.RetryMax < o.RetryMin:
		return fmt.Errorf("catalog: discovery RetryMax (%s) must not be below RetryMin (%s)", o.RetryMax, o.RetryMin)
	}
	return nil
}

// noJitter keeps retry delays deterministic: fills are per member and already
// spread by their own triggers, unlike replicas reconnecting together.
func noJitter() float64 { return 0 }

type discoveryPopulator struct {
	tracker *discoveryTracker
	opts    DiscoveryOptions
	log     *logpkg.Logger
	slots   chan struct{}  // counting semaphore, cap Parallelism
	wg      sync.WaitGroup // fills and removers; Add only from run's goroutine
}

func newDiscoveryPopulator(tracker *discoveryTracker, opts DiscoveryOptions, log *logpkg.Logger) *discoveryPopulator {
	return &discoveryPopulator{
		tracker: tracker, opts: opts, log: log,
		slots: make(chan struct{}, opts.Parallelism),
	}
}

// run reconciles dirty members until the tracker closes (end of the epoch),
// then waits for every fill and remover and removes every agent cache. ctx is
// the epoch ctx: it is cancelled before the tracker closes, which cancels the
// in-flight fills.
func (p *discoveryPopulator) run(ctx context.Context) {
	for {
		select {
		case <-p.tracker.wake:
			p.reconcileDirty(ctx)
		case <-p.tracker.done:
			p.shutdown()
			return
		}
	}
}

// releasedClients collects discovery clients detached from their members under
// the tracker lock. Closing one closes its tunnel connections, so they are
// closed after the lock is released, never under it.
type releasedClients []kubernetes.DiscoveryClient

func (r *releasedClients) add(client kubernetes.DiscoveryClient) {
	if client != nil {
		*r = append(*r, client)
	}
}

func (r *releasedClients) close() {
	for _, client := range *r {
		client.Close()
	}
	*r = nil
}

func (p *discoveryPopulator) reconcileDirty(ctx context.Context) {
	var released releasedClients
	defer released.close() // deferred first: runs after the unlock below
	t := p.tracker
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return
	}
	for key := range t.dirty {
		delete(t.dirty, key)
		if m := t.members[key]; m != nil {
			p.reconcileLocked(ctx, m, &released)
		}
	}
}

// reconcileLocked brings one member's fill/removal in line with its state. A
// client the member may no longer use goes to released. CALLER HOLDS
// tracker.mu.
func (p *discoveryPopulator) reconcileLocked(ctx context.Context, m *agentMember, released *releasedClients) {
	if m.present && m.phase == pbv1.ClusterPhase_CLUSTER_PHASE_ACTIVE {
		p.reconcileActiveLocked(ctx, m, released)
		return
	}
	m.refresh = false
	if m.working {
		m.cancelWork() // the fill closes the client it holds when it finishes
	}
	released.add(m.detachClientLocked())
	if !m.removing && (m.installed || p.cacheExists(m.key)) {
		m.removing = true
		p.wg.Add(1)
		go p.removeWhenDetached(ctx, m)
	}
	p.tracker.forgetIfIdleLocked(m)
}

// reconcileActiveLocked starts the fill an ACTIVE member needs, if any.
// CALLER HOLDS tracker.mu.
func (p *discoveryPopulator) reconcileActiveLocked(ctx context.Context, m *agentMember, released *releasedClients) {
	if m.client != nil && m.clientGen != m.gen {
		// A client serves one generation: a phase round trip coalesced into
		// one reconciliation (REVOKED → ACTIVE) still drops it.
		released.add(m.detachClientLocked())
	}
	if m.working {
		if m.workGen != m.gen {
			// A fill of an older generation (possibly sleeping in its retry
			// delay): cancel it; its finish re-marks the member.
			m.cancelWork()
		}
		return
	}
	stale := m.populatedGen != m.gen && m.failedGen != m.gen
	if !stale && !m.refresh {
		return
	}
	m.refresh = false
	workCtx, cancel := context.WithCancel(ctx)
	m.working, m.workGen, m.cancelWork = true, m.gen, cancel
	p.wg.Add(1)
	go p.fill(workCtx, m, m.gen)
}

func (p *discoveryPopulator) cacheExists(key string) bool {
	_, ok := p.opts.Caches.LookupRemoteDiscoveryCache(key)
	return ok
}

// fill is the single-flight fill of one member generation.
func (p *discoveryPopulator) fill(ctx context.Context, m *agentMember, gen uint64) {
	defer p.wg.Done()
	backoff := newReconnectBackoff(p.opts.RetryMin, p.opts.RetryMax, 0, noJitter)
	for attempt := 1; ; attempt++ {
		snapshot, client, credential, err := p.fetch(ctx, m, gen)
		if err == nil {
			p.finish(m, gen, snapshot, client, credential, false)
			return
		}
		if ctx.Err() != nil {
			p.finish(m, gen, nil, nil, 0, false)
			return
		}
		delay := backoff.next()
		if !p.retryOrGiveUp(m, gen, attempt, delay, err) {
			return
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			p.finish(m, gen, nil, nil, 0, false)
			return
		case <-timer.C:
		}
	}
}

// fetch holds a parallelism slot for exactly the duration of one fetch (the
// client build included). On success it returns the client it fetched with,
// for finish to hand back to the member; on failure the client is closed — it
// is never reused after an error, so the next attempt builds a fresh one.
// The returned count is the member's credential count the client belongs to.
func (p *discoveryPopulator) fetch(ctx context.Context, m *agentMember, gen uint64) (*kubernetes.DiscoverySnapshot, kubernetes.DiscoveryClient, uint64, error) {
	select {
	case p.slots <- struct{}{}:
	case <-ctx.Done():
		return nil, nil, 0, ctx.Err()
	}
	defer func() { <-p.slots }()
	client, credential, err := p.takeClient(ctx, m, gen)
	if err != nil {
		return nil, nil, 0, err
	}
	snapshot, err := client.Fetch(ctx)
	if err == nil && snapshot == nil {
		err = errors.New("discovery fetch returned no snapshot")
	}
	if err != nil {
		client.Close()
		return nil, nil, 0, err
	}
	return snapshot, client, credential, nil
}

// takeClient takes the member's idle client of generation gen out of the member
// (the fill owns it until finish) or, when there is none, builds one outside
// the lock. An idle client of another generation is closed, never reused.
func (p *discoveryPopulator) takeClient(ctx context.Context, m *agentMember, gen uint64) (kubernetes.DiscoveryClient, uint64, error) {
	p.tracker.mu.Lock()
	clientGen, clientCredential, credential := m.clientGen, m.clientCredential, m.credential
	client := m.detachClientLocked()
	p.tracker.mu.Unlock()
	if client != nil && clientGen == gen && clientCredential == credential {
		return client, credential, nil
	}
	if client != nil {
		client.Close()
	}
	client, err := p.opts.Caches.NewDiscoveryClient(ctx, m.key)
	if err == nil && client == nil {
		err = errors.New("discovery client builder returned no client")
	}
	// The count read before the build: a notification during it makes
	// finishLocked discard the client, which is the safe side.
	return client, credential, err
}

// retryOrGiveUp decides under the tracker lock — atomically with a new watch
// registering — whether a failed fill is retried. Giving up finishes the fill.
func (p *discoveryPopulator) retryOrGiveUp(m *agentMember, gen uint64, attempt int, delay time.Duration, err error) bool {
	t := p.tracker
	t.mu.Lock()
	retry := !t.closed && m.present && m.gen == gen &&
		m.phase == pbv1.ClusterPhase_CLUSTER_PHASE_ACTIVE && m.watchers > 0
	if !retry {
		p.finishLocked(m, gen, nil, nil, 0, true) // no client: fetch closed it on the error
	}
	t.mu.Unlock()
	fields := map[string]any{"cluster_id": m.key, "attempt": attempt, "error": err.Error(), "retry": retry}
	if retry {
		fields["retry_in"] = delay.String()
	}
	p.log.TypedWithFields(logpkg.LogTypeKubernetes, fields).Warn("Agent cluster discovery fill failed")
	return retry
}

func (p *discoveryPopulator) finish(m *agentMember, gen uint64, snapshot *kubernetes.DiscoverySnapshot,
	client kubernetes.DiscoveryClient, credential uint64, gaveUp bool) {
	p.tracker.mu.Lock()
	stale := p.finishLocked(m, gen, snapshot, client, credential, gaveUp)
	p.tracker.mu.Unlock()
	if stale != nil {
		stale.Close()
	}
}

// finishLocked ends a fill: installs its snapshot if the member is still ACTIVE
// in the same generation (otherwise the snapshot is dropped), hands the fill's
// client back to the member under the same condition, records a give-up and
// hands the member back to reconciliation. It returns the fill's client when
// the member may not keep it — also when the credential changed since the
// client was built (credential != m.credential); the caller closes
// that client after unlocking. CALLER HOLDS tracker.mu.
func (p *discoveryPopulator) finishLocked(m *agentMember, gen uint64, snapshot *kubernetes.DiscoverySnapshot,
	client kubernetes.DiscoveryClient, credential uint64, gaveUp bool) (stale kubernetes.DiscoveryClient) {
	t := p.tracker
	current := !t.closed && m.present && m.gen == gen && m.phase == pbv1.ClusterPhase_CLUSTER_PHASE_ACTIVE
	switch {
	case client == nil:
	case current && m.client == nil && credential == m.credential:
		m.client, m.clientGen, m.clientCredential = client, gen, credential
	default:
		stale = client
	}
	switch {
	case snapshot != nil && current:
		p.opts.Caches.InstallRemoteDiscovery(m.key, snapshot)
		m.installed, m.populatedGen, m.failedGen = true, gen, 0
		t.signalLocked(m)
		p.log.TypedWithFields(logpkg.LogTypeKubernetes, map[string]any{
			"cluster_id": m.key, "resource_count": snapshot.ResourceCount(),
		}).Info("Agent cluster discovery cache filled")
	case snapshot != nil:
		p.log.TypedWithFields(logpkg.LogTypeKubernetes, map[string]any{"cluster_id": m.key}).
			Debug("Agent cluster changed during the discovery fill; result discarded")
	case gaveUp && m.gen == gen:
		m.failedGen = gen
	}
	m.working = false
	m.cancelWork()
	m.cancelWork = nil
	t.markDirtyLocked(m.key)
	t.forgetIfIdleLocked(m)
	return stale
}

// removeWhenDetached removes the member's cache once no stream is attached,
// unless the member became ACTIVE again or the epoch ended first (shutdown
// removes it then). It holds no parallelism slot.
func (p *discoveryPopulator) removeWhenDetached(ctx context.Context, m *agentMember) {
	defer p.wg.Done()
	for {
		changed, done := p.tryRemove(m)
		if done {
			return
		}
		select {
		case <-changed:
		case <-ctx.Done():
			// The tracker closes right after; shutdown removes the cache.
			p.tracker.mu.Lock()
			m.removing = false
			p.tracker.mu.Unlock()
			return
		}
	}
}

func (p *discoveryPopulator) tryRemove(m *agentMember) (<-chan struct{}, bool) {
	t := p.tracker
	t.mu.Lock()
	defer t.mu.Unlock()
	switch {
	case t.closed:
		m.removing = false
		return nil, true
	case m.present && m.phase == pbv1.ClusterPhase_CLUSTER_PHASE_ACTIVE:
		m.removing = false
		t.markDirtyLocked(m.key)
		return nil, true
	case m.attached > 0:
		return m.changed, false
	}
	p.opts.Caches.RemoveRemoteDiscoveryCache(m.key)
	m.installed, m.populatedGen, m.removing = false, 0, false
	t.signalLocked(m)
	t.forgetIfIdleLocked(m)
	p.log.TypedWithFields(logpkg.LogTypeKubernetes, map[string]any{"cluster_id": m.key}).
		Info("Agent cluster discovery cache removed")
	return nil, true
}

// shutdown runs after the tracker closed: no install can happen any more.
// It waits for the fills (cancelled with the epoch ctx; a fetch in flight is
// bounded by SCOUT_DISCOVERY_TIMEOUT) and the removers, then releases every
// member's discovery client and removes every agent cache of the epoch on this
// former leader.
func (p *discoveryPopulator) shutdown() {
	p.wg.Wait()
	var released releasedClients
	defer released.close() // deferred first: runs after the unlock below
	t := p.tracker
	t.mu.Lock()
	defer t.mu.Unlock()
	removed := 0
	for key, m := range t.members {
		released.add(m.detachClientLocked())
		if m.installed || p.cacheExists(key) {
			p.opts.Caches.RemoveRemoteDiscoveryCache(key)
			m.installed = false
			removed++
		}
	}
	if removed > 0 {
		p.log.TypedWithFields(logpkg.LogTypeKubernetes, map[string]any{"removed": removed}).
			Info("Agent cluster discovery caches removed at the end of the leadership epoch")
	}
}
