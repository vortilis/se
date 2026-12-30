// catalog.go holds the Catalog core: construction, the per-epoch lifecycle
// (Run), canonical-view maintenance and the read/subscribe API used by the
// ClusterService.
//
// LOCKING. One RWMutex (Catalog.mu) guards the epoch pointer and everything
// inside the epoch: member sets, canonical view, subscriber set, source
// readiness. Mutations and fan-out run under the write lock with non-blocking
// sends only, which is what makes "snapshot + registration" atomic against
// deltas: a subscriber either is in the set when a change is published (and
// gets the delta) or registers after it (and gets it in its snapshot) — never
// both, never neither. ListMetadata (ClusterManager reads) is called OUTSIDE
// Catalog.mu so the two components' locks never nest. The discovery tracker
// (discovery.go) has its own lock, taken only UNDER Catalog.mu (publishLocked,
// endEpoch) or alone — never the other way round. The visibility
// policy (policy.go) is the one catalog-level state outside the epoch: it is
// written under Catalog.mu and read by viewers through an atomic pointer,
// because viewers run while Catalog.mu is held.
package catalog

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/kubernetes"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// Options parameterize the catalog. All values come from configuration;
// the catalog hardcodes none.
type Options struct {
	// ReadyTimeout is the per-epoch readiness deadline: admin reads wait for
	// the registry snapshot at most until epoch start + ReadyTimeout.
	ReadyTimeout time.Duration
	// DeltaBufferSize bounds each subscriber's cluster-delta buffer.
	DeltaBufferSize int
	// Logger is required.
	Logger *logpkg.Logger
	// Discovery configures the per-epoch discovery populator of agent members
	// (discovery_populator.go); a nil Discovery.Caches disables it.
	Discovery DiscoveryOptions
	// Health configures the per-epoch health monitor of agent members
	// (health_monitor.go); a nil Health.Clients disables it.
	Health HealthOptions
	// Tunnels configures the per-epoch census of agent tunnels over the
	// gateway replicas (tunnel_replicas.go); a nil Source disables it.
	Tunnels TunnelOptions
}

// Validate checks the options.
func (o Options) Validate() error {
	switch {
	case o.ReadyTimeout <= 0:
		return fmt.Errorf("catalog: ReadyTimeout must be positive, got %s", o.ReadyTimeout)
	case o.DeltaBufferSize <= 0:
		return fmt.Errorf("catalog: DeltaBufferSize must be positive, got %d", o.DeltaBufferSize)
	case o.Logger == nil:
		return errors.New("catalog: Logger is required")
	}
	if err := o.Discovery.validate(); err != nil {
		return err
	}
	if err := o.Health.validate(); err != nil {
		return err
	}
	return o.Tunnels.validate()
}

// Catalog is the leader-owned unified cluster catalog. Construct with New,
// drive with Run inside the leadership epoch.
type Catalog struct {
	opts        Options
	log         *logpkg.Logger
	sources     []Source
	descriptors []SourceDescriptor
	listMeta    ListMetadata // nil when no source owns list-level fields

	mu    sync.RWMutex
	state *epochState // nil outside Run

	// policy is the visibility policy (policy.go). It lives at the
	// catalog level, not in epochState, so it survives epochs: written only by
	// SetPolicy under mu, read by viewers without mu.
	policy policyHolder
}

// epochState is everything one epoch owns. Discarded when the epoch ends, so
// the next epoch cannot inherit any of it. Guarded by Catalog.mu.
type epochState struct {
	ctx           context.Context // cancelled when the epoch ends
	deadline      time.Time       // readiness deadline of this epoch
	sources       []*sourceState  // index-aligned with Catalog.sources
	direct        map[string]*pbv1.Cluster
	agents        map[string]AgentRecord
	view          map[string]*pbv1.Cluster // canonical, admin-complete
	hidden        map[string]struct{}      // agents hidden by a key collision
	subscriptions map[*Subscription]struct{}
	discovery     *discoveryTracker // agent members for discovery (own lock)
	health        *healthMonitor    // agent health checks and their results (own lock); nil when disabled
	tunnels       *tunnelCensus     // latest gateway replica census; nil when disabled or unknown
	closed        bool
}

// New builds a catalog over at most one source per provider.
func New(opts Options, sources ...Source) (*Catalog, error) {
	if err := opts.Validate(); err != nil {
		return nil, err
	}
	c := &Catalog{opts: opts, log: opts.Logger}
	c.policy.loaded = make(chan struct{})
	seen := map[pbv1.ClusterProvider]string{}
	for _, source := range sources {
		if source == nil {
			return nil, errors.New("catalog: nil source")
		}
		descriptor := source.Descriptor()
		switch descriptor.Provider {
		case pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT, pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE:
		default:
			return nil, fmt.Errorf("catalog: source %q has unsupported provider %s", descriptor.Name, descriptor.Provider)
		}
		if other, dup := seen[descriptor.Provider]; dup {
			return nil, fmt.Errorf("catalog: sources %q and %q both provide %s", other, descriptor.Name, descriptor.Provider)
		}
		seen[descriptor.Provider] = descriptor.Name
		c.sources = append(c.sources, source)
		c.descriptors = append(c.descriptors, descriptor)
		if meta, ok := source.(ListMetadata); ok && c.listMeta == nil {
			c.listMeta = meta
		}
	}
	return c, nil
}

// Run serves one leadership epoch and blocks until ctx is cancelled (pass the
// RunWhenLeader ctx). The epoch starts from an EMPTY view, every source gets a
// fresh Sink, and the readiness deadline is start + ReadyTimeout. On return all
// source goroutines have exited, every subscriber was terminated with
// ErrEpochEnded and the epoch state is discarded. Returns ErrAlreadyRunning for
// a concurrent second Run, the source error if a source stopped on its own
// (which ends the epoch early), nil otherwise.
func (c *Catalog) Run(ctx context.Context) error {
	epochCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	state := c.newEpochState(epochCtx)
	if c.opts.Health.Clients != nil {
		state.health = newHealthMonitor(c.opts.Health, c.log, func(key string, gen uint64) {
			c.publishAgentHealth(state, key, gen)
		})
	}

	c.mu.Lock()
	if c.state != nil {
		c.mu.Unlock()
		return ErrAlreadyRunning
	}
	c.state = state
	c.mu.Unlock()
	c.log.TypedWithFields(logpkg.LogTypeKubernetes, map[string]any{
		"sources": len(c.sources), "ready_timeout": c.opts.ReadyTimeout.String(),
	}).Info("Cluster catalog epoch started")

	// The populator outlives the sources by design: it returns only after
	// endEpoch closed the tracker, then removes this epoch's agent caches.
	populatorDone := make(chan struct{})
	if c.opts.Discovery.Caches != nil {
		populator := newDiscoveryPopulator(state.discovery, c.opts.Discovery, c.log)
		go func() {
			defer close(populatorDone)
			populator.run(epochCtx)
		}()
	} else {
		close(populatorDone)
	}
	// The health monitor ends with the epoch ctx; its late publications find
	// the epoch gone (publishAgentHealth) and are dropped.
	healthDone := make(chan struct{})
	if state.health != nil {
		go func() {
			defer close(healthDone)
			state.health.run(epochCtx)
		}()
	} else {
		close(healthDone)
	}
	// Like health, the census ends with the epoch ctx and its late publication
	// finds the epoch gone.
	tunnelsDone := make(chan struct{})
	if c.opts.Tunnels.Source != nil {
		go func() {
			defer close(tunnelsDone)
			c.runTunnelCensus(epochCtx, state)
		}()
	} else {
		close(tunnelsDone)
	}

	failures := make(chan error, len(c.sources)) // buffered: senders never block
	var wg sync.WaitGroup
	for i, source := range c.sources {
		wg.Add(1)
		go func(source Source, s Sink) {
			defer wg.Done()
			if err := c.runSource(epochCtx, source, s); err != nil {
				failures <- err
			}
		}(source, &sink{catalog: c, state: state, source: state.sources[i]})
	}

	var runErr error
	select {
	case <-epochCtx.Done():
	case runErr = <-failures:
		c.log.TypedWithFields(logpkg.LogTypeKubernetes, map[string]any{"error": runErr.Error()}).
			Error("Cluster catalog source stopped; ending the epoch")
		cancel()
	}
	wg.Wait() // epochCtx is done on both paths: the health monitor is stopping too
	c.endEpoch(state)
	<-populatorDone
	<-healthDone
	<-tunnelsDone
	c.log.TypedInfo(logpkg.LogTypeKubernetes, "Cluster catalog epoch ended")
	return runErr
}

func (c *Catalog) runSource(ctx context.Context, source Source, s Sink) error {
	err := source.Run(ctx, s)
	if ctx.Err() != nil {
		return nil
	}
	if err == nil {
		err = errors.New("returned without error")
	}
	return fmt.Errorf("catalog source %q stopped while the epoch is live: %w", source.Descriptor().Name, err)
}

func (c *Catalog) newEpochState(ctx context.Context) *epochState {
	state := &epochState{
		ctx:           ctx,
		deadline:      time.Now().Add(c.opts.ReadyTimeout),
		direct:        map[string]*pbv1.Cluster{},
		agents:        map[string]AgentRecord{},
		view:          map[string]*pbv1.Cluster{},
		hidden:        map[string]struct{}{},
		subscriptions: map[*Subscription]struct{}{},
		discovery:     newDiscoveryTracker(c.opts.Discovery.Caches),
	}
	for _, descriptor := range c.descriptors {
		state.sources = append(state.sources, &sourceState{descriptor: descriptor, ready: make(chan struct{})})
	}
	return state
}

func (c *Catalog) endEpoch(state *epochState) {
	c.mu.Lock()
	defer c.mu.Unlock()
	state.closed = true
	if c.state == state {
		c.state = nil
	}
	for subscription := range state.subscriptions {
		subscription.terminate(ErrEpochEnded)
	}
	state.subscriptions = nil
	state.discovery.close()
}

// Running reports whether an epoch is being served right now. A false value
// is the "not ready" signal the service turns into Unavailable.
func (c *Catalog) Running() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.state != nil
}

// reresolveLocked recomputes the whole canonical view (membership changed),
// logs collision transitions and returns the changes. Every change of the
// direct member set passes here, so it also refreshes the subscribers'
// VALIDATION_PROGRESS flag (policy.go). CALLER HOLDS mu (write).
func (c *Catalog) reresolveLocked(state *epochState) []change {
	view, hidden := resolveView(state.direct, state.agents)
	applyAgentHealthLocked(state, view)
	c.logCollisionTransitions(state.hidden, hidden)
	changes := diffViews(state.view, view)
	state.view, state.hidden = view, hidden
	refreshProgressLocked(state)
	return changes
}

// upsertDirectLocked: an existing direct key only changes its own record
// (agent names depend on the direct KEY set, which is unchanged); a new key
// changes membership and re-resolves. CALLER HOLDS mu (write).
func (c *Catalog) upsertDirectLocked(state *epochState, entry Entry) []change {
	_, existed := state.direct[entry.key]
	state.direct[entry.key] = entry.direct
	if !existed {
		return c.reresolveLocked(state)
	}
	old := state.view[entry.key]
	state.view[entry.key] = entry.direct
	if changed, ok := diffRecord(entry.key, old, entry.direct); ok {
		return []change{changed}
	}
	return nil
}

// upsertAgentLocked: a phase-only change of an existing agent keeps every
// name (names depend on display names and direct keys only); anything else
// re-resolves. CALLER HOLDS mu (write).
func (c *Catalog) upsertAgentLocked(state *epochState, entry Entry) []change {
	previous, existed := state.agents[entry.key]
	state.agents[entry.key] = entry.agent
	if !existed || previous.DisplayName != entry.agent.DisplayName {
		return c.reresolveLocked(state)
	}
	if _, hidden := state.hidden[entry.key]; hidden {
		return nil
	}
	old := state.view[entry.key]
	if old == nil || old.GetProvider() != pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE {
		return c.reresolveLocked(state) // defensive: view out of step with the sets
	}
	// A phase change reaches the monitor only in publishLocked below, so a
	// record entering ACTIVE finds no ACTIVE member yet and starts UNKNOWN.
	record := agentHealthOverlayLocked(state, entry.key, agentProto(entry.key, old.GetName(), entry.agent.Phase))
	changed, ok := diffRecord(entry.key, old, record)
	if !ok {
		return nil
	}
	state.view[entry.key] = record
	return []change{changed}
}

// publishLocked fans canonical changes out to every subscriber through its
// viewer. A subscriber whose delta buffer is full is terminated with
// ErrSubscriberOverflow and removed. Every view mutation passes here, which is
// what keeps the discovery tracker a faithful mirror of the agent members.
// CALLER HOLDS mu (write).
func (c *Catalog) publishLocked(state *epochState, changes []change) {
	if len(changes) == 0 {
		return
	}
	state.discovery.observe(changes)
	if state.health != nil {
		state.health.observe(changes)
	}
	for subscription := range state.subscriptions {
		for _, changed := range changes {
			update, ok := translate(subscription.viewer, changed)
			if !ok {
				continue
			}
			if !subscription.offerDelta(update) {
				delete(state.subscriptions, subscription)
				subscription.terminate(ErrSubscriberOverflow)
				c.log.TypedWithFields(logpkg.LogTypeKubernetes, map[string]any{
					"buffer_size": c.opts.DeltaBufferSize, "subscribers": len(state.subscriptions),
				}).Warn("Cluster catalog subscriber overflowed its delta buffer; terminating it")
				break
			}
		}
	}
}

func (c *Catalog) logCollisionTransitions(before, after map[string]struct{}) {
	for key := range after {
		if _, was := before[key]; !was {
			c.log.TypedWithFields(logpkg.LogTypeKubernetes, map[string]any{"cluster_id": key}).
				Warn("Kubeconfig context equals an agent cluster id; the direct cluster wins and the agent cluster is hidden")
		}
	}
	for key := range before {
		if _, still := after[key]; !still {
			c.log.TypedWithFields(logpkg.LogTypeKubernetes, map[string]any{"cluster_id": key}).
				Info("Agent cluster key collision resolved; the agent cluster is visible again")
		}
	}
}

// List returns the viewer's ListClusters response. It first waits for
// readiness as the viewer requires (readiness.go), then reads the view.
func (c *Catalog) List(ctx context.Context, viewer Viewer) (*pbv1.ListClustersResponse, error) {
	state, err := c.waitReady(ctx, viewer)
	if err != nil {
		return nil, err
	}
	response := &pbv1.ListClustersResponse{}
	activeKey := ""
	if c.listMeta != nil {
		var lastValidation time.Time
		response.ValidationInProgress, lastValidation = c.listMeta.ValidationState()
		response.LastValidation = timestampOrNil(lastValidation)
		activeKey = c.listMeta.ActiveKey()
	}

	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.state != state {
		return nil, ErrNotRunning
	}
	for _, record := range visibleRecords(state.view, viewer) {
		response.Clusters = append(response.Clusters, clusterInfo(record, activeKey))
	}
	return response, nil
}

// Get returns one member visible to the viewer, ErrNotFound otherwise — an
// invisible member answers exactly like an absent one. Waits for readiness
// like List; clusteraccess.ErrVisibilityNotLoaded when the decision needs a
// policy that is not loaded.
func (c *Catalog) Get(ctx context.Context, viewer Viewer, key string) (*pbv1.ClusterInfo, error) {
	state, err := c.waitReady(ctx, viewer)
	if err != nil {
		return nil, err
	}
	activeKey := ""
	if c.listMeta != nil {
		activeKey = c.listMeta.ActiveKey()
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.state != state {
		return nil, ErrNotRunning
	}
	record := state.view[key]
	if err := checkRecord(viewer, record); err != nil {
		if isNotLoaded(err) {
			return nil, err
		}
		return nil, ErrNotFound
	}
	return clusterInfo(record, activeKey), nil
}

// Subscribe waits for readiness like List, then atomically registers a
// subscription and returns the viewer's snapshot (key order). The snapshot is
// NOT in the delta buffer, so its size never overflows the subscription; every
// change after it arrives through Next. The subscription ends with ctx, Close,
// overflow or the end of the epoch. Returned records are shared read-only.
func (c *Catalog) Subscribe(ctx context.Context, viewer Viewer) (*Subscription, []*pbv1.Cluster, error) {
	state, err := c.waitReady(ctx, viewer)
	if err != nil {
		return nil, nil, err
	}
	c.mu.Lock()
	if c.state != state || state.closed {
		c.mu.Unlock()
		return nil, nil, ErrNotRunning
	}
	snapshot := visibleRecords(state.view, viewer)
	subscription := newSubscription(c, state, viewer, c.opts.DeltaBufferSize)
	subscription.seesAllDirect = seesAllDirectLocked(state, viewer)
	state.subscriptions[subscription] = struct{}{}
	c.mu.Unlock()
	subscription.bindContext(ctx)
	return subscription, snapshot, nil
}

func (c *Catalog) unsubscribe(subscription *Subscription) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if subscription.state.subscriptions != nil {
		delete(subscription.state.subscriptions, subscription)
	}
}

// visibleRecords lists the viewer's records in key order.
func visibleRecords(view map[string]*pbv1.Cluster, viewer Viewer) []*pbv1.Cluster {
	keys := make([]string, 0, len(view))
	for key, record := range view {
		if sees(viewer, record) {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	records := make([]*pbv1.Cluster, 0, len(keys))
	for _, key := range keys {
		records = append(records, view[key])
	}
	return records
}

// clusterInfo is the List/Get projection of a canonical record. is_active is
// true only for the direct member whose key is the current kubeconfig context.
func clusterInfo(record *pbv1.Cluster, activeKey string) *pbv1.ClusterInfo {
	active := record.GetProvider() == pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT && record.GetId() == activeKey
	return kubernetes.ClusterInfoFromProto(record, active)
}
