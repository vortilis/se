// health_monitor.go is the leader-side health monitor of agent clusters.
// It runs inside Catalog.Run, one per epoch, like the
// discovery populator, and checks every ACTIVE agent member through its tunnel
// (health_probe.go), classifies the outcome
// (health_classify.go) and applies the transition rule (health_policy.go).
//
// WHEN IT CHECKS. A member is checked when it becomes ACTIVE (onboarding,
// recovery — every phase change is a new generation), when its access
// credential is replaced on this leader or the API rejects it
// (NotifyAgentCredential), on request (ProbeCluster / ForceRevalidate, at most
// once per ManualMinInterval), when the gateway replica census sees the agent
// of a failing member connected again or that of a healthy member connected to
// no replica (agentConnectivity), and on its timer: while healthy
// ConnectedInterval if the census sees the agent connected, Interval otherwise
// (censusRound, censusLost); RetryInterval while failing, backing off once
// UNHEALTHY. Data-path traffic never triggers a check, and neither does a
// credential that was evicted from this replica's cache — a check on eviction
// would evict the next cluster; a credential available again checks only a
// failing member.
//
// REVIEWS. A check always asks /readyz; it adds the two impersonation reviews
// when the client is new (the first check of a generation, a new or rejected
// credential, any failure — a client is kept only after a success), when the
// check was requested (a request during a check that did not review gets the
// next one at once), and once ReviewInterval has passed since the last
// passed review (at every check they would be two thirds of a cluster's
// check requests, for a permission that rarely changes).
//
// SLOTS. At most Parallelism checks run at once. A due check waits in the
// member table, not in a goroutine, and a free slot goes to a requested check
// first, then to the longest overdue one, so clusters that keep failing slowly
// cannot starve the others.
//
// FENCING. A result counts only for the member generation and credential epoch
// it started under: a member that left ACTIVE drops it; a credential replaced
// (or evicted) during the check, or a check that hit the tunnel fence of an old
// credential, voids it and the member is checked again. A 401 voids nothing:
// the check saw the very rejection it reports. The catalog re-reads the
// generation under its own lock before publishing (Catalog.publishAgentHealth).
//
// PUBLISHING. The monitor owns the published health. It only tells the
// catalog which member changed; the catalog reads the current value under its
// lock (published), so publications never put back an older value whatever
// order they run in.
//
// CLIENTS. A member keeps the probe client of its generation and credential
// epoch after a success and drops it after any failure or change, so a fresh
// one picks up a rotated credential. A client resolves its credential without
// evicting another cluster from the access cache
// (registry.WithoutCapacityEviction). Clients are closed outside the monitor's
// lock; ones dropped while the catalog lock is held (observe) are handed to
// the run loop.
//
// LOCK ORDER. Catalog.mu → healthMonitor.mu. The monitor never takes the
// catalog lock while holding its own: publish runs after unlocking.
package catalog

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/registry"
	"vortilis.com/vorpilot/internal/enterprise/remotecluster"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// HealthClients builds probe clients (ConfigHealthClients, health_probe.go).
type HealthClients interface {
	NewAgentHealthClient(ctx context.Context, clusterID string) (AgentHealthClient, error)
}

// AgentCredentialChange is what happened to an agent's access credential on
// this replica; agentCredentialLifecycle maps the access cache's events.
type AgentCredentialChange uint8

const (
	// AgentCredentialReplaced: rotated, invalidated or ended. A check of the
	// old version is void and the member is checked again at once.
	AgentCredentialReplaced AgentCredentialChange = iota
	// AgentCredentialRejected: the Kubernetes API answered the current version
	// with 401. A check in flight stands — it saw the rejection; an idle
	// member is checked at once.
	AgentCredentialRejected
	// AgentCredentialEvicted: dropped from this replica's access cache to make
	// room. A check in flight is void and retried after RetryInterval; an idle
	// member keeps its schedule.
	AgentCredentialEvicted
	// AgentCredentialAvailable: usable again after an unavailable interval. It
	// replaces nothing; a failing idle member is checked at once.
	AgentCredentialAvailable
)

// HealthOptions parameterize the monitor (catalogconfig.Config Health*). A nil
// Clients disables it: agent members then stay UNKNOWN.
type HealthOptions struct {
	Clients           HealthClients
	Interval          time.Duration
	RetryInterval     time.Duration
	DegradedAfter     int
	UnhealthyAfter    time.Duration
	Freshness         time.Duration
	ProbeTimeout      time.Duration
	Parallelism       int
	ManualMinInterval time.Duration
	// ConnectedInterval: the wait after a success while the census sees the
	// agent; zero (or not above Interval) keeps Interval.
	ConnectedInterval time.Duration
	// ReviewInterval: the impersonation reviews of a member whose client is
	// kept run at most this often; zero runs them on every check.
	ReviewInterval time.Duration
}

func (o HealthOptions) validate() error {
	if o.Clients == nil {
		return nil
	}
	if o.Interval <= 0 || o.RetryInterval <= 0 || o.UnhealthyAfter <= 0 || o.Freshness <= 0 ||
		o.ProbeTimeout <= 0 || o.ManualMinInterval <= 0 || o.DegradedAfter <= 0 || o.Parallelism <= 0 ||
		o.ConnectedInterval < 0 || o.ReviewInterval < 0 {
		return fmt.Errorf("catalog: health options must be positive (ConnectedInterval and ReviewInterval may be zero), got %+v", o)
	}
	return nil
}

func (o HealthOptions) policy() healthPolicy {
	return healthPolicy{
		interval: o.Interval, retry: o.RetryInterval, degradedAfter: o.DegradedAfter,
		unhealthyAfter: o.UnhealthyAfter, freshness: o.Freshness, connected: o.ConnectedInterval,
	}
}

type healthMonitor struct {
	opts    HealthOptions
	policy  healthPolicy
	log     *logpkg.Logger
	now     func() time.Time
	publish func(key string, gen uint64)

	mu       sync.Mutex
	members  map[string]*healthMember
	nextGen  uint64
	inflight int                 // running checks, at most Parallelism
	retired  []AgentHealthClient // dropped under the catalog lock; closed by run
	closed   bool
	// connected: the keys whose agent the latest answered census round saw on
	// some replica; nil while the census has not answered or fails (censusLost).
	connected map[string]bool

	wake chan struct{}  // cap 1
	wg   sync.WaitGroup // checks; Add only under mu while !closed
}

// healthResult answers a waiter: the published health and, when the check
// did not pass, what it saw — the published status does not show a failure
// below DegradedAfter, nor a check this replica could not run.
type healthResult struct {
	health  agentHealth
	failure string
}

// healthMember is one agent member's monitor state. Guarded by mu.
type healthMember struct {
	key        string
	phase      pbv1.ClusterPhase
	gen        uint64
	credential uint64 // bumps whenever a check in flight becomes void
	running    bool
	requested  bool // a request waits for a slot: served first
	recheckNow bool // the voided check is repeated at once (else after RetryInterval)
	// movedDuringCheck: the agent came back or left while a check ran, which
	// may have started before; the latest move counts (agentConnectivity).
	movedDuringCheck agentMove
	due              time.Time // next check; zero: none scheduled
	staleRun         int       // consecutive stale verdicts
	lastManual       time.Time
	reviewedAt       time.Time // the latest healthy check that ran the reviews
	// reviewNext: a request came while a check ran whose reviews were already
	// decided; the next check runs them, at once if the running one did not.
	reviewNext bool
	track      healthTrack
	waiters    []chan healthResult

	client           AgentHealthClient
	clientGen        uint64
	clientCredential uint64
}

func (m *healthMember) active() bool { return m.phase == pbv1.ClusterPhase_CLUSTER_PHASE_ACTIVE }

// agentMove is what the replica census saw of a member's agent while a check
// of it ran.
type agentMove uint8

const (
	agentStayed agentMove = iota
	agentCameBack
	agentLeft
)

// contradicts reports whether a counted verdict may predate the move: a
// failure after the agent came back, a success after it left. Only then is
// the member checked again at once — a verdict that agrees with the move
// stands, so two "no agent" answers stay RetryInterval apart.
func (move agentMove) contradicts(verdict healthVerdict) bool {
	return move == agentCameBack && !verdict.healthy || move == agentLeft && verdict.healthy
}

func newHealthMonitor(opts HealthOptions, log *logpkg.Logger, publish func(string, uint64)) *healthMonitor {
	return &healthMonitor{
		opts: opts, policy: opts.policy(), log: log, now: time.Now, publish: publish,
		members: map[string]*healthMember{},
		wake:    make(chan struct{}, 1),
	}
}

// observe mirrors canonical changes (Catalog.publishLocked, under Catalog.mu).
// Only a phase change or a removal starts a new generation; the monitor's own
// status publications leave the phase alone.
func (m *healthMonitor) observe(changes []change) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return
	}
	now := m.now()
	for _, c := range changes {
		switch {
		case isAgentRecord(c.new):
			m.setPhaseLocked(c.key, c.new.GetPhase(), now)
		case isAgentRecord(c.old):
			m.setPhaseLocked(c.key, pbv1.ClusterPhase_CLUSTER_PHASE_UNSPECIFIED, now)
		}
	}
	m.signal()
}

func (m *healthMonitor) setPhaseLocked(key string, phase pbv1.ClusterPhase, now time.Time) {
	member := m.members[key]
	if member == nil {
		if phase != pbv1.ClusterPhase_CLUSTER_PHASE_ACTIVE {
			return
		}
		member = &healthMember{key: key}
		m.members[key] = member
	} else if member.phase == phase {
		return
	}
	m.nextGen++
	member.phase, member.gen = phase, m.nextGen
	member.track, member.due, member.lastManual, member.reviewedAt = healthTrack{}, time.Time{}, time.Time{}, time.Time{}
	member.requested, member.recheckNow, member.movedDuringCheck, member.staleRun, member.reviewNext = false, false, agentStayed, 0, false
	m.retireClientLocked(member)
	if member.active() {
		member.due = now
	} else {
		m.releaseWaitersLocked(member, healthResult{})
	}
	m.forgetIfIdleLocked(member)
}

// published returns key's health if gen is still its ACTIVE generation (taken
// under Catalog.mu by publishAgentHealth).
func (m *healthMonitor) published(key string, gen uint64) (agentHealth, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	member := m.members[key]
	if m.closed || member == nil || !member.active() || member.gen != gen {
		return agentHealth{}, false
	}
	return member.track.published, true
}

// activeHealth returns the health of key's current ACTIVE generation, if any
// (taken under Catalog.mu when a record is rebuilt).
func (m *healthMonitor) activeHealth(key string) (agentHealth, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	member := m.members[key]
	if m.closed || member == nil || !member.active() {
		return agentHealth{}, false
	}
	return member.track.published, true
}

// request asks for a check of key now. With wait, the returned channel gets
// the result of the next completed check (or is closed if the epoch ends).
// Within ManualMinInterval of the last request no new check starts; a waiter
// then gets the current health at once. ok is false when key is not an ACTIVE
// member; triggered reports whether a check was scheduled or is already
// running.
func (m *healthMonitor) request(key string, wait bool) (result <-chan healthResult, triggered, ok bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	member := m.members[key]
	if m.closed || member == nil || !member.active() {
		return nil, false, false
	}
	var ch chan healthResult
	if wait {
		ch = make(chan healthResult, 1)
	}
	now := m.now()
	if !member.running && !member.lastManual.IsZero() && now.Sub(member.lastManual) < m.opts.ManualMinInterval {
		if ch != nil {
			ch <- healthResult{health: member.track.published}
		}
		return ch, false, true
	}
	member.lastManual = now
	if !member.running {
		member.due, member.requested = now, true
		m.signal()
	} else {
		member.reviewNext = true
	}
	if ch != nil {
		member.waiters = append(member.waiters, ch)
	}
	return ch, true, true
}

// requestAll schedules a check of every ACTIVE member allowed by see; it
// reports how many were scheduled.
func (m *healthMonitor) requestAll(see func(key string) bool) int {
	m.mu.Lock()
	keys := make([]string, 0, len(m.members))
	for key, member := range m.members {
		if member.active() && see(key) {
			keys = append(keys, key)
		}
	}
	m.mu.Unlock()
	scheduled := 0
	for _, key := range keys {
		if _, triggered, _ := m.request(key, false); triggered {
			scheduled++
		}
	}
	return scheduled
}

// credentialChanged applies an access-credential change of key (see
// AgentCredentialChange).
func (m *healthMonitor) credentialChanged(key string, change AgentCredentialChange) {
	m.mu.Lock()
	defer m.mu.Unlock()
	member := m.members[key]
	if m.closed || member == nil || !member.active() {
		return
	}
	now := m.now()
	switch change {
	case AgentCredentialAvailable:
		if member.running || member.track.failures == 0 {
			return
		}
		member.due = now
	case AgentCredentialRejected:
		m.retireClientLocked(member)
		if member.running {
			return
		}
		member.due = now
	case AgentCredentialEvicted:
		member.credential++
		m.retireClientLocked(member)
		if !member.running {
			return
		}
	default:
		member.credential++
		m.retireClientLocked(member)
		if member.running {
			member.recheckNow = true
		} else {
			member.due = now
		}
	}
	m.signal()
}

// agentConnectivity acts on the replica census (tunnel_replicas.go) seeing
// key's agent connected again after none was (connected) or connected to no
// replica any more. A return checks a failing key at once: the cluster is
// likely back, no need to wait for a retry that may have backed off to
// Interval. A departure checks a healthy key at once instead of after
// Interval, so an agent that is gone shows within seconds. A check running
// meanwhile may have started before the change: the next one follows it at
// once if its verdict contradicts the change (agentMove.contradicts).
func (m *healthMonitor) agentConnectivity(key string, connected bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	member := m.members[key]
	if m.closed || member == nil || !member.active() {
		return
	}
	if member.running {
		member.movedDuringCheck = agentLeft
		if connected {
			member.movedDuringCheck = agentCameBack
		}
		return
	}
	if failing := member.track.failures > 0; failing != connected {
		return // a return to a healthy key, a departure from a failing one
	}
	member.due = m.now()
	m.signal()
}

// censusRound records which agents an answered census round saw on some
// replica (connected: tunnels per key). A healthy member of one of them waits
// ConnectedInterval after its next success; the ones already scheduled keep
// their time. The map is reused round after round.
func (m *healthMonitor) censusRound(connected map[string]int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return
	}
	if m.connected == nil {
		m.connected = make(map[string]bool, len(connected))
	}
	clear(m.connected)
	for key, count := range connected {
		if count > 0 {
			m.connected[key] = true
		}
	}
}

// censusLost forgets the census when a round fails: without it nobody would
// notice an agent leaving, so a healthy member scheduled further out than
// Interval after its last success is brought back to that. A failing or
// stale-retrying member keeps its schedule: its retry (or backoff) is no
// connected wait.
func (m *healthMonitor) censusLost() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.connected == nil {
		return
	}
	m.connected = nil
	now := m.now()
	pulled := false
	for _, member := range m.members {
		if !member.active() || member.running || member.due.IsZero() || member.track.lastSuccess.IsZero() ||
			member.track.failures > 0 || member.staleRun > 0 {
			continue
		}
		if latest := member.track.lastSuccess.Add(m.opts.Interval); member.due.After(latest) {
			member.due = latest
			if latest.Before(now) {
				member.due = now
			}
			pulled = true
		}
	}
	if pulled {
		m.signal()
	}
}

func (m *healthMonitor) signal() {
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

// run schedules checks until ctx (the epoch) ends, then waits for the checks
// in flight and releases every client and waiter.
func (m *healthMonitor) run(ctx context.Context) {
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	for {
		wait := m.dispatch(ctx)
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(wait)
		select {
		case <-ctx.Done():
			m.shutdown()
			return
		case <-m.wake:
		case <-timer.C:
		}
	}
}

// dispatch hands the free slots to due checks, expires stale HEALTHY members,
// closes retired clients and returns how long to sleep. A due check that got
// no slot needs no timer: the finishing check signals.
func (m *healthMonitor) dispatch(ctx context.Context) time.Duration {
	type publication struct {
		key string
		gen uint64
	}
	var publications []publication
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return time.Hour
	}
	now := m.now()
	wait := m.opts.Interval
	var due []*healthMember
	for _, member := range m.members {
		if !member.active() {
			continue
		}
		if track, changed := m.policy.expire(member.track, now); changed {
			member.track = track
			publications = append(publications, publication{member.key, member.gen})
		}
		if until := m.policy.freshUntil(member.track); !until.IsZero() {
			wait = minPositive(wait, until.Sub(now))
		}
		switch {
		case member.running || member.due.IsZero():
		case member.due.After(now):
			wait = minPositive(wait, member.due.Sub(now))
		default:
			due = append(due, member)
		}
	}
	slices.SortFunc(due, func(a, b *healthMember) int {
		if a.requested != b.requested {
			if a.requested {
				return -1
			}
			return 1
		}
		return a.due.Compare(b.due)
	})
	for _, member := range due {
		if m.inflight >= m.opts.Parallelism {
			break
		}
		m.inflight++
		reviews := m.reviewsDueLocked(member, now)
		member.running, member.due, member.requested, member.recheckNow, member.reviewNext = true, time.Time{}, false, false, false
		m.wg.Add(1)
		go m.check(ctx, member, member.gen, member.credential, reviews)
	}
	retired := m.retired
	m.retired = nil
	m.mu.Unlock()
	closeHealthClients(retired)
	for _, p := range publications {
		m.publish(p.key, p.gen)
	}
	return wait
}

func minPositive(current, candidate time.Duration) time.Duration {
	if candidate <= 0 {
		return time.Millisecond // due now: dispatch again promptly
	}
	if candidate < current {
		return candidate
	}
	return current
}

// reviewsDueLocked reports whether the check about to start runs the
// impersonation reviews (REVIEWS in the file comment): a requested check, a
// member without a kept client of its generation and credential, or reviews
// older than ReviewInterval. CALLER HOLDS mu.
func (m *healthMonitor) reviewsDueLocked(member *healthMember, now time.Time) bool {
	return member.requested || member.reviewNext || m.opts.ReviewInterval <= 0 ||
		member.client == nil || member.clientGen != member.gen || member.clientCredential != member.credential ||
		now.Sub(member.reviewedAt) >= m.opts.ReviewInterval
}

// check runs one check of member, which holds a slot (running is set).
func (m *healthMonitor) check(ctx context.Context, member *healthMember, gen, credential uint64, reviews bool) {
	defer m.wg.Done()
	verdict, client, reviewed := m.probe(ctx, member, gen, credential, reviews)
	m.finish(member, gen, credential, verdict, client, reviewed)
}

// probe takes or builds the member's client and runs one probe, with the
// reviews when asked for or when the client is new (reviewed says whether they
// ran). It returns the client only after a success (a failing one is closed
// here). A check the epoch's end cut short is stale: the cancellation says
// nothing about the cluster.
func (m *healthMonitor) probe(ctx context.Context, member *healthMember, gen, credential uint64, reviews bool) (healthVerdict, AgentHealthClient, bool) {
	client := m.takeClient(member, gen, credential)
	if client == nil {
		// A new client is a new credential or the first check after a
		// failure: its permissions are unconfirmed (dispatch saw the same, unless
		// the client was retired in between).
		reviews = true
		buildCtx, cancel := context.WithTimeout(registry.WithoutCapacityEviction(ctx), m.opts.ProbeTimeout)
		built, err := m.opts.Clients.NewAgentHealthClient(buildCtx, member.key)
		cancel()
		switch {
		case ctx.Err() != nil:
			if built != nil {
				built.Close()
			}
			return healthVerdict{stale: true}, nil, false
		case err != nil:
			return classifyHealthBuildError(err), nil, false
		case built == nil:
			return classifyHealthBuildError(errors.New("health client builder returned no client")), nil, false
		}
		client = built
	}
	trace := &remotecluster.DialTrace{}
	probeCtx, cancel := context.WithTimeout(remotecluster.WithDialTrace(ctx, trace), m.opts.ProbeTimeout)
	observation := client.Probe(probeCtx, reviews)
	cancel()
	verdict := classifyHealthObservation(observation, trace.Stage())
	if ctx.Err() != nil {
		verdict = healthVerdict{stale: true}
	}
	if !verdict.healthy {
		client.Close()
		return verdict, nil, reviews
	}
	return verdict, client, reviews
}

func (m *healthMonitor) takeClient(member *healthMember, gen, credential uint64) AgentHealthClient {
	m.mu.Lock()
	defer m.mu.Unlock()
	client := member.client
	if client == nil || member.clientGen != gen || member.clientCredential != credential {
		m.retireClientLocked(member)
		return nil
	}
	member.client = nil
	return client
}

// checkOutcome is what finish does once the monitor's lock is released.
type checkOutcome struct {
	closeClient   AgentHealthClient
	publish       bool
	previous      agentHealth
	result        healthResult
	waiters       []chan healthResult
	warnLocalSkip bool
}

// finish frees the slot, settles a check (settleLocked) and acts on the
// outcome outside the lock.
func (m *healthMonitor) finish(member *healthMember, gen, credential uint64, verdict healthVerdict, client AgentHealthClient, reviewed bool) {
	m.mu.Lock()
	outcome := m.settleLocked(member, gen, credential, verdict, client, reviewed)
	m.mu.Unlock()
	if outcome.closeClient != nil {
		outcome.closeClient.Close()
	}
	if outcome.publish {
		m.publish(member.key, gen)
		m.logVerdict(member.key, verdict, outcome.previous, outcome.result.health)
	}
	if outcome.warnLocalSkip {
		m.log.TypedWithFields(logpkg.LogTypeKubernetes, map[string]any{"cluster_id": member.key, "check": verdict.detail}).
			Warn("Agent cluster health check skipped; it is retried while the status ages")
	}
	for _, waiter := range outcome.waiters {
		waiter <- outcome.result
	}
	m.signal()
}

// settleLocked applies a check's verdict and keeps its client when the result
// counts. CALLER HOLDS mu.
//
//	fresh   → policy, publication, waiters answered
//	voided  → again at once (replaced) or after RetryInterval (evicted)
//	stale   → again at once the first time, then after RetryInterval
//	stale for want of this replica's resources → after RetryInterval, waiters
//	          answered with the reason
func (m *healthMonitor) settleLocked(member *healthMember, gen, credential uint64, verdict healthVerdict, client AgentHealthClient, reviewed bool) checkOutcome {
	m.inflight--
	member.running = false
	outcome := checkOutcome{closeClient: client}
	current := !m.closed && m.members[member.key] == member && member.active() && member.gen == gen
	voided := member.credential != credential
	now := m.now()
	switch {
	case !current:
	case !voided && !verdict.stale:
		if client != nil && member.client == nil {
			member.client, member.clientGen, member.clientCredential = client, gen, credential
			outcome.closeClient = nil
		}
		m.applyVerdictLocked(member, verdict, now, &outcome)
		if verdict.healthy && reviewed {
			member.reviewedAt = now
		}
		switch {
		case member.reviewNext && reviewed:
			member.reviewNext = false // the request during this check got its reviews
		case member.reviewNext:
			member.due = now // a request during this check, which did not review
		}
		if member.movedDuringCheck.contradicts(verdict) {
			member.due = now
		}
	default:
		m.rescheduleLocked(member, verdict, voided, now, &outcome)
	}
	member.movedDuringCheck = agentStayed
	m.forgetIfIdleLocked(member)
	return outcome
}

// applyVerdictLocked runs the policy on a result that counts. CALLER HOLDS mu.
func (m *healthMonitor) applyVerdictLocked(member *healthMember, verdict healthVerdict, now time.Time, outcome *checkOutcome) {
	outcome.previous = member.track.published
	var delay time.Duration
	member.track, delay = m.policy.next(member.track, verdict, now)
	if verdict.healthy {
		delay = m.policy.healthyDelay(m.connected[member.key])
	}
	member.due, member.staleRun = now.Add(delay), 0
	outcome.result = healthResult{health: member.track.published}
	if !verdict.healthy {
		outcome.result.failure = verdict.detail
	}
	outcome.publish = true // last_check moved at least
	outcome.waiters, member.waiters = member.waiters, nil
}

// rescheduleLocked schedules the member again after a check that counted for
// nothing — voided by a credential change, or stale. CALLER HOLDS mu.
func (m *healthMonitor) rescheduleLocked(member *healthMember, verdict healthVerdict, voided bool, now time.Time, outcome *checkOutcome) {
	if voided {
		member.due = now
		if !member.recheckNow {
			member.due = now.Add(m.opts.RetryInterval)
		}
		member.recheckNow = false
		return
	}
	member.staleRun++
	member.due = now
	if verdict.local || member.staleRun > 1 {
		member.due = now.Add(m.opts.RetryInterval)
	}
	if verdict.local {
		outcome.warnLocalSkip = member.staleRun == 1
		outcome.result = healthResult{health: member.track.published, failure: verdict.detail}
		outcome.waiters, member.waiters = member.waiters, nil
	}
}

// logVerdict logs status transitions at Info and failures that do not change
// the status (debounce, a lasting outage) at Debug.
func (m *healthMonitor) logVerdict(key string, verdict healthVerdict, previous, result agentHealth) {
	fields := map[string]any{
		"cluster_id": key, "status": result.status.String(), "reason": publicReason(result.reason).String(),
		"previous": previous.status.String(),
	}
	if !verdict.healthy {
		fields["check"] = verdict.detail
	}
	entry := m.log.TypedWithFields(logpkg.LogTypeKubernetes, fields)
	switch {
	case !result.sameAs(previous):
		entry.Info("Agent cluster health changed")
	case !verdict.healthy:
		entry.Debug("Agent cluster health check failed")
	}
}

// retireClientLocked drops the member's idle client; run closes it.
// CALLER HOLDS mu.
func (m *healthMonitor) retireClientLocked(member *healthMember) {
	if member.client != nil {
		m.retired = append(m.retired, member.client)
		member.client = nil
	}
}

// releaseWaitersLocked answers every waiter of a member that stops being
// checked. CALLER HOLDS mu.
func (m *healthMonitor) releaseWaitersLocked(member *healthMember, result healthResult) {
	for _, waiter := range member.waiters {
		waiter <- result
	}
	member.waiters = nil
}

// forgetIfIdleLocked drops a member that is no longer ACTIVE once nothing
// references it. CALLER HOLDS mu.
func (m *healthMonitor) forgetIfIdleLocked(member *healthMember) {
	if member.active() || member.running || member.client != nil || len(member.waiters) > 0 {
		return
	}
	if m.members[member.key] == member {
		delete(m.members, member.key)
	}
}

// shutdown ends the epoch: no new checks, the running ones finish (bounded by
// ProbeTimeout after ctx), then every client and waiter is released.
func (m *healthMonitor) shutdown() {
	m.mu.Lock()
	m.closed = true
	m.mu.Unlock()
	m.wg.Wait()
	m.mu.Lock()
	retired := m.retired
	m.retired = nil
	for _, member := range m.members {
		if member.client != nil {
			retired = append(retired, member.client)
			member.client = nil
		}
		for _, waiter := range member.waiters {
			close(waiter)
		}
		member.waiters = nil
	}
	m.members = map[string]*healthMember{}
	m.mu.Unlock()
	closeHealthClients(retired)
}

func closeHealthClients(clients []AgentHealthClient) {
	for _, client := range clients {
		client.Close()
	}
}
