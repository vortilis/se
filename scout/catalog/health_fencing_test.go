// health_fencing_test.go pins what a check in flight is worth when the world
// moves under it, and what each access-credential event — or an agent the
// replica census sees return or leave, also while a check runs — does.
// Probes take their outcome when they start and are held at a gate, so the
// failing result of a voided check really arrives; with DegradedAfter 1 a
// single counted failure would publish DEGRADED, so silence proves the result
// was dropped. Also pinned: a replica that lacks its own resources reports no
// failure, a repeated stale verdict pauses, and a publication always installs
// the monitor's current value.
package catalog

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/registry"
	"vortilis.com/vorpilot/internal/enterprise/remotecluster"
)

// fencingCatalog is a catalog whose one agent is HEALTHY, with DegradedAfter 1
// and a subscription opened after that.
func fencingCatalog(t *testing.T, tune func(*HealthOptions)) (*healthCatalog, *Subscription) {
	t.Helper()
	verifyNoLeaks(t)
	clients := newFakeHealthClients()
	opts := healthOptions(t, clients)
	opts.Health.DegradedAfter = 1
	if tune != nil {
		tune(&opts.Health)
	}
	h := startHealthCatalog(t, opts, agent(t, healthAgentA, "alpha", phaseActive))
	h.waitStatus(t, healthAgentA, statusHealthy)
	subscription, _ := subscribe(t, h.Catalog, admin)
	return h, subscription
}

// holdFailingCheck starts a check of healthAgentA that will report outcome
// once the returned gate closes, and switches the script back to healthy for
// any later check.
func holdFailingCheck(t *testing.T, h *healthCatalog, outcome AgentHealthObservation) chan struct{} {
	t.Helper()
	gate := make(chan struct{})
	h.clients.set(func(f *fakeHealthClients) { f.gate = gate; f.outcome[healthAgentA] = outcome })
	for len(h.clients.started) > 0 {
		<-h.clients.started
	}
	h.TriggerAgentHealth(admin, healthAgentA)
	waitStarted(t, h.clients)
	h.clients.set(func(f *fakeHealthClients) { f.gate = nil; delete(f.outcome, healthAgentA) })
	return gate
}

func TestHealthFencing_ReplacedCredentialVoidsTheCheckInFlight(t *testing.T) {
	h, subscription := fencingCatalog(t, nil)
	probes := h.clients.count(h.clients.probes, healthAgentA)
	gate := holdFailingCheck(t, h, apiNotReady())
	h.NotifyAgentCredential(healthAgentA, AgentCredentialReplaced)
	close(gate)

	require.Eventually(t, func() bool { return h.clients.count(h.clients.probes, healthAgentA) >= probes+2 },
		testWait, time.Millisecond, "the replaced credential is checked again")
	expectQuiet(t, subscription)
	assert.Equal(t, statusHealthy, h.record(t, healthAgentA).GetStatus())
}

func TestHealthFencing_PhaseChangeVoidsTheCheckInFlight(t *testing.T) {
	h, subscription := fencingCatalog(t, nil)
	gate := holdFailingCheck(t, h, apiNotReady())
	h.upsert(t, healthAgentA, "alpha", phasePending)
	h.upsert(t, healthAgentA, "alpha", phaseActive)
	close(gate)

	for _, want := range []pbv1.ClusterPhase{phasePending, phaseActive} {
		update := next(t, subscription)
		assert.Equal(t, want, update.GetCluster().GetPhase())
		assert.Equal(t, statusUnknown, update.GetCluster().GetStatus())
	}
	update := next(t, subscription)
	assert.Equal(t, statusHealthy, update.GetCluster().GetStatus(), "the old generation's failure never shows")
}

func TestHealthFencing_RemoveAndReAddVoidsTheCheckInFlight(t *testing.T) {
	h, subscription := fencingCatalog(t, nil)
	gate := holdFailingCheck(t, h, apiNotReady())
	h.agents.Remove(healthAgentA)
	h.upsert(t, healthAgentA, "alpha", phaseActive)
	close(gate)

	assert.Equal(t, pbv1.ClusterUpdate_REMOVED, next(t, subscription).GetAction())
	assert.Equal(t, statusUnknown, next(t, subscription).GetCluster().GetStatus(), "re-added as UNKNOWN")
	assert.Equal(t, statusHealthy, next(t, subscription).GetCluster().GetStatus())
}

// A 401 voids nothing: the check in flight saw the rejection it reports.
func TestHealthFencing_RejectedCredentialKeepsTheCheckThatSawIt(t *testing.T) {
	h, subscription := fencingCatalog(t, func(o *HealthOptions) { o.RetryInterval = time.Second })
	gate := holdFailingCheck(t, h, AgentHealthObservation{Step: AgentHealthStepReadyz, Status: 401})
	h.NotifyAgentCredential(healthAgentA, AgentCredentialRejected) // what the 401 sets off, mid-check
	close(gate)

	update := next(t, subscription)
	assert.Equal(t, statusDegraded, update.GetCluster().GetStatus())
	assert.Equal(t, pbv1.ClusterStatusReason_CLUSTER_STATUS_REASON_AUTH_REJECTED, update.GetCluster().GetReason())
}

// An eviction starts no check of its own (that check would evict the next
// cluster); a check it voids is retried after RetryInterval, not at once.
func TestHealthFencing_EvictionStartsNoCheck(t *testing.T) {
	h, subscription := fencingCatalog(t, func(o *HealthOptions) {
		o.Interval, o.Freshness, o.RetryInterval = time.Second, 3*time.Second, 300*time.Millisecond
	})
	probes := h.clients.count(h.clients.probes, healthAgentA)
	h.NotifyAgentCredential(healthAgentA, AgentCredentialEvicted)
	time.Sleep(100 * time.Millisecond)
	assert.Equal(t, probes, h.clients.count(h.clients.probes, healthAgentA), "an idle member keeps its schedule")

	gate := holdFailingCheck(t, h, apiNotReady())
	h.NotifyAgentCredential(healthAgentA, AgentCredentialEvicted)
	close(gate)
	time.Sleep(100 * time.Millisecond)
	assert.Equal(t, probes+1, h.clients.count(h.clients.probes, healthAgentA), "the voided check is not repeated at once")
	expectQuiet(t, subscription)
	require.Eventually(t, func() bool { return h.clients.count(h.clients.probes, healthAgentA) == probes+2 },
		testWait, time.Millisecond, "but after RetryInterval")
}

func TestHealthFencing_AvailabilityRechecksOnlyAFailingMember(t *testing.T) {
	h, _ := fencingCatalog(t, func(o *HealthOptions) {
		o.Interval, o.Freshness, o.RetryInterval = time.Second, 3*time.Second, time.Second
	})
	probes := h.clients.count(h.clients.probes, healthAgentA)
	h.NotifyAgentCredential(healthAgentA, AgentCredentialAvailable)
	time.Sleep(100 * time.Millisecond)
	assert.Equal(t, probes, h.clients.count(h.clients.probes, healthAgentA), "a healthy member is not re-checked")

	h.clients.set(func(f *fakeHealthClients) {
		f.outcome[healthAgentA] = AgentHealthObservation{Step: AgentHealthStepReadyz, Err: registry.ErrAccessCredentialUnavailable}
	})
	require.True(t, h.TriggerAgentHealth(admin, healthAgentA))
	h.waitStatus(t, healthAgentA, statusDegraded, pbv1.ClusterStatusReason_CLUSTER_STATUS_REASON_ACCESS_UNAVAILABLE)
	h.clients.set(func(f *fakeHealthClients) { delete(f.outcome, healthAgentA) })
	started := time.Now()
	h.NotifyAgentCredential(healthAgentA, AgentCredentialAvailable)
	h.waitStatus(t, healthAgentA, statusHealthy)
	assert.Less(t, time.Since(started), 700*time.Millisecond, "checked at once, not at the 1s retry")
}

// connectivity reports what the replica census saw of healthAgentA's agent.
func connectivity(h *healthCatalog, connected bool) {
	h.mu.RLock()
	state := h.state
	h.mu.RUnlock()
	changes := agentChanges{departed: []string{healthAgentA}}
	if connected {
		changes = agentChanges{returned: []string{healthAgentA}}
	}
	h.recheckAgentConnectivity(state, changes)
}

func noAgentConnected() AgentHealthObservation {
	return AgentHealthObservation{Step: AgentHealthStepReadyz, Err: noAgentAnywhere()}
}

// The replica census seeing a failing cluster's agent connected again checks
// it at once, not at the next retry (backed off while UNHEALTHY); a departure
// from a failing cluster changes nothing.
func TestHealthFencing_ReturnedAgentRechecksOnlyAFailingMember(t *testing.T) {
	h, _ := fencingCatalog(t, func(o *HealthOptions) {
		o.Interval, o.Freshness, o.RetryInterval = time.Hour, 2*time.Hour, time.Hour
	})
	probes := h.clients.count(h.clients.probes, healthAgentA)
	connectivity(h, true)
	time.Sleep(100 * time.Millisecond)
	assert.Equal(t, probes, h.clients.count(h.clients.probes, healthAgentA), "a healthy member is not re-checked")

	h.clients.set(func(f *fakeHealthClients) { f.outcome[healthAgentA] = noAgentConnected() })
	require.True(t, h.TriggerAgentHealth(admin, healthAgentA))
	// No agent connected anywhere: an outage, UNHEALTHY at the DEGRADED threshold (1 here).
	h.waitStatus(t, healthAgentA, statusUnhealthy, pbv1.ClusterStatusReason_CLUSTER_STATUS_REASON_TUNNEL_UNAVAILABLE)
	probes = h.clients.count(h.clients.probes, healthAgentA)
	connectivity(h, false)
	time.Sleep(100 * time.Millisecond)
	assert.Equal(t, probes, h.clients.count(h.clients.probes, healthAgentA), "a departure from a failing member is not checked")

	h.clients.set(func(f *fakeHealthClients) { delete(f.outcome, healthAgentA) })
	connectivity(h, true)
	h.waitStatus(t, healthAgentA, statusHealthy) // the backed-off retry is an hour away
}

// The replica census seeing a healthy cluster's agent connected to no replica
// checks it at once, not after Interval.
func TestHealthFencing_DepartedAgentChecksAHealthyMember(t *testing.T) {
	h, _ := fencingCatalog(t, func(o *HealthOptions) {
		o.Interval, o.Freshness, o.RetryInterval = time.Hour, 2*time.Hour, time.Second
	})
	h.clients.set(func(f *fakeHealthClients) { f.outcome[healthAgentA] = noAgentConnected() })
	connectivity(h, false)
	h.waitStatus(t, healthAgentA, statusUnhealthy, pbv1.ClusterStatusReason_CLUSTER_STATUS_REASON_TUNNEL_UNAVAILABLE)
}

// A change while a check runs — which may have started before it —
// is followed by another check as soon as that one ends, if its verdict
// contradicts the change (the latest one); one that agrees stands.
// Timers are an hour away, so every extra probe here is the recheck.
func TestHealthFencing_ConnectivityChangeDuringACheckRechecksAfterIt(t *testing.T) {
	h, _ := fencingCatalog(t, func(o *HealthOptions) {
		o.Interval, o.Freshness, o.RetryInterval = time.Hour, 2*time.Hour, time.Hour
	})
	probes := func() int { return h.clients.count(h.clients.probes, healthAgentA) }
	waitProbes := func(want int, what string) {
		t.Helper()
		require.Eventually(t, func() bool { return probes() == want }, testWait, time.Millisecond, what)
	}

	// The agent returns while a check that still sees none runs: UNHEALTHY
	// (DegradedAfter 1), then the recheck makes it HEALTHY.
	before := probes()
	gate := holdFailingCheck(t, h, noAgentConnected())
	connectivity(h, true)
	close(gate)
	waitProbes(before+2, "a failure after the agent came back was not checked again")
	h.waitStatus(t, healthAgentA, statusHealthy)

	// The agent leaves while a check that still sees it runs: the success is
	// checked again, which sees no agent.
	before = probes()
	gate = make(chan struct{})
	h.clients.set(func(f *fakeHealthClients) { f.gate = gate })
	for len(h.clients.started) > 0 {
		<-h.clients.started
	}
	time.Sleep(60 * time.Millisecond) // past ManualMinInterval of the last trigger
	require.True(t, h.TriggerAgentHealth(admin, healthAgentA))
	waitStarted(t, h.clients)
	h.clients.set(func(f *fakeHealthClients) { f.gate = nil; f.outcome[healthAgentA] = noAgentConnected() })
	connectivity(h, false)
	close(gate)
	waitProbes(before+2, "a success after the agent left was not checked again")
	h.waitStatus(t, healthAgentA, statusUnhealthy, pbv1.ClusterStatusReason_CLUSTER_STATUS_REASON_TUNNEL_UNAVAILABLE)

	// The agent leaves while a check that already sees none runs: the verdict
	// agrees, so no second "no agent" follows at once.
	time.Sleep(60 * time.Millisecond)
	before = probes()
	gate = holdFailingCheck(t, h, noAgentConnected())
	connectivity(h, false)
	close(gate)
	time.Sleep(200 * time.Millisecond)
	assert.Equal(t, before+1, probes(), "a failure that agrees with the departure was checked again at once")

	// The latest move counts. Left, then back during a failing check: the
	// failure contradicts the return.
	time.Sleep(60 * time.Millisecond)
	before = probes()
	gate = holdFailingCheck(t, h, noAgentConnected())
	connectivity(h, false)
	connectivity(h, true)
	close(gate)
	waitProbes(before+2, "a failure after the agent left and came back was not checked again")
	h.waitStatus(t, healthAgentA, statusHealthy)

	// Back, then left during a failing check: the failure agrees. A recheck —
	// healthy by the script — would turn the UNHEALTHY it publishes back.
	time.Sleep(60 * time.Millisecond)
	before = probes()
	gate = holdFailingCheck(t, h, noAgentConnected())
	connectivity(h, true)
	connectivity(h, false)
	close(gate)
	h.waitStatus(t, healthAgentA, statusUnhealthy, pbv1.ClusterStatusReason_CLUSTER_STATUS_REASON_TUNNEL_UNAVAILABLE)
	time.Sleep(200 * time.Millisecond)
	assert.Equal(t, before+1, probes(), "a failure after the agent came back and left was checked again at once")
	assert.Equal(t, statusUnhealthy, h.record(t, healthAgentA).GetStatus())
}

// A full access cache or tunnel limit is this replica's shortage, not the
// cluster's failure: no DEGRADED, a paused retry, and a requester learns why.
func TestHealthFencing_LocalShortageIsNotAFailure(t *testing.T) {
	verifyNoLeaks(t)
	clients := newFakeHealthClients()
	clients.buildErr[healthAgentA] = registry.ErrAccessCredentialCacheCapacity
	opts := healthOptions(t, clients)
	opts.Health.DegradedAfter, opts.Health.RetryInterval = 1, 50*time.Millisecond
	h := startHealthCatalog(t, opts, agent(t, healthAgentA, "alpha", phaseActive))

	require.Eventually(t, func() bool { return clients.count(clients.builds, healthAgentA) >= 2 }, testWait, time.Millisecond)
	assert.Equal(t, statusUnknown, h.record(t, healthAgentA).GetStatus())
	assert.LessOrEqual(t, clients.count(clients.builds, healthAgentA), 4, "retries are paused, not immediate")

	time.Sleep(60 * time.Millisecond) // past ManualMinInterval of the start
	probe, probed := h.ProbeAgent(context.Background(), admin, healthAgentA)
	require.True(t, probed)
	assert.Equal(t, statusUnknown, probe.Status)
	assert.Contains(t, probe.ErrorMessage, "cache is full")
}

// A check that raced a rotation is repeated at once — once; a second stale
// verdict in a row waits RetryInterval.
func TestHealthFencing_RepeatedStalePauses(t *testing.T) {
	verifyNoLeaks(t)
	clients := newFakeHealthClients()
	clients.buildErr[healthAgentA] = fmt.Errorf("dialer: %w", remotecluster.ErrTunnelCredentialInvalidated)
	opts := healthOptions(t, clients)
	opts.Health.RetryInterval = time.Second
	startHealthCatalog(t, opts, agent(t, healthAgentA, "alpha", phaseActive))

	require.Eventually(t, func() bool { return clients.count(clients.builds, healthAgentA) >= 2 }, testWait, time.Millisecond)
	time.Sleep(150 * time.Millisecond)
	assert.Equal(t, 2, clients.count(clients.builds, healthAgentA), "no busy loop on a fence that keeps rejecting")
}

// A publication installs the monitor's current value, so publications that
// run out of order cannot put back an older one; a stale generation is
// dropped.
func TestHealthFencing_PublicationInstallsTheCurrentValue(t *testing.T) {
	h, subscription := fencingCatalog(t, func(o *HealthOptions) { o.Interval, o.Freshness = time.Hour, 2*time.Hour })
	h.mu.RLock()
	state := h.state
	h.mu.RUnlock()
	monitor := state.health
	monitor.mu.Lock()
	member := monitor.members[healthAgentA]
	gen := member.gen
	member.track.published = agentHealth{status: statusDegraded, reason: healthReasonTunnel, detail: "newer", lastCheck: time.Now()}
	monitor.mu.Unlock()

	h.publishAgentHealth(state, healthAgentA, gen)
	update := next(t, subscription)
	assert.Equal(t, statusDegraded, update.GetCluster().GetStatus())
	h.publishAgentHealth(state, healthAgentA, gen) // a late duplicate
	h.publishAgentHealth(state, healthAgentA, gen-1)
	expectQuiet(t, subscription)
	assert.Equal(t, "newer", h.record(t, healthAgentA).GetErrorMessage())
}
