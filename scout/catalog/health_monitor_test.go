// health_monitor_test.go runs the agent-cluster health monitor inside a real
// catalog epoch with scripted probes: only ACTIVE members are
// checked; HEALTHY, DEGRADED and UNHEALTHY are published as STATUS_ONLY;
// terminal causes are immediate; a phase change starts over at UNKNOWN;
// renames keep health; freshness expires a silent HEALTHY; last_check moves
// without an event; checks are single-flight per member and bounded by
// Parallelism, a requested check gets the next slot; manual requests respect
// visibility and their rate limit and report a failure below the debounce;
// the epoch end releases every client and goroutine. Fencing and credential
// events are in health_fencing_test.go.
package catalog

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/registry"
)

const (
	statusUnknown   = pbv1.ClusterStatus_CLUSTER_STATUS_UNKNOWN
	statusHealthy   = pbv1.ClusterStatus_CLUSTER_STATUS_HEALTHY
	statusDegraded  = pbv1.ClusterStatus_CLUSTER_STATUS_DEGRADED
	statusUnhealthy = pbv1.ClusterStatus_CLUSTER_STATUS_UNHEALTHY
	phaseActive     = pbv1.ClusterPhase_CLUSTER_PHASE_ACTIVE
	phasePending    = pbv1.ClusterPhase_CLUSTER_PHASE_PENDING
)

func TestHealthMonitor_ActiveMemberBecomesHealthy(t *testing.T) {
	clients := newFakeHealthClients()
	h := startHealthCatalog(t, healthOptions(t, clients), agent(t, healthAgentA, "alpha", phaseActive))

	info := h.waitStatus(t, healthAgentA, statusHealthy)
	assert.NotNil(t, info.GetLastCheck())
	assert.Empty(t, info.GetErrorMessage())
	assert.Equal(t, pbv1.ClusterStatusReason_CLUSTER_STATUS_REASON_UNSPECIFIED, info.GetReason())
	prod := h.record(t, "prod")
	assert.Equal(t, statusHealthy, prod.GetStatus(), "direct members are untouched")
}

func TestHealthMonitor_FailureDegradesThenUnhealthyAndRecoversAsStatusOnly(t *testing.T) {
	clients := newFakeHealthClients()
	h := startHealthCatalog(t, healthOptions(t, clients), agent(t, healthAgentA, "alpha", phaseActive))
	h.waitStatus(t, healthAgentA, statusHealthy)
	subscription, _ := subscribe(t, h.Catalog, admin)

	clients.set(func(f *fakeHealthClients) { f.outcome[healthAgentA] = apiNotReady() })
	update := next(t, subscription)
	assert.Equal(t, pbv1.ClusterUpdate_MODIFIED, update.GetAction())
	assert.Equal(t, pbv1.ClusterUpdate_CHANGE_TYPE_STATUS_ONLY, update.GetChangeType())
	assert.Equal(t, statusDegraded, update.GetCluster().GetStatus())
	assert.Equal(t, pbv1.ClusterStatusReason_CLUSTER_STATUS_REASON_API_UNAVAILABLE, update.GetCluster().GetReason())
	assert.Contains(t, update.GetCluster().GetErrorMessage(), "not ready")

	update = next(t, subscription)
	assert.Equal(t, statusUnhealthy, update.GetCluster().GetStatus(), "a lasting failure ends UNHEALTHY")

	clients.set(func(f *fakeHealthClients) { delete(f.outcome, healthAgentA) })
	update = next(t, subscription)
	assert.Equal(t, statusHealthy, update.GetCluster().GetStatus())
	assert.Equal(t, pbv1.ClusterUpdate_CHANGE_TYPE_STATUS_ONLY, update.GetChangeType())
	expectQuiet(t, subscription) // a steady HEALTHY emits nothing more
}

func TestHealthMonitor_TerminalCauseIsUnhealthyAtOnce(t *testing.T) {
	clients := newFakeHealthClients()
	clients.buildErr[healthAgentA] = registry.ErrAccessCredentialRevoked
	h := startHealthCatalog(t, healthOptions(t, clients), agent(t, healthAgentA, "alpha", phaseActive))

	info := h.waitStatus(t, healthAgentA, statusUnhealthy, pbv1.ClusterStatusReason_CLUSTER_STATUS_REASON_ACCESS_REVOKED)
	assert.Equal(t, 1, clients.count(clients.builds, healthAgentA), "terminal on the first check, no debounce")
	assert.NotEmpty(t, info.GetErrorMessage())
}

func TestHealthMonitor_OnlyActiveMembersAreChecked(t *testing.T) {
	clients := newFakeHealthClients()
	h := startHealthCatalog(t, healthOptions(t, clients), agent(t, healthAgentA, "alpha", phasePending))
	time.Sleep(100 * time.Millisecond)
	assert.Zero(t, clients.count(clients.builds, healthAgentA))
	assert.Equal(t, statusUnknown, h.record(t, healthAgentA).GetStatus())
}

func TestHealthMonitor_PhaseChangeStartsOverAtUnknown(t *testing.T) {
	clients := newFakeHealthClients()
	h := startHealthCatalog(t, healthOptions(t, clients), agent(t, healthAgentA, "alpha", phaseActive))
	h.waitStatus(t, healthAgentA, statusHealthy)

	h.upsert(t, healthAgentA, "alpha", phasePending)
	info := h.record(t, healthAgentA)
	assert.Equal(t, statusUnknown, info.GetStatus(), "a non-ACTIVE member carries no health")
	assert.Nil(t, info.GetLastCheck())

	clients.set(func(f *fakeHealthClients) { f.gate = make(chan struct{}) })
	h.upsert(t, healthAgentA, "alpha", phaseActive)
	assert.Equal(t, statusUnknown, h.record(t, healthAgentA).GetStatus(), "a new incarnation is UNKNOWN until checked")
	clients.set(func(f *fakeHealthClients) { close(f.gate); f.gate = nil })
	h.waitStatus(t, healthAgentA, statusHealthy)
}

func TestHealthMonitor_RenameKeepsHealth(t *testing.T) {
	clients := newFakeHealthClients()
	h := startHealthCatalog(t, healthOptions(t, clients), agent(t, healthAgentA, "alpha", phaseActive))
	h.waitStatus(t, healthAgentA, statusHealthy)

	h.upsert(t, healthAgentA, "alpha-renamed", phaseActive)
	info := h.record(t, healthAgentA)
	assert.Equal(t, "alpha-renamed", info.GetName())
	assert.Equal(t, statusHealthy, info.GetStatus(), "re-resolving the view keeps the published health")
}

func TestHealthMonitor_FreshnessExpiresASilentHealthy(t *testing.T) {
	clients := newFakeHealthClients()
	h := startHealthCatalog(t, healthOptions(t, clients), agent(t, healthAgentA, "alpha", phaseActive))
	h.waitStatus(t, healthAgentA, statusHealthy)

	clients.set(func(f *fakeHealthClients) { f.gate = make(chan struct{}) }) // checks hang (no result)
	h.waitStatus(t, healthAgentA, statusUnknown)
	clients.set(func(f *fakeHealthClients) { close(f.gate); f.gate = nil })
}

// last_check is the latest check, yet a steady status emits no event for it.
func TestHealthMonitor_LastCheckMovesWithoutAnEvent(t *testing.T) {
	clients := newFakeHealthClients()
	h := startHealthCatalog(t, healthOptions(t, clients), agent(t, healthAgentA, "alpha", phaseActive))
	first := h.waitStatus(t, healthAgentA, statusHealthy).GetLastCheck().AsTime()
	subscription, _ := subscribe(t, h.Catalog, admin)

	require.Eventually(t, func() bool { return h.record(t, healthAgentA).GetLastCheck().AsTime().After(first) },
		testWait, time.Millisecond, "every check moves last_check in the view")
	expectQuiet(t, subscription)
}

func TestHealthMonitor_SingleFlightAndParallelism(t *testing.T) {
	clients := newFakeHealthClients()
	opts := healthOptions(t, clients)
	opts.Health.Parallelism = 2
	gate := make(chan struct{})
	clients.gate = gate
	h := startHealthCatalog(t, opts,
		agent(t, healthAgentA, "alpha", phaseActive), agent(t, healthAgentB, "bravo", phaseActive),
		agent(t, healthAgentC, "charlie", phaseActive))
	waitStarted(t, clients)
	waitStarted(t, clients)
	for range 5 { // every member is either running or waiting for a slot
		h.TriggerAgentHealth(admin, healthAgentA)
		h.TriggerAgentHealth(admin, healthAgentB)
		h.TriggerAllAgentHealth(admin)
	}
	time.Sleep(50 * time.Millisecond)
	maxInFlight, maxPerKey, _ := clients.snapshot()
	assert.Equal(t, 2, maxInFlight, "Parallelism bounds checks across members")
	assert.Equal(t, 1, maxPerKey, "a requested member already running is not checked twice at once")
	clients.set(func(f *fakeHealthClients) { f.gate = nil })
	close(gate)
	for _, key := range []string{healthAgentA, healthAgentB, healthAgentC} {
		h.waitStatus(t, key, statusHealthy)
	}
	maxInFlight, maxPerKey, _ = clients.snapshot()
	assert.Equal(t, 2, maxInFlight)
	assert.Equal(t, 1, maxPerKey, "checks of one member never overlap")
}

// A requested check takes the next free slot ahead of members that were due
// earlier.
func TestHealthMonitor_RequestedCheckGetsTheNextSlot(t *testing.T) {
	clients := newFakeHealthClients()
	opts := healthOptions(t, clients)
	opts.Health.Parallelism = 1
	gate := make(chan struct{})
	clients.gate = gate
	h := startHealthCatalog(t, opts,
		agent(t, healthAgentA, "alpha", phaseActive), agent(t, healthAgentB, "bravo", phaseActive),
		agent(t, healthAgentC, "charlie", phaseActive))
	var running string
	select {
	case running = <-clients.started:
	case <-time.After(testWait):
		t.Fatal("no check started")
	}
	waiting := []string{healthAgentA, healthAgentB, healthAgentC}
	waiting = slices.DeleteFunc(waiting, func(key string) bool { return key == running })
	requested := waiting[1] // whichever is not first by map order
	require.True(t, h.TriggerAgentHealth(admin, requested))
	close(gate)
	select {
	case started := <-clients.started:
		assert.Equal(t, requested, started, "the requested check runs next")
	case <-time.After(testWait):
		t.Fatal("no second check started")
	}
}

func TestHealthMonitor_ManualRequestsRespectVisibilityAndRate(t *testing.T) {
	clients := newFakeHealthClients()
	opts := healthOptions(t, clients)
	// The monitor's own checks stay out of the way: only requests are counted.
	opts.Health.Interval, opts.Health.RetryInterval, opts.Health.ManualMinInterval = time.Hour, time.Hour, time.Hour
	h := startHealthCatalog(t, opts,
		agent(t, healthAgentA, "alpha", phaseActive), agent(t, healthAgentB, "bravo", phasePending))
	h.waitStatus(t, healthAgentA, statusHealthy)

	probe, probed := h.ProbeAgent(context.Background(), nonAdmin, healthAgentA)
	assert.False(t, probed, "a viewer who cannot see the agent gets the syntactic answer")
	assert.Equal(t, AgentProbe{}, probe)
	assert.False(t, h.TriggerAgentHealth(nonAdmin, healthAgentA))
	assert.Zero(t, h.TriggerAllAgentHealth(nonAdmin))
	_, probed = h.ProbeAgent(context.Background(), admin, healthAgentB)
	assert.False(t, probed, "a non-ACTIVE member is not checked")
	_, probed = h.ProbeAgent(context.Background(), admin, "prod")
	assert.False(t, probed, "a direct member is not an agent")

	clients.set(func(f *fakeHealthClients) { f.outcome[healthAgentA] = apiNotReady() })
	probe, probed = h.ProbeAgent(context.Background(), admin, healthAgentA)
	require.True(t, probed)
	assert.Equal(t, statusHealthy, probe.Status, "one failure is below the debounce")
	assert.Contains(t, probe.ErrorMessage, "not ready", "but the asker learns what this check saw")
	probesAfterFirst := clients.count(clients.probes, healthAgentA)

	probe, probed = h.ProbeAgent(context.Background(), admin, healthAgentA)
	require.True(t, probed)
	assert.Equal(t, statusHealthy, probe.Status)
	assert.Equal(t, probesAfterFirst, clients.count(clients.probes, healthAgentA),
		"within ManualMinInterval a request answers from the current health")
	assert.False(t, h.TriggerAgentHealth(admin, healthAgentA), "rate-limited")
}

func TestHealthMonitor_EpochEndReleasesClientsAndWaiters(t *testing.T) {
	verifyNoLeaks(t)
	clients := newFakeHealthClients()
	h := startHealthCatalog(t, healthOptions(t, clients),
		agent(t, healthAgentA, "alpha", phaseActive), agent(t, healthAgentB, "bravo", phaseActive))
	h.waitStatus(t, healthAgentA, statusHealthy)
	h.waitStatus(t, healthAgentB, statusHealthy)

	clients.set(func(f *fakeHealthClients) { f.gate = make(chan struct{}) })
	result := make(chan bool, 1)
	go func() {
		_, probed := h.ProbeAgent(context.Background(), admin, healthAgentA)
		result <- probed
	}()
	waitStarted(t, clients)
	h.stop(t)
	select {
	case probed := <-result:
		assert.False(t, probed, "the ended epoch gives the syntactic answer, not its last view")
	case <-time.After(testWait):
		t.Fatal("a waiting ProbeAgent outlived the epoch")
	}
	_, _, open := clients.snapshot()
	assert.Zero(t, open, "every probe client is closed at the end of the epoch")
	h.NotifyAgentCredential(healthAgentA, AgentCredentialReplaced) // outside an epoch: a no-op
}

func waitStarted(t *testing.T, clients *fakeHealthClients) {
	t.Helper()
	select {
	case <-clients.started:
	case <-time.After(testWait):
		t.Fatal("no check started")
	}
}

// Compile-time check that the fake matches the production interface.
var _ AgentHealthClient = (*fakeHealthClient)(nil)
