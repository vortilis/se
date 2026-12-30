// health_load_test.go pins how the health monitor keeps its load on the agent
// clusters' APIs down: the impersonation reviews run on a new
// client (the first check, the first one after a failure or a credential
// change), on request — also one that arrives during a check — and once
// ReviewInterval has passed, every other check is /readyz alone; a healthy
// cluster whose agent the census sees waits ConnectedInterval, and goes back to
// Interval when its agent leaves or the census stops answering, which leaves a
// failing cluster's backoff alone.
package catalog

import (
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
)

// loadCatalog is a running catalog with healthAgentA ACTIVE and HEALTHY.
func loadCatalog(t *testing.T, census TunnelCensusSource, tune func(*HealthOptions)) *healthCatalog {
	t.Helper()
	verifyNoLeaks(t)
	opts := healthOptions(t, newFakeHealthClients())
	opts.Health.Interval, opts.Health.Freshness = 20*time.Millisecond, 2*time.Hour
	if census != nil {
		opts.Tunnels = TunnelOptions{Source: census, Interval: 10 * time.Millisecond}
	}
	tune(&opts.Health)
	h := startHealthCatalog(t, opts, agent(t, healthAgentA, "alpha", phaseActive))
	h.waitStatus(t, healthAgentA, statusHealthy)
	return h
}

// waitProbes waits until healthAgentA has been probed at least n times.
func waitProbes(t *testing.T, h *healthCatalog, n int, why string) {
	t.Helper()
	require.Eventually(t, func() bool { return h.clients.count(h.clients.probes, healthAgentA) >= n },
		testWait, time.Millisecond, why)
}

// monitorDue makes key's next check due now, as its timer would, once the
// check in flight has settled (settling sets the next time itself).
func (h *healthCatalog) monitorDue(t *testing.T, key string) {
	t.Helper()
	h.mu.RLock()
	monitor := h.state.health
	h.mu.RUnlock()
	require.Eventually(t, func() bool {
		monitor.mu.Lock()
		defer monitor.mu.Unlock()
		member := monitor.members[key]
		if member.running {
			return false
		}
		member.due = monitor.now()
		return true
	}, testWait, time.Millisecond, "the check in flight never settled")
	monitor.signal()
}

// waitQuiet waits until healthAgentA has gone quiet (no probe for 150ms) and
// returns its probe count.
func waitQuiet(t *testing.T, h *healthCatalog, why string) int {
	t.Helper()
	last, since := -1, time.Now()
	require.Eventually(t, func() bool {
		if probes := h.clients.count(h.clients.probes, healthAgentA); probes != last {
			last, since = probes, time.Now()
		}
		return time.Since(since) >= 150*time.Millisecond
	}, testWait, 5*time.Millisecond, why)
	return last
}

func TestHealthLoad_ReviewsOnANewClientAndOnRequest(t *testing.T) {
	h := loadCatalog(t, nil, func(o *HealthOptions) { o.ReviewInterval = time.Hour })
	waitProbes(t, h, 5, "checks go on at Interval")
	_, reviews := h.clients.probesOf(healthAgentA)
	assert.Equal(t, 1, reviews, "only the first check, on a new client, reviews")

	probes, _ := h.clients.probesOf(healthAgentA)
	require.True(t, h.TriggerAgentHealth(admin, healthAgentA))
	require.Eventually(t, func() bool { _, r := h.clients.probesOf(healthAgentA); return r == 2 },
		testWait, time.Millisecond, "a requested check reviews")
	waitProbes(t, h, probes+4, "and the timer goes on")
	_, reviews = h.clients.probesOf(healthAgentA)
	assert.Equal(t, 2, reviews)

	// A failure drops the client: the check that finds the cluster healthy
	// again is on a new client, so it reviews; the ones after it do not.
	h.clients.set(func(f *fakeHealthClients) { f.outcome[healthAgentA] = apiNotReady() })
	h.waitStatus(t, healthAgentA, statusDegraded)
	var before int
	h.clients.set(func(f *fakeHealthClients) { delete(f.outcome, healthAgentA); before = f.reviews[healthAgentA] })
	h.waitStatus(t, healthAgentA, statusHealthy)
	_, recovered := h.clients.probesOf(healthAgentA)
	assert.Greater(t, recovered, before, "the recovering check reviewed")
	probes, _ = h.clients.probesOf(healthAgentA)
	waitProbes(t, h, probes+4, "checks go on")
	_, reviews = h.clients.probesOf(healthAgentA)
	assert.Equal(t, recovered, reviews, "and then /readyz alone")
}

// A request that arrives while a check runs whose reviews were already decided
// gets a reviewing check right after it.
func TestHealthLoad_RequestDuringACheckReviewsNext(t *testing.T) {
	h := loadCatalog(t, nil, func(o *HealthOptions) {
		o.Interval, o.ReviewInterval, o.ManualMinInterval = time.Hour, time.Hour, time.Millisecond
	})
	gate := make(chan struct{})
	h.clients.set(func(f *fakeHealthClients) { f.gate = gate })
	for len(h.clients.started) > 0 {
		<-h.clients.started
	}
	// A first request reviews and leaves the client kept with fresh reviews.
	require.True(t, h.TriggerAgentHealth(admin, healthAgentA))
	waitStarted(t, h.clients)
	close(gate)
	h.clients.set(func(f *fakeHealthClients) { f.gate = nil })
	require.Eventually(t, func() bool { _, r := h.clients.probesOf(healthAgentA); return r == 2 }, testWait, time.Millisecond)

	gate = make(chan struct{})
	h.clients.set(func(f *fakeHealthClients) { f.gate = gate })
	h.monitorDue(t, healthAgentA) // a timer check: the client is kept and the reviews are fresh
	waitStarted(t, h.clients)
	require.True(t, h.TriggerAgentHealth(admin, healthAgentA)) // arrives mid-check
	h.clients.set(func(f *fakeHealthClients) { f.gate = nil })
	close(gate)
	require.Eventually(t, func() bool { _, r := h.clients.probesOf(healthAgentA); return r == 3 },
		testWait, time.Millisecond, "the request got its reviews right after the running check")
}

// An idle member whose credential was replaced or rejected is checked on a new
// client, so the check reviews.
func TestHealthLoad_CredentialChangeReviews(t *testing.T) {
	for _, change := range []AgentCredentialChange{AgentCredentialReplaced, AgentCredentialRejected} {
		h := loadCatalog(t, nil, func(o *HealthOptions) { o.Interval, o.ReviewInterval = time.Hour, time.Hour })
		probes := waitQuiet(t, h, "the first check is done")
		h.NotifyAgentCredential(healthAgentA, change)
		waitProbes(t, h, probes+1, "the change is checked at once")
		_, reviews := h.clients.probesOf(healthAgentA)
		assert.Equal(t, 2, reviews, "change %d: the new client reviewed", change)
	}
}

func TestHealthLoad_ReviewsAgainAfterReviewInterval(t *testing.T) {
	h := loadCatalog(t, nil, func(o *HealthOptions) { o.ReviewInterval = 100 * time.Millisecond })
	require.Eventually(t, func() bool { _, r := h.clients.probesOf(healthAgentA); return r >= 3 },
		testWait, time.Millisecond, "the reviews come back every ReviewInterval")
	probes, reviews := h.clients.probesOf(healthAgentA)
	assert.Greater(t, probes, reviews+3, "but not on every check (%d probes, %d with reviews)", probes, reviews)
}

func TestHealthLoad_ZeroReviewIntervalReviewsEveryCheck(t *testing.T) {
	h := loadCatalog(t, nil, func(*HealthOptions) {})
	waitProbes(t, h, 4, "checks go on at Interval")
	probes, reviews := h.clients.probesOf(healthAgentA)
	assert.Equal(t, probes, reviews)
}

// The census sees the agent: once a success waits ConnectedInterval (an hour
// here) the cluster goes quiet. The agent leaving checks it at once and puts it
// back on Interval.
func TestHealthLoad_ConnectedAgentWaitsConnectedInterval(t *testing.T) {
	census := &fakeCensus{expected: 1, connected: map[string]int{healthAgentA: 1}}
	h := loadCatalog(t, census, func(o *HealthOptions) { o.ConnectedInterval = time.Hour })
	probes := waitQuiet(t, h, "a connected agent's cluster waits ConnectedInterval")

	census.set(1, map[string]int{}, nil)
	waitProbes(t, h, probes+4, "the agent left: checked at once, then at Interval")
}

// A failed census round brings a healthy cluster scheduled ConnectedInterval
// out back to Interval: nothing would notice its agent leaving.
func TestHealthLoad_LostCensusPullsInTheSchedule(t *testing.T) {
	census := &fakeCensus{expected: 1, connected: map[string]int{healthAgentA: 1}}
	h := loadCatalog(t, census, func(o *HealthOptions) { o.ConnectedInterval = time.Hour })
	probes := waitQuiet(t, h, "a connected agent's cluster waits ConnectedInterval")

	census.set(0, nil, errors.New("no gateway replica answered"))
	waitProbes(t, h, probes+3, "without a census the cluster is checked at Interval")
}

// censusLost moves only a healthy member's connected wait: a failing member's
// backoff and a stale retry keep their time.
func TestHealthMonitor_CensusLostLeavesRetriesAlone(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	m := newHealthMonitor(HealthOptions{Interval: time.Minute, ConnectedInterval: time.Hour}, nil, func(string, uint64) {})
	m.now = func() time.Time { return now }
	member := func(key string, track healthTrack, staleRun int) *healthMember {
		hm := &healthMember{key: key, phase: pbv1.ClusterPhase_CLUSTER_PHASE_ACTIVE, due: now.Add(50 * time.Minute), track: track, staleRun: staleRun}
		m.members[key] = hm
		return hm
	}
	lastSuccess := now.Add(-10 * time.Minute)
	healthy := member("healthy", healthTrack{lastSuccess: lastSuccess}, 0)
	recent := member("recent", healthTrack{lastSuccess: now.Add(-10 * time.Second)}, 0)
	failing := member("failing", healthTrack{lastSuccess: lastSuccess, failures: 4}, 0)
	stale := member("stale", healthTrack{lastSuccess: lastSuccess}, 2)
	m.censusRound(map[string]int{"healthy": 1, "recent": 1, "failing": 1, "stale": 1})

	m.censusLost()
	assert.Equal(t, now, healthy.due, "overdue against Interval: at once")
	assert.Equal(t, now.Add(50*time.Second), recent.due, "Interval after its last success")
	assert.Equal(t, now.Add(50*time.Minute), failing.due, "a backoff is kept")
	assert.Equal(t, now.Add(50*time.Minute), stale.due, "a stale retry is kept")
	assert.Nil(t, m.connected)
}
