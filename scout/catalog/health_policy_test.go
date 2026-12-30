// health_policy_test.go drives the agent-cluster health transition rule
// with plain times: debounce to DEGRADED, UNHEALTHY by duration,
// at the DEGRADED threshold for an outage (no agent connected anywhere) and at
// once for a terminal cause, the backoff of an UNHEALTHY run, which only a
// success ends, recovery,
// freshness expiry, and that a repeated status tells subscribers the same
// thing while last_check follows every check.
package catalog

import (
	"testing"
	"time"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
)

var testPolicy = healthPolicy{
	interval: time.Minute, retry: 10 * time.Second, degradedAfter: 2,
	unhealthyAfter: 5 * time.Minute, freshness: 3 * time.Minute,
}

var t0 = time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)

var (
	okVerdict      = healthVerdict{healthy: true}
	tunnelVerdict  = failed(healthReasonTunnel, false, "the agent did not answer")
	apiVerdict     = failed(healthReasonAPI, false, "the API is not ready")
	revokedVerdict = failed(healthReasonRevoked, true, "revoked")
)

func TestHealthPolicy_SuccessIsHealthyAndCheckedAgainAfterTheInterval(t *testing.T) {
	track, delay := testPolicy.next(healthTrack{}, okVerdict, t0)
	if track.published.status != pbv1.ClusterStatus_CLUSTER_STATUS_HEALTHY || !track.published.lastCheck.Equal(t0) || delay != time.Minute {
		t.Fatalf("track %+v delay %s", track, delay)
	}
	again, _ := testPolicy.next(track, okVerdict, t0.Add(time.Minute))
	if !again.published.sameAs(track.published) || !again.published.lastCheck.Equal(t0.Add(time.Minute)) {
		t.Fatalf("a repeated HEALTHY tells the same, with the latest last_check: %+v", again.published)
	}
	if !again.lastSuccess.Equal(t0.Add(time.Minute)) {
		t.Fatal("the success time still advances for freshness")
	}
}

// A success waits ConnectedInterval while the census sees the agent, Interval
// otherwise or when ConnectedInterval is not longer.
func TestHealthPolicy_HealthyDelayFollowsTheCensus(t *testing.T) {
	connected := testPolicy
	connected.connected = 5 * time.Minute
	if got := connected.healthyDelay(true); got != 5*time.Minute {
		t.Fatalf("connected agent: %s", got)
	}
	if got := connected.healthyDelay(false); got != time.Minute {
		t.Fatalf("agent not seen: %s", got)
	}
	if got := testPolicy.healthyDelay(true); got != time.Minute {
		t.Fatalf("no ConnectedInterval: %s", got)
	}
}

func TestHealthPolicy_FailuresDebounceThenDegradeThenUnhealthy(t *testing.T) {
	healthy, _ := testPolicy.next(healthTrack{}, okVerdict, t0)

	first, delay := testPolicy.next(healthy, tunnelVerdict, t0.Add(time.Minute))
	if !first.published.sameAs(healthy.published) || delay != 10*time.Second {
		t.Fatalf("a first failure keeps the status and retries soon: %+v %s", first.published, delay)
	}
	if !first.published.lastCheck.Equal(t0.Add(time.Minute)) {
		t.Fatal("last_check is the latest check, whatever it found")
	}
	second, _ := testPolicy.next(first, tunnelVerdict, t0.Add(time.Minute+10*time.Second))
	if second.published.status != pbv1.ClusterStatus_CLUSTER_STATUS_DEGRADED || second.published.reason != healthReasonTunnel {
		t.Fatalf("two failures degrade: %+v", second.published)
	}
	third, _ := testPolicy.next(second, tunnelVerdict, t0.Add(time.Minute+20*time.Second))
	if !third.published.sameAs(second.published) {
		t.Fatalf("a repeated DEGRADED tells the same (no event per retry): %+v", third.published)
	}
	moved, _ := testPolicy.next(third, apiVerdict, t0.Add(time.Minute+30*time.Second))
	if moved.published.reason != healthReasonAPI || moved.published.status != pbv1.ClusterStatus_CLUSTER_STATUS_DEGRADED {
		t.Fatalf("a new reason is a new record: %+v", moved.published)
	}
	late, _ := testPolicy.next(moved, apiVerdict, t0.Add(6*time.Minute))
	if late.published.status != pbv1.ClusterStatus_CLUSTER_STATUS_UNHEALTHY {
		t.Fatalf("failing for UnhealthyAfter since the first failure is UNHEALTHY: %+v", late.published)
	}
	recovered, delay := testPolicy.next(late, okVerdict, t0.Add(7*time.Minute))
	if recovered.published.status != pbv1.ClusterStatus_CLUSTER_STATUS_HEALTHY || recovered.failures != 0 || delay != time.Minute {
		t.Fatalf("a success recovers at once: %+v", recovered)
	}
}

// Once UNHEALTHY, retries back off from 2×RetryInterval to Interval; a success
// ends the run and the next failure run starts over at RetryInterval.
func TestHealthPolicy_UnhealthyRunBacksOff(t *testing.T) {
	track, _ := testPolicy.next(healthTrack{}, okVerdict, t0)
	now := t0.Add(time.Minute)
	track, _ = testPolicy.next(track, tunnelVerdict, now)
	now = now.Add(5 * time.Minute) // past UnhealthyAfter
	var delays []time.Duration
	for range 4 {
		var delay time.Duration
		track, delay = testPolicy.next(track, tunnelVerdict, now)
		delays = append(delays, delay)
		now = now.Add(delay)
	}
	if track.published.status != pbv1.ClusterStatus_CLUSTER_STATUS_UNHEALTHY {
		t.Fatalf("status = %s", track.published.status)
	}
	want := []time.Duration{20 * time.Second, 40 * time.Second, time.Minute, time.Minute}
	for i := range want {
		if delays[i] != want[i] {
			t.Fatalf("delays = %v, want %v", delays, want)
		}
	}
	recovered, _ := testPolicy.next(track, okVerdict, now)
	if _, delay := testPolicy.next(recovered, tunnelVerdict, now.Add(time.Minute)); delay != 10*time.Second {
		t.Fatalf("a new failure run retries at RetryInterval, got %s", delay)
	}
}

// No agent connected anywhere is UNHEALTHY at the DEGRADED threshold, not
// after UnhealthyAfter; retries back off as in any UNHEALTHY run, and a
// success recovers at once.
func TestHealthPolicy_OutageIsUnhealthyAtTheDegradedThreshold(t *testing.T) {
	outage := failed(healthReasonTunnel, false, noAgentDetail)
	outage.outage = true
	healthy, _ := testPolicy.next(healthTrack{}, okVerdict, t0)
	first, delay := testPolicy.next(healthy, outage, t0.Add(time.Minute))
	if !first.published.sameAs(healthy.published) || delay != 10*time.Second {
		t.Fatalf("a first failure keeps the status and retries soon: %+v %s", first.published, delay)
	}
	second, delay := testPolicy.next(first, outage, t0.Add(time.Minute+10*time.Second))
	if second.published.status != pbv1.ClusterStatus_CLUSTER_STATUS_UNHEALTHY || second.published.reason != healthReasonTunnel {
		t.Fatalf("an outage seen twice in a row is UNHEALTHY: %+v", second.published)
	}
	if delay != 20*time.Second {
		t.Fatalf("an UNHEALTHY run backs off from 2×RetryInterval, got %s", delay)
	}
	recovered, _ := testPolicy.next(second, okVerdict, t0.Add(time.Minute+30*time.Second))
	if recovered.published.status != pbv1.ClusterStatus_CLUSTER_STATUS_HEALTHY {
		t.Fatalf("a success recovers at once: %+v", recovered.published)
	}
	// A failure that may be passing still waits for UnhealthyAfter.
	ambiguous, _ := testPolicy.next(first, tunnelVerdict, t0.Add(time.Minute+10*time.Second))
	if ambiguous.published.status != pbv1.ClusterStatus_CLUSTER_STATUS_DEGRADED {
		t.Fatalf("a non-outage failure degrades first: %+v", ambiguous.published)
	}
	// The outages are counted in a row of their own — one after other
	// failures is not yet UNHEALTHY, the next one is.
	single, _ := testPolicy.next(ambiguous, outage, t0.Add(time.Minute+20*time.Second))
	if single.published.status != pbv1.ClusterStatus_CLUSTER_STATUS_DEGRADED {
		t.Fatalf("one outage after other failures: %+v", single.published)
	}
	twice, _ := testPolicy.next(single, outage, t0.Add(time.Minute+30*time.Second))
	if twice.published.status != pbv1.ClusterStatus_CLUSTER_STATUS_UNHEALTHY {
		t.Fatalf("two outages in a row after other failures: %+v", twice.published)
	}
}

// An UNHEALTHY run ends only with a success. Another kind of failure
// after an outage made it UNHEALTHY — a draining replica, the Service address
// alone — keeps it UNHEALTHY with its own reason, the retries backing off on,
// even within UnhealthyAfter of the first failure.
func TestHealthPolicy_UnhealthyStaysUntilASuccess(t *testing.T) {
	outage := failed(healthReasonTunnel, false, noAgentDetail)
	outage.outage = true
	healthy, _ := testPolicy.next(healthTrack{}, okVerdict, t0)
	first, _ := testPolicy.next(healthy, outage, t0.Add(time.Minute))
	second, _ := testPolicy.next(first, outage, t0.Add(time.Minute+10*time.Second))
	draining := failed(healthReasonGateway, false, "draining")
	other, delay := testPolicy.next(second, draining, t0.Add(time.Minute+30*time.Second))
	if other.published.status != pbv1.ClusterStatus_CLUSTER_STATUS_UNHEALTHY || other.published.reason != healthReasonGateway {
		t.Fatalf("another failure after UNHEALTHY: %+v", other.published)
	}
	if delay != 40*time.Second {
		t.Fatalf("the retries keep backing off, got %s", delay)
	}
	recovered, _ := testPolicy.next(other, okVerdict, t0.Add(2*time.Minute))
	if recovered.published.status != pbv1.ClusterStatus_CLUSTER_STATUS_HEALTHY {
		t.Fatalf("a success ends the run: %+v", recovered.published)
	}
}

// A run a terminal cause began (an expired credential) stays UNHEALTHY
// when the new credential then fails otherwise — the tunnel not back yet —
// with the new reason, retried from 2×RetryInterval.
func TestHealthPolicy_UnhealthyAfterATerminalCauseStaysUntilASuccess(t *testing.T) {
	healthy, _ := testPolicy.next(healthTrack{}, okVerdict, t0)
	expired := failed(healthReasonAccess, true, "expired")
	terminal, _ := testPolicy.next(healthy, expired, t0.Add(time.Minute))
	tunnel, delay := testPolicy.next(terminal, tunnelVerdict, t0.Add(time.Minute+20*time.Second))
	if tunnel.published.status != pbv1.ClusterStatus_CLUSTER_STATUS_UNHEALTHY || tunnel.published.reason != healthReasonTunnel {
		t.Fatalf("a failure after a terminal cause: %+v", tunnel.published)
	}
	if delay != 20*time.Second {
		t.Fatalf("retried after %s, want 2×RetryInterval", delay)
	}
}

func TestHealthPolicy_TerminalCauseIsUnhealthyAtOnce(t *testing.T) {
	healthy, _ := testPolicy.next(healthTrack{}, okVerdict, t0)
	track, delay := testPolicy.next(healthy, revokedVerdict, t0.Add(time.Minute))
	if track.published.status != pbv1.ClusterStatus_CLUSTER_STATUS_UNHEALTHY || track.published.reason != healthReasonRevoked {
		t.Fatalf("terminal: %+v", track.published)
	}
	if delay != time.Minute {
		t.Fatalf("a terminal cause ends by an event; re-check at the interval, got %s", delay)
	}
}

func TestHealthPolicy_SingleFailureBelowDebounceStillExpiresAStaleHealthy(t *testing.T) {
	policy := testPolicy
	policy.degradedAfter = 3
	healthy, _ := policy.next(healthTrack{}, okVerdict, t0)
	track, _ := policy.next(healthy, tunnelVerdict, t0.Add(4*time.Minute))
	if track.published.status != pbv1.ClusterStatus_CLUSTER_STATUS_UNKNOWN {
		t.Fatalf("a HEALTHY older than freshness is not kept by the debounce: %+v", track.published)
	}
}

func TestHealthPolicy_Expire(t *testing.T) {
	healthy, _ := testPolicy.next(healthTrack{}, okVerdict, t0)
	if until := testPolicy.freshUntil(healthy); !until.Equal(t0.Add(3 * time.Minute)) {
		t.Fatalf("freshUntil = %s", until)
	}
	if _, changed := testPolicy.expire(healthy, t0.Add(2*time.Minute)); changed {
		t.Fatal("a fresh HEALTHY must not expire")
	}
	expired, changed := testPolicy.expire(healthy, t0.Add(3*time.Minute))
	if !changed || expired.published.status != pbv1.ClusterStatus_CLUSTER_STATUS_UNKNOWN {
		t.Fatalf("a stale HEALTHY expires to UNKNOWN: %+v", expired.published)
	}
	if !testPolicy.freshUntil(expired).IsZero() {
		t.Fatal("only HEALTHY has a freshness deadline")
	}
	degraded := healthTrack{published: agentHealth{status: pbv1.ClusterStatus_CLUSTER_STATUS_DEGRADED}}
	if _, changed := testPolicy.expire(degraded, t0.Add(time.Hour)); changed {
		t.Fatal("only HEALTHY expires")
	}
}

func TestHealthProjection(t *testing.T) {
	for reason, want := range map[healthReason]pbv1.ClusterStatusReason{
		healthReasonNone:    pbv1.ClusterStatusReason_CLUSTER_STATUS_REASON_UNSPECIFIED,
		healthReasonGateway: pbv1.ClusterStatusReason_CLUSTER_STATUS_REASON_GATEWAY_UNAVAILABLE,
		healthReasonTunnel:  pbv1.ClusterStatusReason_CLUSTER_STATUS_REASON_TUNNEL_UNAVAILABLE,
		healthReasonAPI:     pbv1.ClusterStatusReason_CLUSTER_STATUS_REASON_API_UNAVAILABLE,
		healthReasonAuth:    pbv1.ClusterStatusReason_CLUSTER_STATUS_REASON_AUTH_REJECTED,
		healthReasonRBAC:    pbv1.ClusterStatusReason_CLUSTER_STATUS_REASON_RBAC_MISSING,
		healthReasonRevoked: pbv1.ClusterStatusReason_CLUSTER_STATUS_REASON_ACCESS_REVOKED,
		healthReasonAccess:  pbv1.ClusterStatusReason_CLUSTER_STATUS_REASON_ACCESS_UNAVAILABLE,
	} {
		if got := publicReason(reason); got != want {
			t.Errorf("publicReason(%d) = %s, want %s", reason, got, want)
		}
	}
	record := agentProto("rc-1", "one", pbv1.ClusterPhase_CLUSTER_PHASE_ACTIVE)
	out := withHealth(record, agentHealth{status: pbv1.ClusterStatus_CLUSTER_STATUS_DEGRADED, reason: healthReasonTunnel, lastCheck: t0, detail: "d"})
	if record.GetStatus() != pbv1.ClusterStatus_CLUSTER_STATUS_UNKNOWN {
		t.Fatal("withHealth must not mutate the shared record")
	}
	if out.GetStatus() != pbv1.ClusterStatus_CLUSTER_STATUS_DEGRADED || out.GetReason() != pbv1.ClusterStatusReason_CLUSTER_STATUS_REASON_TUNNEL_UNAVAILABLE ||
		!out.GetLastCheck().AsTime().Equal(t0) || out.GetErrorMessage() != "d" || out.GetName() != "one" || out.GetPhase() != record.GetPhase() {
		t.Fatalf("projection = %v", out)
	}
	if withHealth(record, agentHealth{}).GetLastCheck() != nil {
		t.Fatal("no check: no last_check")
	}
}
