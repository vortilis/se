// health_policy.go is the pure transition rule of agent-cluster health:
// given a member's history and one verdict at a moment, what
// the catalog publishes and when the next check is due. No clocks, timers or
// goroutines — health_monitor.go drives it, tests drive it with plain times.
//
//	success                          → HEALTHY, next check after Interval (the
//	                                    monitor waits ConnectedInterval instead
//	                                    while the census sees the agent)
//	failure, fewer than DegradedAfter → status unchanged, retry after RetryInterval
//	failure, DegradedAfter in a row   → DEGRADED + reason
//	failing for UnhealthyAfter        → UNHEALTHY + reason, retries backing off
//	                                    from 2×RetryInterval up to Interval
//	outage (no agent connected        → UNHEALTHY as soon as DegradedAfter in a
//	anywhere), DegradedAfter in a row   row, retries as above
//	any failure once UNHEALTHY        → stays UNHEALTHY (reason and detail of
//	                                    this check) until a success
//	terminal failure (revoked, expired) → UNHEALTHY at once, next check after Interval
//	a HEALTHY older than Freshness     → UNKNOWN (expire)
//
// last_check is the time of the latest completed check, whatever it found.
// Only a change of status, reason or detail is an event for subscribers
// (Catalog.publishAgentHealth); a newer last_check alone updates the view
// quietly, so a cluster that stays DEGRADED does not emit an event every
// RetryInterval while List and Get still show when it was last checked.
//
// The backoff keeps clusters that have been down for a while from taking the
// check slots of healthy ones; recovery is still noticed within Interval.
package catalog

import (
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
)

// agentHealth is what the catalog publishes for one ACTIVE agent member. The
// zero value is UNKNOWN without a check.
type agentHealth struct {
	status    pbv1.ClusterStatus
	reason    healthReason
	lastCheck time.Time // the latest completed check
	detail    string
}

// sameAs compares what subscribers are told about; last_check is not.
func (h agentHealth) sameAs(other agentHealth) bool {
	return h.status == other.status && h.reason == other.reason && h.detail == other.detail
}

// healthTrack is a member's outcome history.
type healthTrack struct {
	lastSuccess  time.Time
	firstFailure time.Time // start of the current failure run
	failures     int       // consecutive failures
	outages      int       // consecutive outage verdicts, the latest included
	backoff      int       // failures since the run turned UNHEALTHY (non-terminal)
	published    agentHealth
}

type healthPolicy struct {
	interval       time.Duration
	retry          time.Duration
	degradedAfter  int
	unhealthyAfter time.Duration
	freshness      time.Duration
	// connected replaces interval after a success while the census sees the
	// agent (healthyDelay); zero keeps interval.
	connected time.Duration
}

// healthyDelay is the wait after a success: ConnectedInterval while the
// census sees the cluster's agent connected — it notices one that leaves at its
// next round (within about a minute for an agent that died silently, once the
// gateway's keepalive gives up) and has the cluster checked at once
// (healthMonitor.agentConnectivity) — Interval otherwise.
func (p healthPolicy) healthyDelay(agentConnected bool) time.Duration {
	if agentConnected && p.connected > p.interval {
		return p.connected
	}
	return p.interval
}

// next applies verdict (never stale) at now and returns the new history and
// the delay until the next check.
func (p healthPolicy) next(track healthTrack, verdict healthVerdict, now time.Time) (healthTrack, time.Duration) {
	if verdict.healthy {
		healthy := agentHealth{status: pbv1.ClusterStatus_CLUSTER_STATUS_HEALTHY, lastCheck: now}
		return healthTrack{lastSuccess: now, published: healthy}, p.interval
	}
	if track.failures == 0 {
		track.firstFailure = now
	}
	track.failures++
	track.outages++
	if !verdict.outage {
		track.outages = 0
	}
	candidate := track.published
	delay := p.retry
	switch {
	case verdict.terminal:
		candidate = failedHealth(pbv1.ClusterStatus_CLUSTER_STATUS_UNHEALTHY, verdict, now)
		delay = p.interval // a terminal cause ends only by an event (renewal, recovery)
	case now.Sub(track.firstFailure) >= p.unhealthyAfter, track.outages >= p.degradedAfter,
		// An UNHEALTHY run ends only with a success, also one a terminal
		// cause began: a new credential that then fails otherwise keeps it.
		track.published.status == pbv1.ClusterStatus_CLUSTER_STATUS_UNHEALTHY:
		candidate = failedHealth(pbv1.ClusterStatus_CLUSTER_STATUS_UNHEALTHY, verdict, now)
		track.backoff++
		delay = p.backoffDelay(track.backoff)
	case track.failures >= p.degradedAfter:
		candidate = failedHealth(pbv1.ClusterStatus_CLUSTER_STATUS_DEGRADED, verdict, now)
	case candidate.status == pbv1.ClusterStatus_CLUSTER_STATUS_HEALTHY && p.stale(track, now):
		candidate = agentHealth{}
	}
	candidate.lastCheck = now
	track.published = candidate
	return track, delay
}

// backoffDelay is the retry delay of the n-th (n ≥ 1) failure of an UNHEALTHY
// run: RetryInterval doubled n times, at most Interval.
func (p healthPolicy) backoffDelay(n int) time.Duration {
	delay := p.retry
	for ; n > 0 && delay < p.interval; n-- {
		delay *= 2
	}
	return min(delay, p.interval)
}

// expire turns a HEALTHY whose last success is older than Freshness into
// UNKNOWN; changed reports whether it did.
func (p healthPolicy) expire(track healthTrack, now time.Time) (healthTrack, bool) {
	if track.published.status != pbv1.ClusterStatus_CLUSTER_STATUS_HEALTHY || !p.stale(track, now) {
		return track, false
	}
	track.published = agentHealth{lastCheck: track.published.lastCheck}
	return track, true
}

// freshUntil is when a published HEALTHY expires (zero when not HEALTHY).
func (p healthPolicy) freshUntil(track healthTrack) time.Time {
	if track.published.status != pbv1.ClusterStatus_CLUSTER_STATUS_HEALTHY {
		return time.Time{}
	}
	return track.lastSuccess.Add(p.freshness)
}

func (p healthPolicy) stale(track healthTrack, now time.Time) bool {
	return now.Sub(track.lastSuccess) >= p.freshness
}

func failedHealth(status pbv1.ClusterStatus, verdict healthVerdict, now time.Time) agentHealth {
	return agentHealth{status: status, reason: verdict.reason, lastCheck: now, detail: verdict.detail}
}

// publicReason maps the internal layer to the public reason.
func publicReason(reason healthReason) pbv1.ClusterStatusReason {
	switch reason {
	case healthReasonGateway:
		return pbv1.ClusterStatusReason_CLUSTER_STATUS_REASON_GATEWAY_UNAVAILABLE
	case healthReasonTunnel:
		return pbv1.ClusterStatusReason_CLUSTER_STATUS_REASON_TUNNEL_UNAVAILABLE
	case healthReasonAPI:
		return pbv1.ClusterStatusReason_CLUSTER_STATUS_REASON_API_UNAVAILABLE
	case healthReasonAuth:
		return pbv1.ClusterStatusReason_CLUSTER_STATUS_REASON_AUTH_REJECTED
	case healthReasonRBAC:
		return pbv1.ClusterStatusReason_CLUSTER_STATUS_REASON_RBAC_MISSING
	case healthReasonRevoked:
		return pbv1.ClusterStatusReason_CLUSTER_STATUS_REASON_ACCESS_REVOKED
	case healthReasonAccess:
		return pbv1.ClusterStatusReason_CLUSTER_STATUS_REASON_ACCESS_UNAVAILABLE
	default:
		return pbv1.ClusterStatusReason_CLUSTER_STATUS_REASON_UNSPECIFIED
	}
}

// withHealth returns a copy of an agent record carrying health. Records are
// shared read-only with subscribers, so the original is never mutated.
func withHealth(record *pbv1.Cluster, health agentHealth) *pbv1.Cluster {
	out := &pbv1.Cluster{
		Id: record.GetId(), Context: record.GetContext(), Name: record.GetName(),
		Provider: record.GetProvider(), Phase: record.GetPhase(),
		Status: health.status, Reason: publicReason(health.reason), ErrorMessage: health.detail,
		TunnelReplicas: record.GetTunnelReplicas(), // shared read-only, like the record
	}
	if !health.lastCheck.IsZero() {
		out.LastCheck = timestamppb.New(health.lastCheck)
	}
	return out
}
