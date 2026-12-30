// leader_readiness.go serves /readyz/leader on the main Scout: READY on the
// replica that holds the leader Lease, a stable reason everywhere else.
//
// The chart's internal Envoy health-checks every Scout pod on this path once
// a second and sends leader-only calls to the one that answers 200, so a
// leadership move reaches Envoy within about a second of the Lease changing
// hands — instead of waiting for the pod label patch, the EndpointSlice, the
// cluster DNS cache and Envoy's own re-resolve of scout-leader-svc, which
// together left several seconds without a leader. That
// Service stays as the fallback Envoy uses while no pod answers 200 (a rolling
// update from Scout pods without this path, a failing check).
//
// It goes to the core's readiness registrar (the health server on
// SCOUT_HEALTH_PORT, which the chart sets on the main Scout too, or the debug
// server), handed to the extension in the port-forward dependencies — the only
// place the core passes it; the path has nothing to do with port forwarding.
package hub

import (
	"vortilis.com/vorpilot/internal/app"
	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/enterprise/pfconfig"
)

const (
	// leaderReady is the readiness registrar's success code (200).
	leaderReady = "READY"
	// leaderNotLeader is a replica that does not hold the Lease now (503):
	// a follower, one that just handed the Lease over on SIGTERM, or one that
	// has not won an election yet.
	leaderNotLeader = "NOT_LEADER"
)

// leaderReadiness answers /readyz/leader from isLeader, a non-blocking
// snapshot of this replica's leadership.
func leaderReadiness(isLeader func() bool) string {
	if isLeader != nil && isLeader() {
		return leaderReady
	}
	return leaderNotLeader
}

// configureLeaderReadiness registers /readyz/leader on the main Scout of a
// hub with leader election. scout-pf elects no leader and is never a target of
// leader-only calls; a process without leader election (outside a cluster) or
// without a registrar registers nothing.
func configureLeaderReadiness(cfg *config.Config, readiness app.ReadinessRegistrar, instance app.Instance) {
	if readiness == nil || pfconfig.IsRole(cfg) {
		return
	}
	leases := leasesOf(instance)
	if leases == nil {
		return
	}
	readiness.ConfigureReadiness("leader", func() string { return leaderReadiness(leases.IsLeader) })
}
