// health_classify.go turns what one agent-cluster health check saw into a
// verdict: which layer failed, whether the failure is terminal, and the text
// everyone who sees the cluster reads in error_message, from the registry and
// tunnel sentinels (health_probe.go does the network part).
//
// LAYERS.
//
//	gateway  Scout could not open its tunnel to the gateway (hub side)
//	tunnel   L1: no agent connected, the agent did not answer the dial, or
//	         the tunnel's stream budget is spent (gateway or agent)
//	API      L2: the agent answered but could not reach the cluster's API,
//	         or the API did not answer / is not ready
//	auth     L3: the API rejected the agent's access credential (401), or
//	         the registry still serves the version the API rejected
//	RBAC     L3: the access ServiceAccount may not impersonate
//	revoked  the agent's access was revoked or its registration replaced
//	access   the access credential is expired (terminal) or otherwise
//	         unavailable (transient)
//
// A request that times out says nothing by itself: net/http detaches a dial
// from its request, so a silent gateway or agent ends the request with a bare
// deadline. The dial trace of the check (remotecluster.DialTrace) tells which
// hop was still pending — gateway, agent, or neither (the API after connect).
//
// A check that raced a credential rotation (the tunnel fence rejected its old
// version) is "stale": not a failure, retried at once with the new credential.
// So is a check this replica could not run for want of its own resources — its
// own tunnel connection limit or a full access-credential cache — retried
// after RetryInterval: those say nothing about the cluster. The stream budget
// of the gateway or the agent is no such local shortage: the tunnel failed,
// and the usual policy (DEGRADED after a few failures in a row) applies. A 401
// is never terminal: with a rotation in flight the old token is expected to
// fail for a moment, and a lasting 401 still reaches UNHEALTHY by time.
package catalog

import (
	"context"
	"errors"
	"fmt"

	"vortilis.com/vorpilot/internal/enterprise/registry"
	"vortilis.com/vorpilot/internal/enterprise/remotecluster"
	"vortilis.com/vorpilot/internal/enterprise/tunnelwire"
	"vortilis.com/vorpilot/internal/kubernetes"
)

// noAgentDetail and upgradeRequiredDetail: the second replaces the first for
// a registration whose agent must be upgraded (health_catalog.go).
const (
	noAgentDetail         = "no agent is connected to the tunnel gateway"
	upgradeRequiredDetail = "the agent must be upgraded to this hub's version"
)

// healthReason is the catalog-internal failure layer; the public projection
// maps it to ClusterStatusReason (health_policy.go).
type healthReason uint8

const (
	healthReasonNone healthReason = iota
	healthReasonGateway
	healthReasonTunnel
	healthReasonAPI
	healthReasonAuth
	healthReasonRBAC
	healthReasonRevoked
	healthReasonAccess
)

// healthVerdict is the meaning of one check.
type healthVerdict struct {
	healthy  bool
	stale    bool // says nothing about the cluster: discard and retry
	local    bool // stale for want of this replica's resources: retry after RetryInterval
	reason   healthReason
	terminal bool
	// outage: an unambiguous outage that still ends on its own (every listed
	// gateway replica says no agent is connected to it): UNHEALTHY once
	// DegradedAfter checks in a row saw it, without waiting UnhealthyAfter.
	outage bool
	detail string // error_message, for everyone who sees the cluster: no secrets or route hosts
}

// localStale is the verdict of a check this replica could not run; detail
// only goes to the log.
func localStale(detail string) healthVerdict {
	return healthVerdict{stale: true, local: true, detail: detail}
}

func failed(reason healthReason, terminal bool, format string, args ...any) healthVerdict {
	return healthVerdict{reason: reason, terminal: terminal, detail: fmt.Sprintf(format, args...)}
}

// classifyHealthBuildError judges a failure to build the check's client,
// which resolves the access credential and the tunnel dialer.
func classifyHealthBuildError(err error) healthVerdict {
	if verdict, ok := classifyCredentialError(err); ok {
		return verdict
	}
	if errors.Is(err, remotecluster.ErrTunnelDialerUnavailable) {
		return failed(healthReasonGateway, false, "the agent tunnel is not configured on this Scout")
	}
	return failed(healthReasonAccess, false, "the agent's access credential could not be prepared")
}

// classifyHealthObservation judges a completed check; stage is how far its
// tunnel dial got.
func classifyHealthObservation(observation AgentHealthObservation, stage remotecluster.DialStage) healthVerdict {
	if observation.Healthy() {
		return healthVerdict{healthy: true}
	}
	if observation.Denied {
		return failed(healthReasonRBAC, false, "the agent's access ServiceAccount may not %s", observation.Step)
	}
	switch status := observation.Status; {
	case status == 401:
		return failed(healthReasonAuth, false, "the Kubernetes API rejected the agent's access credential")
	case status == 403:
		return failed(healthReasonRBAC, false, "the agent's access ServiceAccount is forbidden to check %s", observation.Step)
	case status > 0 && observation.Step == AgentHealthStepReadyz:
		return failed(healthReasonAPI, false, "the Kubernetes API is not ready (HTTP %d)", status)
	case status > 0:
		return failed(healthReasonAPI, false, "the Kubernetes API failed the %s check (HTTP %d)", observation.Step, status)
	}
	return classifyTransportError(observation.Err, stage)
}

// classifyTransportError judges a request that got no HTTP answer.
func classifyTransportError(err error, stage remotecluster.DialStage) healthVerdict {
	if verdict, ok := classifyCredentialError(err); ok {
		return verdict
	}
	switch {
	case errors.Is(err, remotecluster.ErrTunnelConnectionLimit):
		return localStale("this Scout's agent tunnel connection limit is reached")
	case errors.Is(err, remotecluster.ErrTunnelGatewayUnreachable):
		return failed(healthReasonGateway, false, "Scout cannot reach the agent tunnel gateway")
	case errors.Is(err, remotecluster.ErrTunnelDialerUnavailable):
		return failed(healthReasonGateway, false, "the agent tunnel is not configured on this Scout")
	case errors.Is(err, remotecluster.ErrTunnelAgentNotConnected):
		// Every listed gateway replica answered NO_AGENT.
		verdict := failed(healthReasonTunnel, false, noAgentDetail)
		verdict.outage = true
		return verdict
	}
	if verdict, ok := classifyTunnelRefusal(tunnelwire.ReasonOf(err)); ok {
		return verdict
	}
	if errors.Is(err, context.DeadlineExceeded) || isTimeout(err) {
		switch stage {
		case remotecluster.DialStageGateway:
			return failed(healthReasonGateway, false, "the agent tunnel gateway did not answer in time")
		case remotecluster.DialStageAgent:
			return failed(healthReasonTunnel, false, "the agent did not answer through the tunnel in time")
		}
		return failed(healthReasonAPI, false, "the Kubernetes API did not answer through the tunnel in time")
	}
	return failed(healthReasonAPI, false, "the Kubernetes API could not be reached through the tunnel")
}

// classifyTunnelRefusal judges the reason the tunnel gateway gave for a dial
// it could not open (or a stream it closed); ok is false without one.
func classifyTunnelRefusal(reason tunnelwire.Reason) (healthVerdict, bool) {
	switch reason {
	case tunnelwire.ReasonNoAgent:
		// Not from every listed replica (that is ErrTunnelAgentNotConnected):
		// the Service address alone, or a connect budget that ran out first.
		return failed(healthReasonTunnel, false, noAgentDetail), true
	case tunnelwire.ReasonAgentDialFailed:
		return failed(healthReasonAPI, false, "the agent cannot reach the Kubernetes API"), true
	case tunnelwire.ReasonAgentTimeout:
		return failed(healthReasonTunnel, false, "the agent did not answer through the tunnel in time"), true
	case tunnelwire.ReasonStreamLimit:
		return failed(healthReasonTunnel, false, "the tunnel stream budget is exhausted"), true
	case tunnelwire.ReasonGatewayDraining:
		// The latest refusal other than NO_AGENT (replicaRefusals): the others
		// may be draining too or hold no agent connection.
		return failed(healthReasonGateway, false, "the agent tunnel gateway replicas are draining or have no agent connection"), true
	case tunnelwire.ReasonStalledReader:
		return failed(healthReasonTunnel, false, "the agent tunnel stopped delivering data"), true
	}
	return healthVerdict{}, false
}

// classifyCredentialError recognizes the access-credential and tunnel-fence
// sentinels; ok is false for anything else.
func classifyCredentialError(err error) (healthVerdict, bool) {
	switch {
	case err == nil:
		return healthVerdict{}, false
	case errors.Is(err, remotecluster.ErrTunnelCredentialInvalidated):
		return healthVerdict{stale: true}, true
	case errors.Is(err, registry.ErrAccessCredentialRevoked), errors.Is(err, registry.ErrAccessCredentialDeleted):
		return failed(healthReasonRevoked, true, "the agent's access was revoked"), true
	case errors.Is(err, registry.ErrAccessCredentialExpired):
		return failed(healthReasonAccess, true, "the agent's access credential expired"), true
	case errors.Is(err, registry.ErrAccessCredentialRejected):
		return failed(healthReasonAuth, false, "the Kubernetes API rejected the agent's access credential"), true
	case errors.Is(err, registry.ErrAccessCredentialCacheCapacity):
		return localStale("this Scout's agent access credential cache is full"), true
	case errors.Is(err, kubernetes.ErrClusterContextNotFound):
		// The provider answers a cluster the registry has no registration for
		// with the core's missing-cluster error (a member removed since the
		// catalog's snapshot); the next snapshot drops it.
		return failed(healthReasonAccess, false, "the agent's registration is gone"), true
	case errors.Is(err, registry.ErrAccessCredentialUnavailable):
		return failed(healthReasonAccess, false, "the agent's access credential is unavailable"), true
	}
	return healthVerdict{}, false
}

func isTimeout(err error) bool {
	var timeout interface{ Timeout() bool }
	return errors.As(err, &timeout) && timeout.Timeout()
}
