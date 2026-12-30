// health_catalog.go connects the agent-cluster health monitor
// to the canonical view. The monitor owns the published health of each ACTIVE
// agent member; the view carries a copy on the member's record. The copy is
// refreshed when the monitor reports a change (publishAgentHealth, which reads
// the monitor's current value, so the order of reports does not matter) and
// laid over again whenever the record is rebuilt, so renaming or re-resolving
// never drops it. A phase change starts a new generation: its health is
// UNKNOWN until the first check of the new generation. A record hidden by a
// key collision has no member in the monitor, so it cannot come back with an
// old health.
//
// The entry points the services use — ProbeAgent (ProbeCluster),
// TriggerAgentHealth / TriggerAllAgentHealth (ForceRevalidate) — act only for
// a viewer who sees the agent record: anyone else gets the syntactic answer
// (IsAgentKey), which does not reveal whether the cluster exists.
package catalog

import (
	"context"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/kubernetes"
)

// publishAgentHealth installs key's current health into the view. A change of
// status, reason or detail is published to subscribers; a newer last_check
// alone updates the view quietly (health_policy.go). It re-reads, under the
// catalog lock, that the member is still the ACTIVE generation gen.
func (c *Catalog) publishAgentHealth(state *epochState, key string, gen uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state != state || state.closed {
		return
	}
	health, ok := state.health.published(key, gen)
	if !ok {
		return
	}
	if agent, ok := state.agents[key]; !ok || agent.Phase != pbv1.ClusterPhase_CLUSTER_PHASE_ACTIVE {
		return
	}
	old := state.view[key]
	if old == nil || old.GetProvider() != pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE {
		return // hidden by a key collision: nothing visible changed
	}
	record := withHealth(old, upgradeAware(state, key, health))
	if sameHealthRecord(old, record) {
		state.view[key] = record
		return
	}
	if changed, ok := diffRecord(key, old, record); ok {
		state.view[key] = record
		c.publishLocked(state, []change{changed})
	}
}

// sameHealthRecord reports whether two records of one agent tell subscribers
// the same health (last_check aside).
func sameHealthRecord(a, b *pbv1.Cluster) bool {
	return a.GetStatus() == b.GetStatus() && a.GetReason() == b.GetReason() && a.GetErrorMessage() == b.GetErrorMessage()
}

// agentHealthOverlayLocked returns record with the health of its ACTIVE
// member and the latest tunnel replica counts (tunnel_replicas.go) laid over,
// or record itself. CALLER HOLDS mu (write).
func agentHealthOverlayLocked(state *epochState, key string, record *pbv1.Cluster) *pbv1.Cluster {
	if record.GetProvider() != pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE {
		return record
	}
	if state.health != nil && record.GetPhase() == pbv1.ClusterPhase_CLUSTER_PHASE_ACTIVE {
		if health, ok := state.health.activeHealth(key); ok {
			record = withHealth(record, upgradeAware(state, key, health))
		}
	}
	return withTunnelReplicas(record, tunnelReplicasLocked(state, key, record))
}

// upgradeAware tells why no agent is connected when the registration says the
// agent is older than the hub's tunnel protocol: it still holds
// its control channel, but the hub no longer accepts its tunnel. CALLER HOLDS
// mu.
func upgradeAware(state *epochState, key string, health agentHealth) agentHealth {
	if agent, ok := state.agents[key]; ok && agent.UpgradeRequired && health.detail == noAgentDetail {
		health.detail = upgradeRequiredDetail
	}
	return health
}

// applyAgentHealthLocked lays the published health and tunnel replica counts
// over the agent records of a freshly resolved view. CALLER HOLDS mu (write).
func applyAgentHealthLocked(state *epochState, view map[string]*pbv1.Cluster) {
	if state.health == nil && state.tunnels == nil {
		return
	}
	for key, record := range view {
		view[key] = agentHealthOverlayLocked(state, key, record)
	}
}

// NotifyAgentCredential tells the health monitor what happened to key's access
// credential on this replica (agentCredentialLifecycle). A no-op outside a
// leadership epoch.
//
// Any change but availability also drops the discovery populator's idle client
// of key: the next fill builds one on the current credential.
func (c *Catalog) NotifyAgentCredential(key string, change AgentCredentialChange) {
	var dropped kubernetes.DiscoveryClient
	c.mu.RLock()
	if c.state != nil && !c.state.closed {
		if c.state.health != nil {
			c.state.health.credentialChanged(key, change)
		}
		if c.state.discovery != nil && change != AgentCredentialAvailable {
			dropped = c.state.discovery.credentialChanged(key)
		}
	}
	c.mu.RUnlock()
	// Closing ends the client's tunnel connections: outside every lock.
	if dropped != nil {
		dropped.Close()
	}
}

// AgentProbe is the answer of ProbeAgent.
type AgentProbe struct {
	Status       pbv1.ClusterStatus
	ErrorMessage string
}

// ProbeAgent checks the ACTIVE agent member key for a viewer who sees it and
// waits at most for one check (build + probe) for the result: the published
// status, with this check's failure as the message when it did not pass —
// below DegradedAfter the status does not show it yet. probed is false when
// nothing was checked — not the leader's running epoch, health disabled, key
// not a visible ACTIVE agent member, or the epoch ended during the wait — and
// the caller then gives the syntactic answer. A wait cut short returns the
// current published health.
func (c *Catalog) ProbeAgent(ctx context.Context, viewer Viewer, key string) (AgentProbe, bool) {
	state, monitor, ok := c.visibleActiveAgent(viewer, key)
	if !ok {
		return AgentProbe{}, false
	}
	result, _, ok := monitor.request(key, true)
	if !ok {
		return AgentProbe{}, false
	}
	waitCtx, cancel := context.WithTimeout(ctx, 2*c.opts.Health.ProbeTimeout)
	defer cancel()
	select {
	case answer, open := <-result:
		if !open {
			return AgentProbe{}, false
		}
		message := answer.health.detail
		if answer.failure != "" {
			message = answer.failure
		}
		return AgentProbe{Status: answer.health.status, ErrorMessage: c.upgradeAwareMessage(state, key, message)}, true
	case <-waitCtx.Done():
	}
	return c.currentAgentProbe(state, key)
}

// TriggerAgentHealth schedules a check of the ACTIVE agent member key for a
// viewer who sees it; false when nothing was scheduled (see ProbeAgent), or
// when the member was checked on request within ManualMinInterval.
func (c *Catalog) TriggerAgentHealth(viewer Viewer, key string) bool {
	_, monitor, ok := c.visibleActiveAgent(viewer, key)
	if !ok {
		return false
	}
	_, triggered, _ := monitor.request(key, false)
	return triggered
}

// TriggerAllAgentHealth schedules a check of every ACTIVE agent member the
// viewer sees and reports how many were scheduled.
func (c *Catalog) TriggerAllAgentHealth(viewer Viewer) int {
	c.mu.RLock()
	state := c.state
	if state == nil || state.closed || state.health == nil {
		c.mu.RUnlock()
		return 0
	}
	visible := map[string]struct{}{}
	for key, record := range state.view {
		if record.GetProvider() == pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE && sees(viewer, record) {
			visible[key] = struct{}{}
		}
	}
	monitor := state.health
	c.mu.RUnlock()
	return monitor.requestAll(func(key string) bool {
		_, ok := visible[key]
		return ok
	})
}

func (c *Catalog) visibleActiveAgent(viewer Viewer, key string) (*epochState, *healthMonitor, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	state := c.state
	if state == nil || state.closed || state.health == nil {
		return nil, nil, false
	}
	record := state.view[key]
	if !sees(viewer, record) || record.GetProvider() != pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE ||
		record.GetPhase() != pbv1.ClusterPhase_CLUSTER_PHASE_ACTIVE {
		return nil, nil, false
	}
	return state, state.health, true
}

// upgradeAwareMessage is upgradeAware for one probe's message.
func (c *Catalog) upgradeAwareMessage(state *epochState, key, message string) string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return upgradeAware(state, key, agentHealth{detail: message}).detail
}

// currentAgentProbe is the published health of key; probed is false once the
// epoch has ended — its view is no answer any more.
func (c *Catalog) currentAgentProbe(state *epochState, key string) (AgentProbe, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if state.closed {
		return AgentProbe{}, false
	}
	record := state.view[key]
	return AgentProbe{Status: record.GetStatus(), ErrorMessage: record.GetErrorMessage()}, true
}
