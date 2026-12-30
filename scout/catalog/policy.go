// policy.go installs the visibility policy into the catalog and
// projects its changes onto open subscriptions.
//
// SetPolicy is the only writer of the catalog-level snapshot (policyHolder in
// policy_viewer.go). It runs under Catalog.mu (write) so a policy change is
// totally ordered with the source deltas already queued for each subscriber:
// a subscriber reads every delta of the old policy first, then the policy's
// own ADDED / REMOVED, then deltas computed under the new policy.
//
// A policy change is NOT a view mutation. It leaves the canonical
// (admin-complete) view alone and therefore bypasses publishLocked: the
// discovery tracker, the health monitor and the tunnel census all work from
// the full leader view and must not notice who may see what. The
// per-subscriber transitions are written straight into the delta buffers, with
// the same overflow rule as publishLocked (a full buffer terminates the
// subscriber with ErrSubscriberOverflow → ResourceExhausted).
//
// VALIDATION_PROGRESS describes the kubeconfig validation pass over ALL
// direct clusters, so it goes only to subscribers that see every direct
// member. That flag is cached on the subscription and recomputed whenever the
// policy or the set of direct members changes (refreshProgressLocked).
package catalog

import (
	"context"
	"errors"
	"sort"
	"time"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/visibility"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// SetPolicy installs snapshot (the visibility Store's current one) as the
// catalog policy. It may be called at any time — before the first epoch,
// between epochs, on a follower — and the next epoch starts with it. Inside an
// epoch every open subscription whose viewer decides by policy
// (PolicyVisibility) receives ADDED / REMOVED exactly for the members whose
// visibility to it changed; nothing else is published. A nil snapshot is "not
// loaded". Installing the snapshot already installed is a no-op.
func (c *Catalog) SetPolicy(snapshot *visibility.Snapshot) {
	next := newPolicyView(snapshot)
	if !c.installPolicy(next) {
		return
	}
	c.logKeyInvalidEntries(snapshot)
}

// Policy returns the installed snapshot; nil before the first SetPolicy.
func (c *Catalog) Policy() *visibility.Snapshot {
	return c.policy.load().policySnapshot()
}

// installPolicy swaps the policy and fans the transitions out. false: the
// snapshot was already installed.
func (c *Catalog) installPolicy(next *policyView) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	previous := c.policy.load()
	if previous != nil && previous.snapshot == next.snapshot {
		return false
	}
	c.policy.current.Store(next)
	if next.snapshot.Loaded() && !c.policy.loadedClosed {
		c.policy.loadedClosed = true
		close(c.policy.loaded)
	}
	if state := c.state; state != nil && !state.closed {
		c.fanOutPolicyLocked(state, previous, next)
	}
	return true
}

// fanOutPolicyLocked sends each policy-bound subscriber the visibility
// transitions between two policies, in key order, and refreshes every
// subscriber's progress flag. Records are the current canonical ones, so a
// newly visible agent arrives with its health and tunnel_replicas.
// CALLER HOLDS mu (write).
func (c *Catalog) fanOutPolicyLocked(state *epochState, previous, next *policyView) {
	keys := make([]string, 0, len(state.view))
	for key := range state.view {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for subscription := range state.subscriptions {
		viewer, ok := subscription.viewer.(*policyViewer)
		if !ok || viewer.holder != &c.policy {
			continue // AdminOnlyAgents and foreign viewers do not depend on this policy
		}
		if !c.offerPolicyTransitionsLocked(state, subscription, viewer, keys, previous, next) {
			continue
		}
		subscription.seesAllDirect = seesAllDirectLocked(state, subscription.viewer)
	}
}

// offerPolicyTransitionsLocked queues one subscriber's transitions; false when
// the subscriber overflowed and was terminated. CALLER HOLDS mu (write).
func (c *Catalog) offerPolicyTransitionsLocked(
	state *epochState, subscription *Subscription, viewer *policyViewer, keys []string, previous, next *policyView,
) bool {
	for _, key := range keys {
		record := state.view[key]
		member := memberOf(record)
		before := viewer.checkWith(previous, member) == nil
		after := viewer.checkWith(next, member) == nil
		if before == after {
			continue
		}
		update := &pbv1.ClusterUpdate{Action: pbv1.ClusterUpdate_REMOVED, Cluster: record}
		if after {
			update.Action = pbv1.ClusterUpdate_ADDED
		}
		if !subscription.offerDelta(update) {
			delete(state.subscriptions, subscription)
			subscription.terminate(ErrSubscriberOverflow)
			c.log.TypedWithFields(logpkg.LogTypeKubernetes, map[string]any{
				"buffer_size": c.opts.DeltaBufferSize, "subscribers": len(state.subscriptions),
			}).Warn("Cluster catalog subscriber overflowed its delta buffer on a visibility policy change; terminating it")
			return false
		}
	}
	return true
}

// refreshProgressLocked recomputes every subscriber's progress flag after the
// direct member set changed. CALLER HOLDS mu (write).
func refreshProgressLocked(state *epochState) {
	for subscription := range state.subscriptions {
		subscription.seesAllDirect = seesAllDirectLocked(state, subscription.viewer)
	}
}

// seesAllDirectLocked reports whether viewer sees every direct member — the
// condition for receiving VALIDATION_PROGRESS. CALLER HOLDS mu.
func seesAllDirectLocked(state *epochState, viewer Viewer) bool {
	if viewer.Admin() {
		return true
	}
	for key := range state.direct {
		if viewer.Check(Member{Key: key, Provider: pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT}) != nil {
			return false
		}
	}
	return true
}

// logKeyInvalidEntries is the loud log of entries that are invalid only for
// their key — today an agent entry on an id without the rc-<uuid> shape. The
// Store already logs key-independent problems; this one it cannot see because
// the key shape is the catalog's knowledge. Once per installed snapshot.
func (c *Catalog) logKeyInvalidEntries(snapshot *visibility.Snapshot) {
	for _, recorded := range snapshot.Entries() {
		if recorded.Err != nil {
			continue
		}
		if err := recorded.Entry.Validate(IsAgentKey(recorded.ClusterID)); err != nil {
			c.log.TypedWithFields(logpkg.LogTypeAuth, map[string]any{
				"cluster_id": recorded.ClusterID, "provider": string(recorded.Entry.Provider),
				"revision": snapshot.Revision(), "error": err.Error(),
			}).Error("Cluster visibility entry is invalid for its cluster id; the cluster is admin-only until the entry is fixed or reset")
		}
	}
}

// waitPolicy blocks a read whose viewer depends on the policy until the first
// loaded snapshot, within the epoch readiness deadline. Past the deadline the
// read fails with visibility.ErrVisibilityNotLoaded: visibility is never
// widened while unknown. Admins and AdminOnlyAgents viewers never wait.
func (c *Catalog) waitPolicy(ctx context.Context, state *epochState, viewer Viewer) error {
	if !awaitsPolicy(viewer) {
		return nil
	}
	select {
	case <-c.policy.loaded:
		return nil
	default:
	}
	remaining := time.Until(state.deadline)
	if remaining <= 0 {
		return visibility.ErrVisibilityNotLoaded
	}
	timer := time.NewTimer(remaining)
	defer timer.Stop()
	select {
	case <-c.policy.loaded:
		return nil
	case <-timer.C:
		return visibility.ErrVisibilityNotLoaded
	case <-ctx.Done():
		return ctx.Err()
	case <-state.ctx.Done():
		return ErrNotRunning
	}
}

// isNotLoaded reports a "policy not loaded" decision.
func isNotLoaded(err error) bool {
	return errors.Is(err, visibility.ErrVisibilityNotLoaded)
}
