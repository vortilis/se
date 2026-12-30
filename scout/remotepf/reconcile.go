// reconcile.go is the authority side of Manager: the snapshot the consumer
// reconciles, applying a reconcile, renewing leases (TouchPortForwards) and
// finalizing what the authority or the cluster visibility policy denies.
package remotepf

import (
	"context"
	"fmt"
	"sync"

	"vortilis.com/vorpilot/internal/core/session"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
)

// authoritySnapshot is what a Touch decision was taken against: a denial
// finalizes the record only if its lease did not change meanwhile.
type authoritySnapshot struct {
	leaseID         string
	authorityEpoch  string
	ownerGeneration uint64
	version         uint64
}

// authoritySnapshotLocked: the caller holds r.mu.
func (r *record) authoritySnapshotLocked() authoritySnapshot {
	return authoritySnapshot{
		leaseID: r.leaseID, authorityEpoch: r.authorityEpoch,
		ownerGeneration: r.ownerGeneration, version: r.authorityVersion,
	}
}

func (r *record) activePortForward() controlv1.ActivePortForward {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return controlv1.ActivePortForward{
		SessionId: r.session.ID(), LeaseId: r.leaseID,
		NormalizedOwner: r.owner, OwnerGeneration: r.ownerGeneration,
	}
}

// SnapshotActivePortForwards returns detached authority records of the live
// sessions (the consumer's snapshot side).
func (m *Manager) SnapshotActivePortForwards() []controlv1.ActivePortForward {
	m.mu.RLock()
	records := make([]*record, 0, len(m.records))
	for _, r := range m.records {
		records = append(records, r)
	}
	m.mu.RUnlock()
	out := make([]controlv1.ActivePortForward, 0, len(records))
	for _, r := range records {
		out = append(out, r.activePortForward())
	}
	return out
}

// ApplyPortForwardReconcile installs current-epoch leases before the cache
// becomes fresh (the consumer's reconcile observer).
func (m *Manager) ApplyPortForwardReconcile(response *controlv1.ReconcilePortForwardsResponse) error {
	if err := validateReconcile(response); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.acceptReconcileLocked(response.GetAuthorityEpoch(), response.GetSnapshotSequence()) {
		return nil
	}
	m.applyAllowedReconcileLocked(response)
	return nil
}

func validateReconcile(response *controlv1.ReconcilePortForwardsResponse) error {
	if response == nil || response.GetAuthorityEpoch() == "" {
		return fmt.Errorf("complete port-forward reconcile response is required")
	}
	for _, decision := range response.GetSessions() {
		if decision.GetDecision() == controlv1.PortForwardPolicyDecision_PORT_FORWARD_POLICY_DECISION_ALLOW && decision.GetLeaseId() == "" {
			return fmt.Errorf("reconcile allowed session %s without a lease", decision.GetSessionId())
		}
	}
	return nil
}

func (m *Manager) acceptReconcileLocked(epoch string, sequence uint64) bool {
	if epoch == m.reconcileEpoch && sequence < m.reconcileSequence {
		return false
	}
	for _, retired := range m.retiredEpochs {
		if retired != "" && retired == epoch {
			return false
		}
	}
	if m.reconcileEpoch != "" && m.reconcileEpoch != epoch {
		m.retiredEpochs[m.retiredEpochNext%len(m.retiredEpochs)] = m.reconcileEpoch
		m.retiredEpochNext++
	}
	m.reconcileEpoch = epoch
	m.reconcileSequence = sequence
	return true
}

func (m *Manager) applyAllowedReconcileLocked(response *controlv1.ReconcilePortForwardsResponse) {
	for _, decision := range response.GetSessions() {
		if decision.GetDecision() != controlv1.PortForwardPolicyDecision_PORT_FORWARD_POLICY_DECISION_ALLOW {
			continue
		}
		r := m.records[decision.GetSessionId()]
		if r == nil {
			continue
		}
		r.mu.Lock()
		if r.authorityEpoch == response.GetAuthorityEpoch() && r.reconcileSequence > response.GetSnapshotSequence() {
			r.mu.Unlock()
			continue
		}
		if r.leaseID == decision.GetLeaseId() && r.authorityEpoch == response.GetAuthorityEpoch() && r.ownerGeneration == decision.GetOwnerGeneration() {
			r.reconcileSequence = response.GetSnapshotSequence()
			r.mu.Unlock()
			continue
		}
		r.leaseID = decision.GetLeaseId()
		r.authorityEpoch = response.GetAuthorityEpoch()
		r.ownerGeneration = decision.GetOwnerGeneration()
		r.authorityVersion++
		r.reconcileSequence = response.GetSnapshotSequence()
		r.mu.Unlock()
	}
}

// TouchPortForwards renews the leases of the live sessions and finalizes the
// records the authority denies, unless their lease changed meanwhile.
func (m *Manager) TouchPortForwards(ctx context.Context, epoch string) error {
	if m.authority == nil || epoch == "" {
		return nil
	}
	active := m.SnapshotActivePortForwards()
	snapshots := m.captureAuthoritySnapshots(active)
	request := &controlv1.TouchPortForwardsRequest{PfInstanceId: m.instanceID, AuthorityEpoch: epoch}
	for i := range active {
		request.Leases = append(request.Leases, &controlv1.PortForwardLeaseTouch{SessionId: active[i].GetSessionId(), LeaseId: active[i].GetLeaseId(), OwnerGeneration: active[i].GetOwnerGeneration()})
	}
	response, err := m.authority.TouchPortForwards(ctx, request)
	if err != nil {
		return err
	}
	if response.GetAuthorityEpoch() == epoch {
		m.applyTouchDenials(response, epoch, snapshots)
	}
	return nil
}

func (m *Manager) captureAuthoritySnapshots(active []controlv1.ActivePortForward) map[string]authoritySnapshot {
	snapshots := make(map[string]authoritySnapshot, len(active))
	m.mu.RLock()
	defer m.mu.RUnlock()
	for i := range active {
		id := active[i].GetSessionId()
		if r := m.records[id]; r != nil {
			r.mu.RLock()
			snapshots[id] = r.authoritySnapshotLocked()
			r.mu.RUnlock()
		}
	}
	return snapshots
}

func (m *Manager) applyTouchDenials(response *controlv1.TouchPortForwardsResponse, epoch string, snapshots map[string]authoritySnapshot) {
	for _, lease := range response.GetLeases() {
		if lease.GetDecision() != controlv1.PortForwardPolicyDecision_PORT_FORWARD_POLICY_DECISION_DENY {
			continue
		}
		snapshot, ok := snapshots[lease.GetSessionId()]
		if ok && snapshot.authorityEpoch == epoch && snapshot.leaseID == lease.GetLeaseId() {
			m.finalize(lease.GetSessionId(), FinalizeReasonAuthorityDeny, &snapshot)
		}
	}
}

// CloseRemotePortForwardsWhere finalizes every remote port-forward whose scope
// (cluster, owner identity recorded at registration: the user as the guard
// gave it and its groups) matches, with FinalizeReasonCredentialRotation, and
// returns how many finalizations it started: the closure after a change of the
// cluster's visibility, and of an owner who lost a group. The helper hears
// "cluster access changed" with one bounded wait (TerminalNotifyTimeout), so
// call it off request paths and informer goroutines; match runs outside the manager's lock.
func (m *Manager) CloseRemotePortForwardsWhere(match func(session.SessionScope) bool) int {
	if m == nil || match == nil {
		return 0
	}
	type candidate struct {
		id    string
		scope session.SessionScope
	}
	m.mu.RLock()
	candidates := make([]candidate, 0, len(m.records))
	for id, r := range m.records {
		candidates = append(candidates, candidate{id: id, scope: session.SessionScope{
			ClusterID: r.session.ClusterName(),
			Owner:     session.Owner{User: r.ownerUser, Groups: r.ownerGroups},
		}})
	}
	m.mu.RUnlock()

	matched := candidates[:0]
	for _, c := range candidates {
		if c.scope.Owner.User != "" && match(c.scope) {
			matched = append(matched, c)
		}
	}
	// All of them stop taking new work first, and the waits run side by side: a
	// helper that does not read must not keep the other port forwards open.
	begun := make([]finalization, 0, len(matched))
	m.mu.Lock()
	for _, c := range matched {
		if f, _ := m.finalizeLocked(c.id, nil); f != nil {
			begun = append(begun, *f)
		}
	}
	m.mu.Unlock()
	var waits sync.WaitGroup
	for _, f := range begun {
		waits.Go(func() { m.continueFinalization(f, session.FinalizeReasonCredentialRotation) })
	}
	waits.Wait()
	return len(begun)
}
