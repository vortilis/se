// cache.go implements the fail-closed PF-side policy cache with ordered epoch
// processing, freshness, explicit-deny semantics, and transient grace.
package pfauthority

import (
	"context"
	"errors"
	"math"
	"sync"
	"time"

	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
	"vortilis.com/vorpilot/internal/enterprise/remotepf"
)

var (
	// ErrPolicyGap requires a new feed snapshot and full reconcile.
	ErrPolicyGap = errors.New("port-forward policy sequence gap")
	// ErrPolicyEpoch requires a new snapshot for the changed authority epoch.
	ErrPolicyEpoch = errors.New("port-forward policy authority epoch changed")
)

type cachedOwner struct {
	generation uint64
	denied     bool
	revision   uint64
}

type publicationState struct {
	owner              string
	ownerRevision      uint64
	deploymentRevision uint64
	snapshotRevision   uint64
}

// Cache is safe for synchronous checks on Create, Attach, and OPEN hot paths.
type Cache struct {
	mu                 sync.RWMutex
	freshnessTimeout   time.Duration
	disconnectGrace    time.Duration
	epoch              string
	sequence           uint64
	deploymentAllowed  bool
	owners             map[string]cachedOwner
	lastObserved       time.Time
	disconnectedAt     time.Time
	reconciled         bool
	reconcileSequence  uint64
	reconcileFromEpoch string
	reconcilePending   bool
	deploymentRevision uint64
	snapshotRevision   uint64
	pendingOwners      map[string]uint64
	activeOwners       map[string]struct{}
	now                func() time.Time
	changed            chan struct{}
}

// NewCache creates an initially stale cache.
func NewCache(freshnessTimeout, disconnectGrace time.Duration) *Cache {
	return &Cache{freshnessTimeout: freshnessTimeout, disconnectGrace: disconnectGrace, owners: make(map[string]cachedOwner), pendingOwners: make(map[string]uint64), activeOwners: make(map[string]struct{}), now: time.Now, changed: make(chan struct{}, 1)}
}

// Observe applies one ordered feed item. A snapshot resets state and requires
// reconcile before the cache is fresh. Duplicates report applied=false so
// consumers do not repeat terminal side effects.
func (c *Cache) Observe(event *controlv1.WatchPortForwardPolicyResponse, now time.Time) (snapshot, applied bool, err error) {
	if event == nil || event.GetAuthorityEpoch() == "" || event.GetSequence() == 0 {
		return false, false, ErrPolicyGap
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	defer c.notifyLocked()
	if value := event.GetSnapshot(); value != nil {
		if c.epoch == event.GetAuthorityEpoch() && event.GetSequence() < c.sequence {
			c.reconciled = false
			c.reconcileSequence = 0
			c.markDisconnectedLocked(now)
			return false, false, ErrPolicyGap
		}
		c.applySnapshotLocked(event, value, now)
		return true, true, nil
	}
	if c.epoch == "" || event.GetAuthorityEpoch() != c.epoch {
		c.reconciled = false
		c.reconcileSequence = 0
		c.markDisconnectedLocked(now)
		return false, false, ErrPolicyEpoch
	}
	if event.GetSequence() <= c.sequence {
		return false, false, nil
	}
	if event.GetSequence() != c.sequence+1 {
		c.reconciled = false
		c.reconcileSequence = 0
		c.markDisconnectedLocked(now)
		return false, false, ErrPolicyGap
	}
	c.sequence = event.GetSequence()
	c.lastObserved = now
	if update := event.GetUpdate(); update != nil {
		c.applyUpdateLocked(update)
	}
	if c.reconcileSequence != 0 && c.sequence >= c.reconcileSequence {
		c.reconciled = true
		c.reconcileSequence = 0
		c.disconnectedAt = time.Time{}
	}
	return false, true, nil
}

func (c *Cache) applySnapshotLocked(event *controlv1.WatchPortForwardPolicyResponse, snapshot *controlv1.PortForwardPolicySnapshot, now time.Time) {
	c.bumpRevisionLocked(&c.snapshotRevision)
	if !c.reconcilePending {
		c.reconcileFromEpoch = c.epoch
		if c.reconcileFromEpoch == "" {
			// An initial snapshot is current-epoch provenance, never evidence
			// that unknown active leases may migrate from an older tenure.
			c.reconcileFromEpoch = event.GetAuthorityEpoch()
		}
		c.reconcilePending = true
	}
	c.epoch = event.GetAuthorityEpoch()
	c.sequence = event.GetSequence()
	c.deploymentAllowed = snapshot.GetDeploymentAllowed()
	c.owners = make(map[string]cachedOwner, len(snapshot.GetOwners()))
	for _, owner := range snapshot.GetOwners() {
		c.owners[normalizeOwner(owner.GetNormalizedOwner())] = cachedOwner{generation: owner.GetOwnerGeneration(), denied: owner.GetDecision() == controlv1.PortForwardPolicyDecision_PORT_FORWARD_POLICY_DECISION_DENY}
	}
	c.lastObserved = now
	c.markDisconnectedLocked(now)
	c.reconciled = false
	c.reconcileSequence = 0
}

func (c *Cache) applyUpdateLocked(update *controlv1.PortForwardPolicyUpdate) {
	switch update.GetType() {
	case controlv1.PortForwardPolicyUpdateType_PORT_FORWARD_POLICY_UPDATE_TYPE_DEPLOYMENT_ALLOW:
		c.deploymentAllowed = true
	case controlv1.PortForwardPolicyUpdateType_PORT_FORWARD_POLICY_UPDATE_TYPE_DEPLOYMENT_DENY:
		c.bumpRevisionLocked(&c.deploymentRevision)
		c.deploymentAllowed = false
	case controlv1.PortForwardPolicyUpdateType_PORT_FORWARD_POLICY_UPDATE_TYPE_OWNER_ALLOW:
		owner := normalizeOwner(update.GetNormalizedOwner())
		state := c.owners[owner]
		state.generation = update.GetOwnerGeneration()
		state.denied = false
		c.owners[owner] = state
	case controlv1.PortForwardPolicyUpdateType_PORT_FORWARD_POLICY_UPDATE_TYPE_OWNER_REVOKE:
		owner := normalizeOwner(update.GetNormalizedOwner())
		state := c.owners[owner]
		c.bumpRevisionLocked(&state.revision)
		state.generation = update.GetOwnerGeneration()
		state.denied = update.GetReason() == controlv1.PortForwardPolicyReason_PORT_FORWARD_POLICY_REASON_USER_BLOCKED
		c.owners[owner] = state
	}
}

func (c *Cache) bumpRevisionLocked(revision *uint64) {
	if *revision < math.MaxUint64 {
		(*revision)++
	}
}

// CompleteReconcile makes a snapshot usable only when the response matches it.
func (c *Cache) CompleteReconcile(response *controlv1.ReconcilePortForwardsResponse, now time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	defer c.notifyLocked()
	if response == nil || response.GetAuthorityEpoch() != c.epoch || response.GetSnapshotSequence() < c.sequence {
		c.reconciled = false
		c.markDisconnectedLocked(now)
		return ErrPolicyGap
	}
	if c.deploymentAllowed && !response.GetDeploymentAllowed() {
		c.bumpRevisionLocked(&c.deploymentRevision)
	}
	c.deploymentAllowed = response.GetDeploymentAllowed()
	c.lastObserved = now
	c.reconcileSequence = response.GetSnapshotSequence()
	c.reconcileFromEpoch = ""
	c.reconcilePending = false
	if c.sequence >= c.reconcileSequence {
		c.reconciled = true
		c.reconcileSequence = 0
		c.disconnectedAt = time.Time{}
	}
	return nil
}

// MarkDisconnected makes all new work fail closed while preserving the grace
// origin for already established connections.
func (c *Cache) MarkDisconnected(now time.Time) {
	c.mu.Lock()
	c.reconciled = false
	c.reconcileSequence = 0
	c.markDisconnectedLocked(now)
	c.notifyLocked()
	c.mu.Unlock()
}

func (c *Cache) notifyLocked() {
	select {
	case c.changed <- struct{}{}:
	default:
	}
}

func (c *Cache) markDisconnectedLocked(now time.Time) {
	if c.disconnectedAt.IsZero() {
		c.disconnectedAt = now
	}
}

// Cursor returns the last observed feed position for reconnect hints.
func (c *Cache) Cursor() (string, uint64) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.epoch, c.sequence
}

// ReconcileObservedEpoch returns current provenance for same-epoch/initial
// snapshots and the prior epoch for a true migration. It remains stable across
// failed retries so partial batches cannot change the classification.
func (c *Cache) ReconcileObservedEpoch() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.reconcileFromEpoch
}

// Fresh reports whether snapshot+reconcile is complete and recently observed.
func (c *Cache) Fresh(now time.Time) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.freshLocked(now)
}

func (c *Cache) freshLocked(now time.Time) bool {
	return c.reconciled && !c.lastObserved.IsZero() && now.Sub(c.lastObserved) <= c.freshnessTimeout
}

// CheckNew implements remotepf.PolicyCache: a cache that is not fresh refuses.
func (c *Cache) CheckNew(ctx context.Context, check remotepf.NewOperationCheck) error {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.checkNewLocked(ctx, check)
}

func (c *Cache) checkNewLocked(ctx context.Context, check remotepf.NewOperationCheck) error {
	if err := context.Cause(ctx); err != nil {
		return err
	}
	if !c.freshLocked(c.now()) {
		return remotepf.ErrAuthorityStale
	}
	if !c.deploymentAllowed {
		return remotepf.ErrPolicyDenied
	}
	if check.Operation == remotepf.NewOperationAdmittedCreate && check.AuthorityEpoch != c.epoch {
		return remotepf.ErrAuthorityStale
	}
	if owner, exists := c.owners[normalizeOwner(check.NormalizedOwner)]; exists {
		if owner.denied || (check.Operation != remotepf.NewOperationCreate && check.OwnerGeneration <= owner.generation) {
			return remotepf.ErrPolicyDenied
		}
	}
	return nil
}

// ValidateAndPublish retains owner evidence across an unlocked authoritative
// validation, then serializes the final cache check with manager publication.
// Security revisions prevent deny->allow churn or a replacement snapshot from
// erasing evidence while validation is in flight. Saturated revisions fail
// closed instead of becoming reusable after uint64 exhaustion.
func (c *Cache) ValidateAndPublish(ctx context.Context, check remotepf.NewOperationCheck, validate, publish func() error) error {
	if check.Operation != remotepf.NewOperationAdmittedCreate || validate == nil || publish == nil {
		return remotepf.ErrPolicyDenied
	}
	state, err := c.beginPublication(ctx, check)
	if err != nil {
		return err
	}
	validationErr := validate()
	return c.finishPublication(ctx, check, state, validationErr, publish)
}

func (c *Cache) beginPublication(ctx context.Context, check remotepf.NewOperationCheck) (publicationState, error) {
	owner := normalizeOwner(check.NormalizedOwner)
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.checkNewLocked(ctx, check); err != nil {
		return publicationState{}, err
	}
	state := c.owners[owner]
	publication := publicationState{
		owner: owner, ownerRevision: state.revision,
		deploymentRevision: c.deploymentRevision, snapshotRevision: c.snapshotRevision,
	}
	if publication.ownerRevision == math.MaxUint64 || publication.deploymentRevision == math.MaxUint64 || publication.snapshotRevision == math.MaxUint64 {
		return publicationState{}, remotepf.ErrPolicyDenied
	}
	if c.pendingOwners[owner] == math.MaxUint64 {
		return publicationState{}, remotepf.ErrPolicyDenied
	}
	c.pendingOwners[owner]++
	return publication, nil
}

func (c *Cache) finishPublication(ctx context.Context, check remotepf.NewOperationCheck, publication publicationState, validationErr error, publish func() error) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	defer c.releasePendingOwnerLocked(publication.owner)
	if validationErr != nil {
		return validationErr
	}
	state := c.owners[publication.owner]
	if state.revision != publication.ownerRevision || c.deploymentRevision != publication.deploymentRevision || c.snapshotRevision != publication.snapshotRevision {
		return remotepf.ErrPolicyDenied
	}
	if err := c.checkNewLocked(ctx, check); err != nil {
		return err
	}
	if err := publish(); err != nil {
		return err
	}
	// Successful publication makes this owner active before the consumer's
	// next registry snapshot, so cleanup must retain its policy state.
	c.activeOwners[publication.owner] = struct{}{}
	return nil
}

func (c *Cache) releasePendingOwnerLocked(owner string) {
	if c.pendingOwners[owner] > 1 {
		c.pendingOwners[owner]--
		return
	}
	delete(c.pendingOwners, owner)
	if _, active := c.activeOwners[owner]; !active {
		delete(c.owners, owner)
	}
}

// ExistingAllowed applies explicit deny immediately but permits a transiently
// stale feed only until disconnect grace expires.
func (c *Cache) ExistingAllowed(now time.Time, owner string, generation uint64) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.refusedLocked(owner, generation) {
		return false
	}
	if c.freshLocked(now) {
		return true
	}
	return !c.disconnectedAt.IsZero() && now.Sub(c.disconnectedAt) <= c.disconnectGrace
}

// Refused reports whether the policy itself refuses owner's sessions of
// generation. A session that is not allowed and not refused has lost the
// authority: nobody took the access away.
func (c *Cache) Refused(owner string, generation uint64) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.refusedLocked(owner, generation)
}

func (c *Cache) refusedLocked(owner string, generation uint64) bool {
	if !c.deploymentAllowed {
		return true
	}
	state, exists := c.owners[normalizeOwner(owner)]
	return exists && (state.denied || generation <= state.generation)
}

// RetainOwners bounds owner policy state to owners with live local sessions.
// Dropping an inactive deny is safe: every Create still requires authoritative
// admission, while Attach and OPEN can only exist for retained live owners.
func (c *Cache) RetainOwners(active []controlv1.ActivePortForward) {
	retain := make(map[string]struct{}, len(active))
	for i := range active {
		retain[normalizeOwner(active[i].GetNormalizedOwner())] = struct{}{}
	}
	c.mu.Lock()
	c.activeOwners = retain
	for owner := range c.owners {
		if c.pendingOwners[owner] != 0 {
			continue
		}
		if _, ok := retain[owner]; !ok {
			delete(c.owners, owner)
		}
	}
	c.mu.Unlock()
}

// DisconnectDeadline returns the stable grace deadline and a notification
// channel that changes whenever feed/reconcile state may alter that deadline.
func (c *Cache) DisconnectDeadline() (time.Time, bool, <-chan struct{}) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.disconnectedAt.IsZero() {
		return time.Time{}, false, c.changed
	}
	return c.disconnectedAt.Add(c.disconnectGrace), true, c.changed
}

// DisconnectGraceExpired reports whether existing sessions have crossed the
// original disconnect deadline. Successful reconcile must check this before
// it clears the disconnect origin.
func (c *Cache) DisconnectGraceExpired(now time.Time) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return !c.disconnectedAt.IsZero() && !now.Before(c.disconnectedAt.Add(c.disconnectGrace))
}

var _ remotepf.PolicyCache = (*Cache)(nil)
