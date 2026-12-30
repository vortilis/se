// consumer.go owns PF-side policy-feed reconnect and snapshot/reconcile. It
// exposes callbacks to install authoritative leases in session records.
package pfauthority

import (
	"context"
	"fmt"
	"strings"
	"time"

	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
	"vortilis.com/vorpilot/internal/enterprise/remotepf"
)

// ReconcileObserver receives current-epoch authoritative lease decisions
// before the cache becomes fresh.
type ReconcileObserver interface {
	ApplyPortForwardReconcile(*controlv1.ReconcilePortForwardsResponse) error
}

// Consumer maintains the ordered feed and full-reconcile freshness barrier.
type Consumer struct {
	instanceID        string
	client            AuthorityClient
	cache             *Cache
	sessions          ActiveSessionSnapshot
	finalizer         SessionFinalizer
	observer          ReconcileObserver
	reconnectInterval time.Duration
	now               func() time.Time
	report            func(error)
}

// ReportTo names who hears about the feed: the error of each attempt that
// delivered nothing, and nil once one delivers. Call it before Run.
func (c *Consumer) ReportTo(report func(error)) { c.report = report }

// NewConsumer constructs a controller the application's lifecycle starts and stops.
func NewConsumer(instanceID string, client AuthorityClient, cache *Cache, sessions ActiveSessionSnapshot, finalizer SessionFinalizer, observer ReconcileObserver, reconnectInterval time.Duration) (*Consumer, error) {
	if strings.TrimSpace(instanceID) == "" || client == nil || cache == nil || sessions == nil || finalizer == nil || observer == nil {
		return nil, fmt.Errorf("complete port-forward authority consumer dependencies are required")
	}
	if reconnectInterval <= 0 {
		return nil, fmt.Errorf("port-forward authority reconnect interval must be positive")
	}
	return &Consumer{instanceID: instanceID, client: client, cache: cache, sessions: sessions, finalizer: finalizer, observer: observer, reconnectInterval: reconnectInterval, now: time.Now, report: func(error) {}}, nil
}

// Run reconnects until ctx cancellation. Each connection must deliver a
// snapshot and successful full reconcile before new work becomes eligible.
func (c *Consumer) Run(ctx context.Context) {
	watchdogCtx, cancelWatchdog := context.WithCancel(ctx)
	watchdogDone := make(chan struct{})
	go func() {
		defer close(watchdogDone)
		c.enforceDisconnectDeadline(watchdogCtx)
	}()
	defer func() {
		cancelWatchdog()
		<-watchdogDone
	}()
	reopenedAtOnce := false
	for ctx.Err() == nil {
		epoch, sequence := c.cache.Cursor()
		openedAt := c.now()
		sub, err := c.client.Subscribe(ctx, &controlv1.WatchPortForwardPolicyRequest{PfInstanceId: c.instanceID, AfterAuthorityEpoch: epoch, AfterSequence: sequence})
		delivered := false
		if err == nil {
			delivered, err = c.consume(ctx, sub)
			sub.Unsubscribe()
		}
		if err != nil && !delivered && ctx.Err() == nil {
			c.report(err)
		}
		c.cache.MarkDisconnected(c.now())
		c.enforceExistingPolicy(c.now())
		// A feed that was delivering ended: reopen at once, so new work waits
		// for one snapshot and reconcile rather than a reconnect interval.
		//   - It lived at least an interval (the authority recycled the
		//     connection, MaxConnectionAge): healthy, reopen at once every time.
		//   - It delivered but ended sooner (when leadership moves the feed
		//     ends Canceled and the reopen goes over the pinned connection,
		//     whose "not leader" makes the client reconnect): at once, but not
		//     twice in a row, so a feed that delivers one event and fails each
		//     time is still paced.
		healthy := delivered && c.now().Sub(openedAt) >= c.reconnectInterval
		if ctx.Err() == nil && (healthy || (delivered && !reopenedAtOnce)) {
			reopenedAtOnce = !healthy
			continue
		}
		reopenedAtOnce = false
		timer := time.NewTimer(c.reconnectInterval)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				<-timer.C
			}
			return
		case <-timer.C:
		}
	}
}

// consume applies the feed until it ends; delivered reports whether at least
// one event was applied (a feed that was working, as opposed to one refused or
// broken from the start).
func (c *Consumer) consume(ctx context.Context, sub PolicySubscription) (delivered bool, err error) {
	ticker := time.NewTicker(c.reconnectInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return delivered, ctx.Err()
		case now := <-ticker.C:
			if !c.cache.Fresh(now) {
				c.cache.MarkDisconnected(now)
				c.enforceExistingPolicy(now)
				return delivered, remotepf.ErrAuthorityStale
			}
		case event, ok := <-sub.Events():
			if !ok {
				return delivered, ErrPolicyGap
			}
			if err := c.consumeEvent(ctx, event); err != nil {
				return delivered, err
			}
			if !delivered {
				delivered = true
				c.report(nil)
			}
		}
	}
}

func (c *Consumer) consumeEvent(ctx context.Context, event *controlv1.WatchPortForwardPolicyResponse) error {
	snapshot, applied, err := c.cache.Observe(event, c.now())
	if err != nil {
		return err
	}
	if snapshot {
		if err := c.reconcile(ctx, event, c.cache.ReconcileObservedEpoch()); err != nil {
			return err
		}
	}
	if update := event.GetUpdate(); applied && update != nil {
		c.enforceUpdate(update)
	}
	c.enforceExistingPolicy(c.now())
	return nil
}

func (c *Consumer) reconcile(ctx context.Context, snapshot *controlv1.WatchPortForwardPolicyResponse, observedEpoch string) error {
	var active []controlv1.ActivePortForward
	if c.sessions != nil {
		active = c.sessions.SnapshotActivePortForwards()
	}
	request := &controlv1.ReconcilePortForwardsRequest{PfInstanceId: c.instanceID, ObservedAuthorityEpoch: observedEpoch}
	for i := range active {
		request.ActiveSessions = append(request.ActiveSessions, &active[i])
	}
	response, err := c.client.ReconcilePortForwards(ctx, request)
	if err != nil {
		return err
	}
	if c.observer != nil {
		if err := c.observer.ApplyPortForwardReconcile(response); err != nil {
			return err
		}
	}
	for _, decision := range response.GetSessions() {
		if c.finalizer != nil && decision.GetDecision() == controlv1.PortForwardPolicyDecision_PORT_FORWARD_POLICY_DECISION_DENY {
			c.finalizer.Finalize(decision.GetSessionId(), remotepf.FinalizeReasonAuthorityDeny)
		}
	}
	if c.cache.DisconnectGraceExpired(c.now()) {
		// A reconcile that finishes after the original grace deadline may
		// refresh policy for future work, but cannot revive overdue sessions.
		c.enforceExistingPolicy(c.now())
	}
	return c.cache.CompleteReconcile(response, c.now())
}

func (c *Consumer) enforceUpdate(update *controlv1.PortForwardPolicyUpdate) {
	if update.GetType() == controlv1.PortForwardPolicyUpdateType_PORT_FORWARD_POLICY_UPDATE_TYPE_DEPLOYMENT_DENY {
		if c.sessions == nil || c.finalizer == nil {
			return
		}
		active := c.sessions.SnapshotActivePortForwards()
		for i := range active {
			c.finalizer.Finalize(active[i].GetSessionId(), remotepf.FinalizeReasonAuthorityDeny)
		}
		return
	}
	if update.GetType() != controlv1.PortForwardPolicyUpdateType_PORT_FORWARD_POLICY_UPDATE_TYPE_OWNER_REVOKE {
		return
	}
	if c.sessions == nil || c.finalizer == nil {
		return
	}
	owner := normalizeOwner(update.GetNormalizedOwner())
	active := c.sessions.SnapshotActivePortForwards()
	for i := range active {
		matchingOwner := normalizeOwner(active[i].GetNormalizedOwner()) == owner
		generationRevoked := active[i].GetOwnerGeneration() <= update.GetOwnerGeneration()
		blocked := update.GetReason() == controlv1.PortForwardPolicyReason_PORT_FORWARD_POLICY_REASON_USER_BLOCKED
		if matchingOwner && (blocked || generationRevoked) {
			c.finalizer.Finalize(active[i].GetSessionId(), remotepf.FinalizeReasonAuthorityDeny)
		}
	}
}

func (c *Consumer) enforceExistingPolicy(now time.Time) {
	if c.sessions == nil || c.finalizer == nil {
		return
	}
	active := c.sessions.SnapshotActivePortForwards()
	for i := range active {
		owner, generation := active[i].GetNormalizedOwner(), active[i].GetOwnerGeneration()
		if c.cache.ExistingAllowed(now, owner, generation) {
			continue
		}
		// The owner reads the reason: "revoked" only where somebody revoked.
		reason := remotepf.FinalizeReasonAuthorityLost
		if c.cache.Refused(owner, generation) {
			reason = remotepf.FinalizeReasonAuthorityDeny
		}
		c.finalizer.Finalize(active[i].GetSessionId(), reason)
	}
	c.cache.RetainOwners(c.sessions.SnapshotActivePortForwards())
}

// enforceDisconnectDeadline is independent of subscription and reconcile RPC
// progress. A stalled RPC therefore cannot delay the original grace deadline.
func (c *Consumer) enforceDisconnectDeadline(ctx context.Context) {
	for {
		deadline, armed, changed := c.cache.DisconnectDeadline()
		if !armed {
			select {
			case <-ctx.Done():
				return
			case <-changed:
				continue
			}
		}
		delay := deadline.Sub(c.now())
		if delay <= 0 {
			c.enforceExistingPolicy(c.now())
			select {
			case <-ctx.Done():
				return
			case <-changed:
				continue
			}
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				<-timer.C
			}
			return
		case <-changed:
			if !timer.Stop() {
				<-timer.C
			}
		case <-timer.C:
			c.enforceExistingPolicy(c.now())
		}
	}
}
