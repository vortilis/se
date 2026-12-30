// usergroups_apply.go applies UserGroups objects (package usergroups) to
// kubectl grants on the hub's leader. It works
// level-triggered from the hub's caches: every object event, every grant event
// and a periodic pass queue the user, and the user is brought to what the
// object says:
//
//   - a valid object whose generation the grant has not applied yet: the
//     grant gets its groups and groups hash and records the object's uid and
//     generation; kubectlDisabled sets the grant's disabled and ends the
//     lease, otherwise the lease is renewed for the policy's length (the
//     source is authoritative) and disabled is cleared. The write carries the
//     grant's resourceVersion, so a stale cache never applies a generation
//     twice and a leader change, which replays every object, renews nothing;
//   - the groups always apply, the lease is renewed only while the hub's seats
//     allow it (LeaseRules, leases.go), and by a new leader only after
//     leaderSettle. Refused, the renewal is owed: the grant
//     records the object's uid without a generation, the object's message says
//     so, and a later pass renews. An administrator's reset meanwhile ends the
//     debt: only a new generation or a sign-in gives a lease after it;
//   - a user without a grant (no tokens yet): the object waits (state
//     Waiting: in force in the hub, in kubectl once a token creates the
//     grant);
//   - no object any more: the grant drops disabled and the object's uid and
//     generation; its groups and lease stay until the next sign-in or the
//     lease's end — unless the sign-in policy requires an object of the
//     user: then the lease ends too, as the sign-in that would
//     renew it is refused, and kubectl use never brings an ended lease back.
//     This holds for any grant of such a user, from an object or not, so
//     switching the policy to "object required" ends the kubectl leases of
//     the users it keeps out (on its next publication, or the next pass). A
//     sign-in section the hub cannot read ends no lease: the guard keeps
//     those users out meanwhile, which a fixed section undoes, an ended
//     lease would not be;
//   - an invalid object meant for the user (under the user's name, or one
//     the user's name misses): the grant is left as it is (fail closed: a
//     broken object never lifts disabled) — but where sign-in requires an
//     object, its lease ends as without one: the guard refuses the user, and
//     kubectl must not outlive that; the object's state says why.
//
// Every application is logged with the user, the groups added and removed,
// disabled and the lease, and the object's latest field manager. A grant CRD
// older than these fields (the API server drops them) stops the applier with
// one error line: applying again would renew leases without end. With
// UserGroups off (SCOUT_USER_GROUPS_ENABLED) the leader instead removes every grant's
// marks once, so turning the feature off returns the users to sign-ins.
package kubeaccess

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/util/workqueue"

	"vortilis.com/vorpilot/internal/enterprise/groupshash"
	"vortilis.com/vorpilot/internal/enterprise/usergroups"
	"vortilis.com/vorpilot/internal/enterprise/visibility"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

const (
	msgWaiting = "the groups are in force in the hub; the user has no kubectl tokens yet, and kubectl applies them once the user gets one"
	// msgLeaseOwed has no numbers and names every reason at once: another text for each would
	// rewrite the status on every pass, or on every change of the leader (settling).
	msgLeaseOwed    = "the groups are in force; the user's kubectl access is not renewed yet: every seat is taken, an administrator keeps the user out, or the hub started minutes ago; it will be renewed by itself"
	userKeyPrefix   = "u/"
	objectKeyPrefix = "o/"
)

// errGrantSchemaOutdated: the API server dropped the marks an application
// writes, because the KubeAccessGrant CRD predates them (installed by an older
// chart, or by another release). Applying again would renew the lease on every
// grant event without end, so the applier stops until the hub restarts.
var errGrantSchemaOutdated = errors.New("the KubeAccessGrant CRD has no status.userGroupsUID: update the CRD to this chart's version")

// UserGroupsApplier applies UserGroups objects on the leader. Safe for
// concurrent use; Run it with RunWhenLeader.
type UserGroupsApplier struct {
	store *Store
	// source is nil with UserGroups off: Run then drops every grant's marks.
	source *usergroups.Source
	writer *Writer
	policy PolicySource
	resync time.Duration
	// timeout bounds one write (SCOUT_USER_GROUPS_WRITE_TIMEOUT).
	timeout time.Duration
	// settle is how long after Run starts renewals wait (leaderSettle), settling
	// whether they do now.
	settle   time.Duration
	settling atomic.Bool
	log      *logpkg.Logger
	now      func() time.Time

	mu    sync.Mutex
	queue workqueue.TypedRateLimitingInterface[string]
	// stopped is set once errGrantSchemaOutdated is seen.
	stopped bool
}

// NewUserGroupsApplier registers the applier with store and source (nil with
// UserGroups off); call before they run. resync is the period of the full
// pass, timeout bounds one write.
func NewUserGroupsApplier(store *Store, source *usergroups.Source, writer *Writer, policy PolicySource, resync, timeout time.Duration, log *logpkg.Logger) (*UserGroupsApplier, error) {
	if store == nil || writer == nil || policy == nil || resync <= 0 || timeout <= 0 {
		return nil, fmt.Errorf("the user groups applier needs a store, a writer, a policy, a resync period and a write timeout")
	}
	a := &UserGroupsApplier{store: store, source: source, writer: writer, policy: policy, resync: resync, timeout: timeout,
		settle: leaderSettle, log: log, now: time.Now}
	store.AddListener(a)
	if source != nil {
		source.AddListener(a.objectChanged)
	}
	return a, nil
}

// TokenChanged is part of Listener; tokens do not matter here.
func (a *UserGroupsApplier) TokenChanged(string, string) {}

// GrantChanged queues the user: a new grant applies a waiting object.
func (a *UserGroupsApplier) GrantChanged(user string) { a.add(userKeyPrefix + user) }

func (a *UserGroupsApplier) objectChanged(name, user string) {
	a.add(objectKeyPrefix + name)
	if user != "" {
		a.add(userKeyPrefix + user)
	}
}

// add queues key while Run works; a no-op otherwise (not the leader).
func (a *UserGroupsApplier) add(key string) {
	a.mu.Lock()
	queue := a.queue
	a.mu.Unlock()
	if queue != nil {
		queue.Add(key)
	}
}

// Run applies until ctx ends.
func (a *UserGroupsApplier) Run(ctx context.Context) {
	if !cache.WaitForCacheSync(ctx.Done(), a.store.HasSynced, a.source.HasSynced) {
		return
	}
	if a.source == nil {
		a.releaseAll(ctx)
		return
	}
	a.settling.Store(a.settle > 0)
	settled := time.NewTimer(a.settle)
	defer settled.Stop()
	queue := workqueue.NewTypedRateLimitingQueue(workqueue.DefaultTypedControllerRateLimiter[string]())
	a.mu.Lock()
	a.queue = queue
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		a.queue = nil
		a.mu.Unlock()
		queue.ShutDown()
	}()
	// A new policy may now require an object of users who have none.
	var policyChanges <-chan struct{}
	if subscriber, ok := a.policy.(policySubscriber); ok {
		changes, unsubscribe := subscriber.Subscribe()
		defer unsubscribe()
		policyChanges = changes
	}
	go func() {
		ticker := time.NewTicker(a.resync)
		defer ticker.Stop()
		for {
			a.enqueueAll(queue)
			select {
			case <-ctx.Done():
				queue.ShutDown()
				return
			case <-ticker.C:
			case <-policyChanges:
			case <-settled.C: // once: pays the renewals that waited
				a.settling.Store(false)
			}
		}
	}()
	for a.processNext(ctx, queue) {
	}
}

// policySubscriber is the change signal of a PolicySource that has one
// (visibility.Store).
type policySubscriber interface {
	Subscribe() (<-chan struct{}, func())
}

// enqueueAll queues every object, its user, and every user with a grant: one
// without an object may be one the sign-in policy requires an object of.
func (a *UserGroupsApplier) enqueueAll(queue workqueue.TypedRateLimitingInterface[string]) {
	for _, name := range a.source.Names() {
		queue.Add(objectKeyPrefix + name)
		if obj := a.source.Object(name); obj != nil {
			if ug, _ := usergroups.FromObject(obj); ug.User != "" {
				queue.Add(userKeyPrefix + ug.User)
			}
		}
	}
	for _, grant := range a.store.AllGrants() {
		queue.Add(userKeyPrefix + grant.User)
	}
}

func (a *UserGroupsApplier) processNext(ctx context.Context, queue workqueue.TypedRateLimitingInterface[string]) bool {
	key, quit := queue.Get()
	if quit {
		return false
	}
	defer queue.Done(key)
	callCtx, cancel := context.WithTimeout(ctx, a.timeout)
	err := a.reconcile(callCtx, key)
	cancel()
	if err == nil {
		queue.Forget(key)
		return true
	}
	if ctx.Err() != nil {
		return false
	}
	if errors.Is(err, errGrantSchemaOutdated) {
		a.mu.Lock()
		first := !a.stopped
		a.stopped = true
		a.mu.Unlock()
		if first && a.log != nil {
			a.log.TypedErrorf(logpkg.LogTypeAuth, "kubectl access: UserGroups objects are not applied until the hub restarts: %v", err)
		}
		return true
	}
	// A conflict is a grant that changed since the cache was read: its event
	// queues the user again anyway.
	if !apierrors.IsConflict(err) {
		a.warnf("kubectl access: applying UserGroups (%s) failed, retrying: %v", key, err)
	}
	queue.AddRateLimited(key)
	return true
}

func (a *UserGroupsApplier) reconcile(ctx context.Context, key string) error {
	a.mu.Lock()
	stopped := a.stopped
	a.mu.Unlock()
	if stopped {
		return nil
	}
	if user, ok := strings.CutPrefix(key, userKeyPrefix); ok {
		return a.reconcileUser(ctx, user)
	}
	if name, ok := strings.CutPrefix(key, objectKeyPrefix); ok {
		return a.reconcileObject(ctx, name)
	}
	return nil
}

// reconcileObject records why an invalid object is refused; a valid one is
// the user's work.
func (a *UserGroupsApplier) reconcileObject(ctx context.Context, name string) error {
	obj := a.source.Object(name)
	if obj == nil {
		return nil
	}
	ug, invalid := usergroups.FromObject(obj)
	if invalid == "" {
		return nil
	}
	return a.setStatus(ctx, ug, usergroups.StateInvalid, invalid, false)
}

func (a *UserGroupsApplier) reconcileUser(ctx context.Context, user string) error {
	ug, err := a.source.Of(user)
	switch {
	case errors.Is(err, usergroups.ErrInvalid):
		// The grant stays as it is, but not its lease where the user may sign
		// in only with an object: the guard refuses the user now.
		if grant := a.store.cachedGrant(user); grant != nil {
			_, err := a.endLeaseWithoutObject(ctx, *grant, true)
			return err
		}
		return nil
	case err != nil:
		return err
	}
	grant := a.store.cachedGrant(user)
	if ug == nil {
		if grant == nil {
			return nil
		}
		ended, err := a.endLeaseWithoutObject(ctx, *grant, false)
		if ended || err != nil {
			return err
		}
		if !grant.Disabled && !grant.FromUserGroups() {
			return nil
		}
		return a.release(ctx, *grant)
	}
	if grant == nil {
		return a.setStatus(ctx, *ug, usergroups.StateWaiting, msgWaiting, false)
	}
	if grant.UserGroupsUID == ug.UID && grant.UserGroupsGeneration == ug.Generation {
		return a.setStatus(ctx, *ug, usergroups.StateApplied, "", false)
	}
	settings, err := a.policy.Snapshot().Kubectl()
	if err != nil {
		return err
	}
	// This generation was applied before, without its renewal of the lease.
	if grant.UserGroupsUID == ug.UID && grant.UserGroupsGeneration == 0 && ug.ObservedGeneration == ug.Generation {
		if _, kept := leaseEnd(grant, settings); !kept { // reset since
			if err := a.writer.settleUserGroups(ctx, *grant, *ug); err != nil && !apierrors.IsNotFound(err) {
				return err
			}
			return a.setStatus(ctx, *ug, usergroups.StateApplied, "", false)
		}
		if a.settling.Load() || a.writer.opts.Rules.mayRenew(ug.User) != nil {
			return a.setStatus(ctx, *ug, usergroups.StateApplied, msgLeaseOwed, false)
		}
	}
	until, err := a.writer.applyUserGroups(ctx, *grant, *ug, settings, !a.settling.Load(), a.now().UTC())
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	a.logApplied(*grant, *ug, until)
	message := ""
	if until.IsZero() && !ug.KubectlDisabled {
		message = msgLeaseOwed
	}
	return a.setStatus(ctx, *ug, usergroups.StateApplied, message, true)
}

// endLeaseWithoutObject ends the live lease of grant's user, who has no
// usable object, when the sign-in policy requires one; ended reports a write.
// keepGrant leaves the rest of the grant as it is (an invalid object: fail
// closed), otherwise the object's marks go with the lease. Nothing is decided
// while the policy is not loaded or its sign-in section or the kubectl
// settings cannot be read: the policy's publication or the next pass queues
// the user again, and an ended lease could not be undone by fixing the
// section.
func (a *UserGroupsApplier) endLeaseWithoutObject(ctx context.Context, grant Grant, keepGrant bool) (ended bool, err error) {
	snapshot := a.policy.Snapshot()
	if !snapshot.Loaded() {
		return false, nil
	}
	signIn, err := snapshot.SignIn()
	if err != nil || !signIn.RequiresObject(grant.User) {
		return false, nil
	}
	settings, err := snapshot.Kubectl()
	if err != nil {
		return false, nil
	}
	if _, live := leaseEnd(&grant, settings); !live {
		return false, nil
	}
	err = a.writer.endUserGroupsLease(ctx, grant, keepGrant)
	if apierrors.IsNotFound(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	a.infof("kubectl access: ended the lease of %s: the sign-in policy requires a UserGroups object and the user has no valid one", grant.User)
	return true, nil
}

// release drops an object's marks from grant.
func (a *UserGroupsApplier) release(ctx context.Context, grant Grant) error {
	err := a.writer.releaseUserGroups(ctx, grant)
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err == nil {
		a.infof("kubectl access: the groups of %s come from sign-ins again (no UserGroups object); kubectl was disabled: %t", grant.User, grant.Disabled)
	}
	return err
}

// releaseAll drops every grant's marks (UserGroups turned off),
// trying again each resync until none is left or ctx ends.
func (a *UserGroupsApplier) releaseAll(ctx context.Context) {
	for {
		left := 0
		for _, grant := range a.store.AllGrants() {
			if !grant.Disabled && !grant.FromUserGroups() {
				continue
			}
			callCtx, cancel := context.WithTimeout(ctx, a.timeout)
			if err := a.release(callCtx, grant); err != nil {
				left++
			}
			cancel()
		}
		if left == 0 {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(a.resync):
		}
	}
}

// setStatus writes the object's state when it differs; applied stamps
// appliedAt.
func (a *UserGroupsApplier) setStatus(ctx context.Context, ug usergroups.UserGroups, state, message string, applied bool) error {
	if !applied && ug.ObservedGeneration == ug.Generation && ug.State == state && ug.Message == message {
		return nil
	}
	status := map[string]any{"observedGeneration": ug.Generation, "state": state, "message": nil}
	if message != "" {
		status["message"] = message
	}
	if applied {
		status["appliedAt"] = formatTime(a.now())
	}
	err := a.writer.patchUserGroupsStatus(ctx, ug.Name, status)
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err == nil && state == usergroups.StateInvalid {
		a.warnf("kubectl access: UserGroups %s is refused: %s", ug.Name, message)
	}
	return err
}

// logApplied logs one application: what changed, and who says they wrote it.
func (a *UserGroupsApplier) logApplied(grant Grant, ug usergroups.UserGroups, until time.Time) {
	if a.log == nil {
		return
	}
	added, removed := groupsDiff(grant.Groups, ug.Groups)
	fields := map[string]any{
		"user": ug.User, "object": ug.Name, "generation": ug.Generation,
		"groups": ug.Groups, "added": added, "removed": removed,
		"kubectl_disabled": ug.KubectlDisabled, "was_disabled": grant.Disabled,
		"manager": ug.Manager,
	}
	if !ug.ManagedAt.IsZero() {
		fields["managed_at"] = ug.ManagedAt.Format(time.RFC3339)
	}
	if !until.IsZero() {
		fields["lease_until"] = until.UTC().Format(time.RFC3339)
	}
	a.log.TypedWithFields(logpkg.LogTypeAuth, fields).Info("kubectl access: applied UserGroups")
}

// groupsDiff is what next adds to and removes from previous.
func groupsDiff(previous, next []string) (added, removed []string) {
	had := make(map[string]bool, len(previous))
	for _, group := range previous {
		had[group] = true
	}
	has := make(map[string]bool, len(next))
	for _, group := range next {
		has[group] = true
		if !had[group] {
			added = append(added, group)
		}
	}
	for _, group := range previous {
		if !has[group] {
			removed = append(removed, group)
		}
	}
	return added, removed
}

func (a *UserGroupsApplier) infof(format string, args ...any) {
	if a.log != nil {
		a.log.TypedInfof(logpkg.LogTypeAuth, format, args...)
	}
}

func (a *UserGroupsApplier) warnf(format string, args ...any) {
	if a.log != nil {
		a.log.TypedWarnf(logpkg.LogTypeAuth, format, args...)
	}
}

// applyUserGroups writes ug to grant at the grant's resourceVersion and
// returns the new lease end under settings, the policy's; zero when ug turns
// kubectl off, or when no renewal may be written now: without renew, or by the
// hub's rules. Then the groups change, the lease stays as it is and no generation
// is recorded: the renewal is owed. A grant without a lease gets one that ends
// now, which a reset later removes: that is how reconcileUser tells the two apart.
//
// Under the user's lock, as every lease the rules are asked about: resetting a
// grant without a lease changes nothing, not its resourceVersion either.
func (w *Writer) applyUserGroups(ctx context.Context, grant Grant, ug usergroups.UserGroups, settings visibility.KubectlSettings, renew bool, now time.Time) (time.Time, error) {
	unlock := w.locks.lock(grant.User)
	defer unlock()
	groups := make([]any, len(ug.Groups))
	for i, group := range ug.Groups {
		groups[i] = group
	}
	status := map[string]any{
		"groups":               groups,
		"groupsHash":           groupshash.Hash(ug.Groups),
		"userGroupsUID":        ug.UID,
		"userGroupsGeneration": ug.Generation,
		"disabled":             nil,
	}
	var until time.Time
	if ug.KubectlDisabled {
		status["disabled"], status["renewedAt"], status["leaseExpiresAt"] = true, nil, nil
	} else if renew && w.opts.Rules.mayRenew(grant.User) == nil {
		until = now.Add(w.opts.Rules.Settings(settings).Lease())
		status["renewedAt"] = formatTime(now)
		status["leaseExpiresAt"] = formatTime(until)
	} else {
		status["userGroupsGeneration"] = nil
		if _, kept := leaseEnd(&grant, settings); !kept {
			status["renewedAt"], status["leaseExpiresAt"] = formatTime(now), formatTime(now)
		}
	}
	written, err := w.patchGrantStatusAt(ctx, grant, status)
	if err != nil {
		return time.Time{}, err
	}
	if uid, _, _ := unstructured.NestedString(written.Object, "status", "userGroupsUID"); uid != ug.UID {
		return time.Time{}, errGrantSchemaOutdated
	}
	return until, nil
}

// settleUserGroups records ug's generation as applied without a renewal.
func (w *Writer) settleUserGroups(ctx context.Context, grant Grant, ug usergroups.UserGroups) error {
	_, err := w.patchGrantStatusAt(ctx, grant, map[string]any{"userGroupsGeneration": ug.Generation})
	return err
}

// releaseUserGroups drops disabled and the object's uid and generation from
// grant, at its resourceVersion.
func (w *Writer) releaseUserGroups(ctx context.Context, grant Grant) error {
	_, err := w.patchGrantStatusAt(ctx, grant, map[string]any{"disabled": nil, "userGroupsUID": nil, "userGroupsGeneration": nil})
	return err
}

// endUserGroupsLease ends grant's lease (the user may sign in only with an
// object and has no usable one, so no sign-in renews it); without keepGrant
// it drops an object's marks as releaseUserGroups does.
func (w *Writer) endUserGroupsLease(ctx context.Context, grant Grant, keepGrant bool) error {
	status := map[string]any{"renewedAt": nil, "leaseExpiresAt": nil}
	if !keepGrant {
		status["disabled"], status["userGroupsUID"], status["userGroupsGeneration"] = nil, nil, nil
	}
	_, err := w.patchGrantStatusAt(ctx, grant, status)
	return err
}

// patchGrantStatusAt merge-patches grant's status only if the grant is still
// at the resourceVersion read, and returns the object as written; the API
// errors (conflict, not found) are returned as they are.
func (w *Writer) patchGrantStatusAt(ctx context.Context, grant Grant, status map[string]any) (*unstructured.Unstructured, error) {
	patch, err := json.Marshal(map[string]any{
		"metadata": map[string]any{"resourceVersion": grant.ResourceVersion},
		"status":   status,
	})
	if err != nil {
		return nil, err
	}
	return w.grants.Patch(ctx, GrantName(grant.User), types.MergePatchType, patch, metav1.PatchOptions{}, "status")
}

// patchUserGroupsStatus merge-patches an object's status; a nil value removes
// the field.
func (w *Writer) patchUserGroupsStatus(ctx context.Context, name string, status map[string]any) error {
	patch, err := json.Marshal(map[string]any{"status": status})
	if err != nil {
		return err
	}
	_, err = w.userGroups.Patch(ctx, name, types.MergePatchType, patch, metav1.PatchOptions{}, "status")
	return err
}
