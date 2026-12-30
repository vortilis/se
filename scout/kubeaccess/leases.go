// leases.go is what the hub's leader decides about kubectl leases besides the
// requests of users and administrators:
//
//   - LeaseRules: whether a lease may be written at all — a lease is access, so
//     none is given while more people would hold seats than are allowed, nor to
//     someone an administrator blocked or whose seat was freed — and the longest
//     lease of a hub without a license. The writer asks before every lease it
//     writes, whoever wants it;
//   - LeaseKeeper, once a minute: a lease longer than a hub without a license
//     gives is shortened to that length from now (open streams go on, their
//     deadline moves), and the trusted lease: for a user whose
//     lease renewal is "kubectl-use" (the policy's default or the user's own
//     entry), kubectl used lately renews the live lease with the groups it has
//     once less than half of it is left, so someone who works only in kubectl or
//     the desktop app is not refused every lease. The groups are read from the
//     identity provider only at a sign-in, which is the trust the admin opts
//     into; an ended or reset lease is never brought back by kubectl;
//   - SeatUse: whose kubectl holds a seat now, for the hub's ledger of seats.
//
// A new leader knows no one's web session until the browsers ask (once a minute),
// so for leaderSettle it would find seats free that are not. Until then nothing
// is renewed on kubectl's use nor for a UserGroups object, and a lease over the
// cap is not cut: its license may not have been read yet.
//
// The leader does it, not the kube-proxy that sees the requests: only the leader
// knows the seats. Every write carries the resourceVersion of the grant it was
// decided on: a reset or a sign-in in between makes it a conflict, and it is
// dropped instead of undoing them.
package kubeaccess

import (
	"context"
	"sync"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/tools/cache"

	"vortilis.com/vorpilot/internal/enterprise/visibility"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

const (
	leaseKeeperInterval = time.Minute
	leaseWriteTimeout   = 5 * time.Second
	// leaderSettle is how long a new leader waits for the browsers' sessions: two
	// of their polls.
	leaderSettle = 2 * time.Minute
	// seatUseFresh is how long an answer of SeatUse is given again: every seat
	// decision asks, and the uses in the cache are minutes old anyway.
	seatUseFresh = time.Second
)

// LeaseRules are the hub's rules over the policy's. The zero value adds none.
type LeaseRules struct {
	// MayRenew returns why no lease of user may be written now, nil when one may.
	MayRenew func(user string) error
	// CapHours is the longest lease the hub gives now, 0 = the policy's.
	CapHours func() int
}

func (r LeaseRules) mayRenew(user string) error {
	if r.MayRenew == nil {
		return nil
	}
	return r.MayRenew(user)
}

// Cap is CapHours, 0 without one.
func (r LeaseRules) Cap() int {
	if r.CapHours == nil {
		return 0
	}
	return r.CapHours()
}

// Settings is the policy a new lease is written under: its lease no longer than
// the cap. Never store it, and never refuse kubectl by it: a lease already given
// ends when its grant says. Whether one is due for renewal is asked of it
// (RenewalDue): the renewal is what it sets the length of.
func (r LeaseRules) Settings(policy visibility.KubectlSettings) visibility.KubectlSettings {
	if limit := r.Cap(); limit > 0 && policy.LeaseHours > limit {
		policy.LeaseHours = limit
	}
	return policy
}

// LeaseKeeper keeps the leases by the rules on the leader; Run it with
// RunWhenLeader.
type LeaseKeeper struct {
	store  *Store
	writer *Writer
	policy PolicySource
	// useWindow is how old a token's last use may be to renew the lease: the
	// writes of it lag kubectl.
	useWindow time.Duration
	log       *logpkg.Logger
	now       func() time.Time
}

// NewLeaseKeeper builds the keeper over the hub's cache and writer, whose rules
// it follows.
func NewLeaseKeeper(store *Store, writer *Writer, policy PolicySource, useWindow time.Duration, log *logpkg.Logger) *LeaseKeeper {
	return &LeaseKeeper{store: store, writer: writer, policy: policy, useWindow: useWindow, log: log, now: time.Now}
}

// Run works until ctx ends, from leaderSettle on.
func (k *LeaseKeeper) Run(ctx context.Context) {
	if !cache.WaitForCacheSync(ctx.Done(), k.store.HasSynced) {
		return
	}
	select {
	case <-ctx.Done():
		return
	case <-time.After(leaderSettle):
	}
	ticker := time.NewTicker(leaseKeeperInterval)
	defer ticker.Stop()
	for {
		k.pass(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (k *LeaseKeeper) pass(ctx context.Context) {
	// Asked first, policy or not: the cap counts its delay from these questions.
	limit := time.Duration(k.writer.opts.Rules.Cap()) * time.Hour
	policy, err := k.policy.Snapshot().Kubectl()
	if err != nil {
		return
	}
	now := k.now().UTC()
	granted := k.writer.opts.Rules.Settings(policy).Lease()
	for _, grant := range k.store.AllGrants() {
		if ctx.Err() != nil {
			return
		}
		end, live := leaseEnd(&grant, policy)
		if !live || !now.Before(end) {
			continue
		}
		if limit > 0 && end.Sub(now) > limit {
			k.write(ctx, grant, map[string]any{"leaseExpiresAt": formatTime(now.Add(limit))},
				now.Add(limit), "shortened the lease of %s to %s: the hub has no license in force")
			continue
		}
		if !policy.RenewsOnKubectlUse(grant.User) || end.Sub(now) >= granted/2 ||
			now.Sub(k.store.UserLastUsed(grant.User)) > k.useWindow || k.writer.opts.Rules.mayRenew(grant.User) != nil {
			continue
		}
		k.write(ctx, grant, map[string]any{"renewedAt": formatTime(now), "leaseExpiresAt": formatTime(now.Add(granted))},
			now.Add(granted), "renewed the lease of %s until %s on kubectl use")
	}
}

// write patches grant's lease and logs format with the user and the new end.
func (k *LeaseKeeper) write(ctx context.Context, grant Grant, status map[string]any, end time.Time, format string) {
	callCtx, cancel := context.WithTimeout(ctx, leaseWriteTimeout)
	defer cancel()
	_, err := k.writer.patchGrantStatusAt(callCtx, grant, status)
	switch {
	case err == nil:
		k.writer.logInfo("kubectl access: "+format, grant.User, end.Format(time.RFC3339))
	case apierrors.IsConflict(err), apierrors.IsNotFound(err), ctx.Err() != nil:
		// The grant changed or went away since it was read: the next pass decides.
	default:
		if k.log != nil {
			k.log.TypedWarnf(logpkg.LogTypeAuth, "kubectl access: writing the lease of %s failed: %v", grant.User, err)
		}
	}
}

// SeatUse returns the people whose kubectl holds a seat at a given time, with
// its last use: a live lease and a token used, or a stream of it seen open,
// within window. It reads the cache only, once per seatUseFresh; the caller must
// not change the answer.
func (s *Store) SeatUse(policy PolicySource, window time.Duration) func(now time.Time) map[string]time.Time {
	var (
		mu   sync.Mutex
		at   time.Time
		last map[string]time.Time
	)
	return func(now time.Time) map[string]time.Time {
		mu.Lock()
		defer mu.Unlock()
		if age := now.Sub(at); at.IsZero() || age < 0 || age >= seatUseFresh {
			last, at = s.seatUse(policy, window, now), now
		}
		return last
	}
}

func (s *Store) seatUse(policy PolicySource, window time.Duration, now time.Time) map[string]time.Time {
	settings, err := policy.Snapshot().Kubectl()
	if err != nil {
		return nil // no policy yet: the kube-proxy admits nobody either
	}
	used := map[string]time.Time{}
	for _, obj := range s.tokenInformer.GetIndexer().List() {
		// The times first: most tokens are idle, and converting each on every
		// decision would cost more than the decision.
		object := obj.(*unstructured.Unstructured)
		at := latestUse(object)
		if at.IsZero() || now.Sub(at) > window {
			continue
		}
		if token, err := tokenFromObject(object); err == nil && at.After(used[token.User]) {
			used[token.User] = at
		}
	}
	for user := range used {
		grant := s.cachedGrant(user)
		if end, live := leaseEnd(grant, settings); !live || !now.Before(end) || grant.Disabled {
			delete(used, user)
		}
	}
	return used
}

// latestUse is the last request made with a token or the last time one of its
// streams was seen open.
func latestUse(token *unstructured.Unstructured) time.Time {
	used, _ := nestedTime(token, "status", "lastUsedAt")
	stream, _ := nestedTime(token, "status", "streamSeenAt")
	if stream.After(used) {
		return stream
	}
	return used
}
