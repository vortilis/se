// access_cache_unregistered.go keeps a cluster the registry has no
// registration for out of the access credential cache.
//
// WHY. An entry costs a slot of the bounded cache and a registry watch for as
// long as it lives, and in a full cache a new one evicts another cluster's,
// ending that cluster's sessions on this replica. Any key of the agent shape a
// caller can reach (an admin, a system path, a stale visibility entry) would get
// one; a cluster that does not exist must cost neither.
//
// WHAT.
//   - An entry the registry answers CLUSTER_NOT_REGISTERED for
//     (ErrClusterNotRegistered) leaves the cache at once: its watch stops, its
//     waiters get the error, and the key is remembered for notRegisteredHold,
//     so a repeated probe neither reaches the registry nor takes a slot.
//   - A new key that would evict another cluster's entry (a full cache) is
//     first checked with one registry read: an unregistered key evicts
//     nothing. A registered one — or a read that cannot tell — evicts as
//     before. Concurrent requests for one key share that read, and a full
//     cache with nothing it may evict answers its capacity error without one.
//
// A cluster registered within the hold after such an answer reads as not
// registered until the hold ends — unless an entry of the key gets a credential
// meanwhile (publishSnapshot forgets the answer): keys are generated at
// enrollment, so nothing asks for one before it exists.
package registry

import (
	"context"
	"errors"
	"fmt"
	"time"

	"vortilis.com/vorpilot/internal/enterprise/tunnelwire"
)

// notRegisteredHold is how long a not-registered answer is remembered.
const notRegisteredHold = 30 * time.Second

// errConfirmBeforeEvicting tells Resolve that the new key needs a slot another
// cluster holds: it checks the key is registered (clusterNotRegistered) before
// getOrCreate may evict.
var errConfirmBeforeEvicting = errors.New("confirm the registration before evicting")

// notRegisteredErrorLocked returns the remembered answer for clusterID, nil
// when there is none or it has expired (and is dropped). CALLER HOLDS c.mu.
func (c *AccessCredentialCache) notRegisteredErrorLocked(clusterID string, now time.Time) error {
	until, ok := c.notRegistered[clusterID]
	if !ok {
		return nil
	}
	if !now.Before(until) {
		delete(c.notRegistered, clusterID)
		return nil
	}
	return fmt.Errorf("resolve access credential for %q: %w", clusterID,
		errors.Join(ErrAccessCredentialUnavailable, ErrClusterNotRegistered))
}

// rememberNotRegisteredLocked remembers clusterID for notRegisteredHold. The
// memory is bounded by the cache capacity: expired keys go first, then the one
// that expires soonest. CALLER HOLDS c.mu.
func (c *AccessCredentialCache) rememberNotRegisteredLocked(clusterID string, now time.Time) {
	if c.notRegistered == nil {
		c.notRegistered = make(map[string]time.Time)
	}
	if _, known := c.notRegistered[clusterID]; !known && len(c.notRegistered) >= c.capacity {
		soonest := ""
		for key, until := range c.notRegistered {
			if !now.Before(until) {
				delete(c.notRegistered, key)
				continue
			}
			if soonest == "" || until.Before(c.notRegistered[soonest]) {
				soonest = key
			}
		}
		if len(c.notRegistered) >= c.capacity && soonest != "" {
			delete(c.notRegistered, soonest)
		}
	}
	c.notRegistered[clusterID] = now.Add(notRegisteredHold)
}

// entryFor is getOrCreate for Resolve: a new key that needs a slot another
// cluster holds takes it only once the registry confirms the key
// (clusterNotRegistered); an unregistered one gets the remembered answer. The
// invalidations of an eviction are dispatched here.
func (c *AccessCredentialCache) entryFor(ctx context.Context, clusterID string, evict bool) (*accessCredentialCacheEntry, bool, error) {
	for {
		entry, evicted, start, err := c.getOrCreate(clusterID, evict, false)
		if errors.Is(err, errConfirmBeforeEvicting) {
			if c.clusterNotRegistered(ctx, clusterID) {
				continue // answered from the remembered key
			}
			if ctxErr := ctx.Err(); ctxErr != nil {
				return nil, false, ctxErr // a caller gone evicts nobody
			}
			entry, evicted, start, err = c.getOrCreate(clusterID, evict, true)
		}
		c.dispatchInvalidations(evicted)
		return entry, start, err
	}
}

// registrationConfirm is one registry read in flight for a key; notRegistered
// is written once, before done closes, and read only after it.
type registrationConfirm struct {
	done          chan struct{}
	notRegistered bool
}

// clusterNotRegistered asks the registry whether clusterID is registered and
// reports true only for its CLUSTER_NOT_REGISTERED answer, which it remembers.
// Any other answer — a credential, an error — is false: the caller proceeds as
// before. Concurrent calls for one key share one read (the first caller's ctx
// bounds it); a caller that gives up waiting gets false.
func (c *AccessCredentialCache) clusterNotRegistered(ctx context.Context, clusterID string) bool {
	c.mu.Lock()
	if call := c.confirming[clusterID]; call != nil {
		c.mu.Unlock()
		select {
		case <-call.done:
			return call.notRegistered
		case <-ctx.Done():
			return false
		}
	}
	call := &registrationConfirm{done: make(chan struct{})}
	if c.confirming == nil {
		c.confirming = make(map[string]*registrationConfirm)
	}
	c.confirming[clusterID] = call
	c.mu.Unlock()

	_, err := c.source.GetAccessCredential(ctx, clusterID)
	call.notRegistered = tunnelwire.ReasonOf(err) == tunnelwire.ReasonClusterNotRegistered
	c.mu.Lock()
	delete(c.confirming, clusterID)
	if call.notRegistered {
		c.rememberNotRegisteredLocked(clusterID, time.Now())
	}
	c.mu.Unlock()
	close(call.done)
	return call.notRegistered
}

// retireNotRegisteredLocked takes entry out of the cache for good on a
// not-registered answer and remembers its key. CALLER HOLDS c.mu and has
// checked that entry is the current one; the returned invalidations (only for
// an entry that had a credential: a registration deleted since) are dispatched
// after unlocking.
func (c *AccessCredentialCache) retireNotRegisteredLocked(entry *accessCredentialCacheEntry, err error) []AccessCredentialInvalidation {
	delete(c.entries, entry.clusterID)
	c.rememberNotRegisteredLocked(entry.clusterID, time.Now())
	return c.retireEntryLocked(entry, errors.Join(ErrAccessCredentialUnavailable, err), "not-registered")
}
