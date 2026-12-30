// access_cache_routine.go keeps the routine predecessors of a cluster's current
// credential. A routine renewal changes the access token, its
// revision and expiry only — registration, identity, lifecycle, route, trust and
// audience stay equal (isRoutineAccessRenewal) — so a client built for a
// predecessor has the transport of the current credential. Such a client is let
// through with the CURRENT token: no request ever carries a replaced token, and
// nothing has to be rebuilt for a renewal. Any other transition clears the
// chain, so revocation, expiry, a 401, eviction and an identity, route or trust
// change still refuse every old client at once.
package registry

import "time"

// defaultRoutineChainLimit is a memory guard, not a policy: predecessors leave
// the chain when their own token expires, so the chain holds about one token
// lifetime of rotations. 4096 covers a day of rotations every minute.
const defaultRoutineChainLimit = 4096

// routineKey is one exact local authorization of a predecessor.
type routineKey struct {
	version    AccessCredentialVersion
	generation uint64
}

// AccessGrant is a request admitted against a cluster's current credential:
// Token, Version and Generation are always the current snapshot's, whichever
// version the caller's client was built for. Finish ends the request lease.
type AccessGrant struct {
	Finish     func()
	Token      string
	Version    AccessCredentialVersion
	Generation uint64
}

// admitsLocked reports whether a client built for (version, generation) may
// use the entry's current snapshot: the exact current version, or a routine
// predecessor whose own token has not expired. Requires c.mu; O(1).
func (e *accessCredentialCacheEntry) admitsLocked(version AccessCredentialVersion, generation uint64, now time.Time) bool {
	if e.snapshot == nil {
		return false
	}
	if e.snapshot.Version() == version && e.snapshot.AuthorizationGeneration == generation {
		return true
	}
	expiresAt, ok := e.routine[routineKey{version: version, generation: generation}]
	return ok && now.Before(expiresAt)
}

// recordRoutineLocked adds the replaced snapshot to the chain on a routine
// renewal, or clears the chain on any other replacement. Expired predecessors
// are swept here, and the oldest go once the limit is reached. Requires c.mu.
func (e *accessCredentialCacheEntry) recordRoutineLocked(previous, current CachedAccessCredential, limit int, now time.Time) {
	if previous.Credential == nil || !isRoutineAccessRenewal(previous, current) {
		e.routine = nil
		return
	}
	if e.routine == nil {
		e.routine = make(map[routineKey]time.Time)
	}
	for key, expiresAt := range e.routine {
		if !now.Before(expiresAt) {
			delete(e.routine, key)
		}
	}
	e.routine[routineKey{version: previous.Version(), generation: previous.AuthorizationGeneration}] = previous.Credential.GetExpiresAt().AsTime()
	for len(e.routine) > limit {
		e.dropOldestRoutineLocked()
	}
}

// dropOldestRoutineLocked removes the predecessor that expires first — the
// oldest, as each renewal expires later than the one it replaced.
func (e *accessCredentialCacheEntry) dropOldestRoutineLocked() {
	var oldest routineKey
	var oldestAt time.Time
	first := true
	for key, expiresAt := range e.routine {
		if first || expiresAt.Before(oldestAt) {
			oldest, oldestAt, first = key, expiresAt, false
		}
	}
	delete(e.routine, oldest)
}

// AuthorizeTunnel is the token-free admission of a tunnel dial: the current
// (version, generation) when the caller's client was built for the current
// version or a routine predecessor, else ErrAccessCredentialUnavailable.
//
// A pure read under c.mu: it creates no entry, evicts nothing, never expires a
// snapshot (a snapshot past its deadline whose timer has not fired yet is
// refused, not expired) and sends nothing. The tunnel dialer calls it while
// holding its own lock, and any send would reach that lock again through
// Invalidate. It takes no request lease, so a cluster with only idle tunnels
// stays evictable.
func (c *AccessCredentialCache) AuthorizeTunnel(clusterID string, version AccessCredentialVersion, generation uint64) (AccessCredentialVersion, uint64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return AccessCredentialVersion{}, 0, ErrAccessCredentialCacheClosed
	}
	entry := c.entries[clusterID]
	now := time.Now()
	if entry == nil || !entry.admitsLocked(version, generation, now) || !now.Before(entry.snapshot.Credential.GetExpiresAt().AsTime()) {
		return AccessCredentialVersion{}, 0, ErrAccessCredentialUnavailable
	}
	return entry.snapshot.Version(), entry.snapshot.AuthorizationGeneration, nil
}
