// access_cache.go maintains a bounded replica-local view of private rotating
// Kubernetes access credentials using one serial resumable watch per cluster.
// A watch that breaks on its transport may keep the last snapshot for a short
// grace while it resumes; every other failure fails closed at once.
// An expired credential stays "expired" however it is read again — by its
// own timer, a resumed watch or a fresh entry.
package registry

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"vortilis.com/vorpilot/internal/clusteraccess"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
	"vortilis.com/vorpilot/internal/enterprise/tunnelwire"
)

// The sentinels the core acts on carry a clusteraccess category, so
// the core's watchers and k8sstatus need not import this package.
var (
	// ErrAccessCredentialUnavailable means no current authoritative credential
	// can be used by a Kubernetes client on this replica.
	ErrAccessCredentialUnavailable = clusteraccess.Mark(clusteraccess.ErrUnavailable, "remote access credential is unavailable")
	// ErrAccessCredentialExpired is the expiry case of ErrAccessCredentialUnavailable
	// (always joined with it): unlike a transient registry failure, it ends only
	// with a renewal or a recovery, so health treats it as terminal.
	ErrAccessCredentialExpired = errors.New("credential is expired")
	// ErrAccessCredentialRejected is the case of ErrAccessCredentialUnavailable
	// (always joined with it) where the registry still serves the exact version
	// the Kubernetes API answered with 401: health reports it as the API
	// rejecting the credential, not as a registry outage.
	ErrAccessCredentialRejected = errors.New("credential version was rejected by the Kubernetes API")
	// ErrAccessCredentialDeleted is terminal for one durable registration
	// incarnation and prevents an old watch from following a replacement.
	ErrAccessCredentialDeleted = clusteraccess.Mark(clusteraccess.ErrRevoked, "remote access credential registration was deleted")
	// ErrAccessCredentialCacheClosed rejects new work after application shutdown.
	ErrAccessCredentialCacheClosed = errors.New("remote access credential cache is closed")
	// ErrAccessCredentialCacheCapacity rejects a new cluster when every cache slot
	// is pinned by a 401 rejection or an in-flight request, or is taken and the
	// caller may not evict (WithoutCapacityEviction).
	ErrAccessCredentialCacheCapacity = clusteraccess.Mark(clusteraccess.ErrExhausted, "remote access credential cache has no evictable entries")
)

type noCapacityEvictionKey struct{}

// WithoutCapacityEviction marks ctx so that Resolve never evicts another
// cluster's entry to make room: with every slot taken it fails with
// ErrAccessCredentialCacheCapacity. The leader's health monitor resolves this
// way: checking every agent would otherwise evict the least recently
// used one — ending its sessions and setting off its own check, which evicts
// the next — a cascade once agents outnumber the cache. User traffic keeps
// the right to evict.
func WithoutCapacityEviction(ctx context.Context) context.Context {
	return context.WithValue(ctx, noCapacityEvictionKey{}, struct{}{})
}

// AccessCredentialVersion is the non-secret authoritative transport-cache key.
type AccessCredentialVersion struct {
	RegistrationUID     string
	AccessRevision      uint64
	IdentityRevision    uint64
	LifecycleGeneration uint64
}

// CachedAccessCredential is an immutable caller-owned credential snapshot.
type CachedAccessCredential struct {
	RegistrationUID         string
	ResourceVersion         string
	AuthorizationGeneration uint64
	Credential              *controlv1.AgentAccessCredential
}

// Version returns the exact non-secret revision tuple for invalidation.
func (c CachedAccessCredential) Version() AccessCredentialVersion {
	if c.Credential == nil {
		return AccessCredentialVersion{RegistrationUID: c.RegistrationUID}
	}
	return AccessCredentialVersion{
		RegistrationUID:     c.RegistrationUID,
		AccessRevision:      c.Credential.GetAccessRevision(),
		IdentityRevision:    c.Credential.GetIdentityRevision(),
		LifecycleGeneration: c.Credential.GetLifecycleGeneration(),
	}
}

// AccessCredentialInvalidation never contains credential payload. Consumers use
// Previous and AuthorizationGeneration to close only resources built from the
// invalidated local authorization, including after its snapshot was cleared.
type AccessCredentialInvalidation struct {
	ClusterID               string
	Previous                AccessCredentialVersion
	AuthorizationGeneration uint64
	Reason                  string
	OccurredAt              time.Time
	// RoutineRenewal is true only when the new current credential differs in
	// access token, revision, and expiry, with the registration, identity,
	// lifecycle, route, trust, and audience unchanged. Existing streams may
	// finish, and clients built for Previous keep working: the cache admits
	// them with the new token (access_cache_routine.go).
	RoutineRenewal bool
}

// AccessCredentialInvalidationFunc runs outside the cache lock.
type AccessCredentialInvalidationFunc func(AccessCredentialInvalidation)

type accessCredentialCacheEntry struct {
	clusterID                   string
	ctx                         context.Context
	cancel                      context.CancelFunc
	lastUsed                    uint64
	ready                       bool
	terminal                    bool
	err                         error
	snapshot                    *CachedAccessCredential
	lastVersion                 AccessCredentialVersion
	lastAuthorizationGeneration uint64
	rejectedVersion             AccessCredentialVersion
	resumeRegistrationUID       string
	resumeResourceVersion       string
	activeRequests              uint64
	changed                     chan struct{}
	expiry                      *time.Timer
	// routine holds the routine predecessors of snapshot with the expiry of
	// their own tokens (access_cache_routine.go). Invariant: non-empty only
	// while snapshot != nil — every path that clears or replaces the snapshot
	// other than a routine renewal clears it.
	routine map[routineKey]time.Time
}

// AccessCredentialCache bounds watch goroutines and secret-bearing snapshots by
// capacity. Resolve returns deep copies; callers never observe cache-owned data.
type AccessCredentialCache struct {
	source     AccessCredentialSource
	capacity   int
	retryDelay time.Duration
	// maxRetryDelay is the ceiling of the growing pause between watch attempts
	// (access_cache_backoff.go); at most retryDelay keeps the pause fixed.
	maxRetryDelay time.Duration
	// waitRetry replaces the pause in tests; nil in production.
	waitRetry    func(context.Context, time.Duration) bool
	watchGrace   time.Duration
	routineLimit int
	onInvalidate AccessCredentialInvalidationFunc
	onAvailable  func(string)

	ctx    context.Context
	cancel context.CancelFunc

	mu      sync.Mutex
	entries map[string]*accessCredentialCacheEntry
	// notRegistered remembers, until when, a key the registry answered
	// CLUSTER_NOT_REGISTERED for (access_cache_unregistered.go).
	notRegistered map[string]time.Time
	// confirming is the registry read in flight per key before an eviction
	// (access_cache_unregistered.go); an entry lives only while its read runs.
	confirming map[string]*registrationConfirm
	clock      uint64
	closed     bool
	wg         sync.WaitGroup
}

// AccessCredentialCacheOption tunes a cache at construction.
type AccessCredentialCacheOption func(*AccessCredentialCache) error

// WithAccessWatchGrace keeps the last usable snapshot while a watch that broke
// on its transport — its gateway replica went away, the network dropped —
// resumes, for at most grace from the break and never past the snapshot's
// expiry. A resumed watch answers first with the current snapshot (the
// registry resyncs on resume), so a revocation still lands as soon as the
// watch is back; the gateways drop a revoked agent's tunnels on their own
// anyway. Zero keeps the fail-closed behavior: every break publishes the
// credential unavailable at once.
func WithAccessWatchGrace(grace time.Duration) AccessCredentialCacheOption {
	return func(c *AccessCredentialCache) error {
		if grace < 0 {
			return fmt.Errorf("access credential watch grace must not be negative")
		}
		c.watchGrace = grace
		return nil
	}
}

// NewAccessCredentialCache creates a lazy cache. No watch starts until Resolve.
func NewAccessCredentialCache(parent context.Context, source AccessCredentialSource, capacity int, retryDelay time.Duration, onInvalidate AccessCredentialInvalidationFunc, options ...AccessCredentialCacheOption) (*AccessCredentialCache, error) {
	if source == nil {
		return nil, fmt.Errorf("access credential source is required")
	}
	if capacity <= 0 {
		return nil, fmt.Errorf("access credential cache capacity must be positive")
	}
	if retryDelay <= 0 {
		return nil, fmt.Errorf("access credential watch retry delay must be positive")
	}
	if parent == nil {
		parent = context.Background()
	}
	cache := &AccessCredentialCache{
		source: source, capacity: capacity, retryDelay: retryDelay, onInvalidate: onInvalidate,
		routineLimit: defaultRoutineChainLimit,
		entries:      make(map[string]*accessCredentialCacheEntry),
	}
	for _, option := range options {
		if err := option(cache); err != nil {
			return nil, err
		}
	}
	cache.ctx, cache.cancel = context.WithCancel(parent)
	return cache, nil
}

// SetInvalidationHandler replaces the handler before the cache begins serving
// requests. It is also synchronized for tests and controlled runtime rewiring.
func (c *AccessCredentialCache) SetInvalidationHandler(handler AccessCredentialInvalidationFunc) {
	c.mu.Lock()
	c.onInvalidate = handler
	c.mu.Unlock()
}

// SetAvailabilityHandler registers the separate signal for a snapshot that
// becomes usable after an unavailable interval (including initial creation).
// It carries no credential material and does not invalidate an old version.
func (c *AccessCredentialCache) SetAvailabilityHandler(handler func(string)) {
	c.mu.Lock()
	c.onAvailable = handler
	c.mu.Unlock()
}

// HasCurrent is a non-blocking lifecycle check. It neither creates an entry
// nor waits for a watch, so a revoked credential cannot stall reconciliation.
func (c *AccessCredentialCache) HasCurrent(clusterID string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return false
	}
	entry := c.entries[clusterID]
	return entry != nil && entry.snapshot != nil
}

// BeginRequest admits one request of a client built for (version, generation)
// and prevents capacity eviction until Finish, so a late 401 can still pin the
// rejected exact version. A client of the current version or of a routine
// predecessor (access_cache_routine.go) is admitted with the current token,
// version and generation; any other version is refused.
func (c *AccessCredentialCache) BeginRequest(clusterID string, version AccessCredentialVersion, generation uint64) (AccessGrant, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return AccessGrant{}, ErrAccessCredentialCacheClosed
	}
	entry := c.entries[clusterID]
	if entry == nil || !entry.admitsLocked(version, generation, time.Now()) {
		c.mu.Unlock()
		return AccessGrant{}, ErrAccessCredentialUnavailable
	}
	entry.activeRequests++
	grant := AccessGrant{
		Token:      entry.snapshot.Credential.GetBearerToken(),
		Version:    entry.snapshot.Version(),
		Generation: entry.snapshot.AuthorizationGeneration,
	}
	c.mu.Unlock()
	var once sync.Once
	grant.Finish = func() {
		once.Do(func() {
			c.mu.Lock()
			entry.activeRequests--
			c.mu.Unlock()
		})
	}
	return grant, nil
}

// Resolve returns the current usable credential or a fail-closed error. The
// first caller starts the sole watch for clusterID; concurrent callers share it.
func (c *AccessCredentialCache) Resolve(ctx context.Context, clusterID string) (CachedAccessCredential, error) {
	if clusterID == "" {
		return CachedAccessCredential{}, fmt.Errorf("cluster ID is required")
	}
	evict := ctx.Value(noCapacityEvictionKey{}) == nil
	for {
		entry, start, err := c.entryFor(ctx, clusterID, evict)
		if err != nil {
			return CachedAccessCredential{}, err
		}
		if start {
			go c.watch(entry)
		}

		c.mu.Lock()
		if current, ok := c.entries[clusterID]; !ok || current != entry {
			c.mu.Unlock()
			continue
		}
		if entry.ready {
			snapshot := cloneCachedAccessCredential(entry.snapshot)
			entryErr := entry.err
			c.mu.Unlock()
			if entryErr != nil {
				return CachedAccessCredential{}, fmt.Errorf("resolve access credential for %q: %w", clusterID, entryErr)
			}
			return snapshot, nil
		}
		changed := entry.changed
		c.mu.Unlock()

		select {
		case <-ctx.Done():
			return CachedAccessCredential{}, ctx.Err()
		case <-c.ctx.Done():
			return CachedAccessCredential{}, ErrAccessCredentialCacheClosed
		case <-changed:
		}
	}
}

// getOrCreate returns clusterID's entry, creating it — and starting its watch —
// when absent. A key remembered as not registered gets that answer and no
// entry. A new key that would evict another cluster's entry gets
// errConfirmBeforeEvicting unless the caller has confirmed its registration.
func (c *AccessCredentialCache) getOrCreate(clusterID string, evict, confirmed bool) (*accessCredentialCacheEntry, []AccessCredentialInvalidation, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, nil, false, ErrAccessCredentialCacheClosed
	}
	c.clock++
	if entry := c.entries[clusterID]; entry != nil {
		entry.lastUsed = c.clock
		return entry, nil, false, nil
	}
	if err := c.notRegisteredErrorLocked(clusterID, time.Now()); err != nil {
		return nil, nil, false, err
	}
	if !evict && len(c.entries) >= c.capacity {
		return nil, nil, false, ErrAccessCredentialCacheCapacity
	}
	if !confirmed && len(c.entries) >= c.capacity {
		if c.capacityVictimLocked() == nil {
			// Nothing could be evicted anyway: no registry read for an answer
			// that cannot change the outcome.
			return nil, nil, false, ErrAccessCredentialCacheCapacity
		}
		return nil, nil, false, errConfirmBeforeEvicting
	}

	invalidations, err := c.evictForCapacityLocked()
	if err != nil {
		return nil, nil, false, err
	}
	entryCtx, cancel := context.WithCancel(c.ctx)
	entry := &accessCredentialCacheEntry{
		clusterID: clusterID, ctx: entryCtx, cancel: cancel,
		lastUsed: c.clock, changed: make(chan struct{}),
	}
	c.entries[clusterID] = entry
	c.wg.Add(1)
	return entry, invalidations, true, nil
}

func (c *AccessCredentialCache) evictForCapacityLocked() ([]AccessCredentialInvalidation, error) {
	if len(c.entries) < c.capacity {
		return nil, nil
	}
	victim := c.capacityVictimLocked()
	if victim == nil {
		return nil, ErrAccessCredentialCacheCapacity
	}
	delete(c.entries, victim.clusterID)
	return c.retireEntryLocked(victim, ErrAccessCredentialUnavailable, "capacity-evicted"), nil
}

// capacityVictimLocked is the least recently used entry a new key may evict,
// nil when none may go. CALLER HOLDS c.mu.
func (c *AccessCredentialCache) capacityVictimLocked() *accessCredentialCacheEntry {
	var victim *accessCredentialCacheEntry
	for _, candidate := range c.entries {
		// Eviction must not outrun an in-flight 401 or forget an existing poison.
		if candidate.activeRequests != 0 || candidate.rejectedVersion != (AccessCredentialVersion{}) && !candidate.terminal {
			continue
		}
		if victim == nil || candidate.lastUsed < victim.lastUsed {
			victim = candidate
		}
	}
	return victim
}

// Refresh invalidates exactly the credential rejected by the Kubernetes API.
// It does not replay the failed request. Only the first matching caller replaces
// the entry; concurrent 401 observers coalesce on the new pending watch.
func (c *AccessCredentialCache) Refresh(clusterID string, expected AccessCredentialVersion) bool {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return false
	}
	entry := c.entries[clusterID]
	if entry == nil {
		c.mu.Unlock()
		return false
	}
	if entry.snapshot == nil {
		// A watch may fail before an in-flight HTTP 401 arrives. The request
		// lease keeps this entry resident, so poison its last exact version.
		if entry.terminal || entry.activeRequests == 0 || entry.lastVersion != expected || entry.rejectedVersion == expected {
			c.mu.Unlock()
			return false
		}
		entry.rejectedVersion = expected
		invalidations := entryInvalidations(entry, CachedAccessCredential{}, "api-unauthorized", true)
		c.mu.Unlock()
		c.dispatchInvalidations(invalidations)
		return true
	}
	if entry.snapshot.Version() != expected {
		c.mu.Unlock()
		return false
	}
	c.clock++
	entryCtx, cancel := context.WithCancel(c.ctx)
	replacement := &accessCredentialCacheEntry{
		clusterID: clusterID, ctx: entryCtx, cancel: cancel,
		lastUsed: c.clock, changed: make(chan struct{}),
		lastVersion: entry.lastVersion, lastAuthorizationGeneration: entry.lastAuthorizationGeneration,
		rejectedVersion: expected, resumeRegistrationUID: entry.snapshot.RegistrationUID,
		resumeResourceVersion: entry.snapshot.ResourceVersion,
	}
	c.entries[clusterID] = replacement
	invalidations := c.retireEntryLocked(entry, ErrAccessCredentialUnavailable, "api-unauthorized")
	c.wg.Add(1)
	c.mu.Unlock()
	c.dispatchInvalidations(invalidations)
	go c.watch(replacement)
	return true
}

func (c *AccessCredentialCache) watch(entry *accessCredentialCacheEntry) {
	defer c.wg.Done()
	request := &controlv1.WatchAccessCredentialRequest{
		ClusterId: entry.clusterID, AfterRegistrationUid: entry.resumeRegistrationUID,
		AfterResourceVersion: entry.resumeResourceVersion,
	}
	// outage is when the current run of failed attempts began; zero while the
	// watch answers. The registry answers a resumed watch first with the current
	// snapshot, so the first response ends the outage.
	var outage time.Time
	backoff := c.newAccessWatchBackoff()
	for entry.ctx.Err() == nil {
		c.validateInitialAccessCredential(entry, request)
		stream, err := c.source.WatchAccessCredential(entry.ctx, request)
		if err != nil {
			if !c.retryAccessCredentialWatch(entry, request, &outage, &backoff, err, registryReadError("open access credential watch", err)) {
				return
			}
			continue
		}

		opened := time.Now()
		terminal, recvErr := c.consume(entry, request, stream, &outage)
		if terminal || entry.ctx.Err() != nil {
			return
		}
		if backoff.livedLong(opened) {
			backoff.reset()
		}
		if !c.retryAccessCredentialWatch(entry, request, &outage, &backoff, recvErr, normalizeAccessCredentialWatchError(recvErr)) {
			return
		}
	}
}

func (c *AccessCredentialCache) validateInitialAccessCredential(entry *accessCredentialCacheEntry, request *controlv1.WatchAccessCredentialRequest) {
	if request.GetAfterResourceVersion() != "" {
		return
	}
	response, err := c.source.GetAccessCredential(entry.ctx, entry.clusterID)
	if err != nil {
		c.publishUnavailable(entry, registryReadError("initial access credential read", err), "snapshot-unavailable")
		return
	}
	if err := validateAccessCredential(response.GetCredential(), entry.clusterID, time.Now()); err != nil {
		c.publishUnavailable(entry, err, "snapshot-invalid")
	}
}

// retryAccessCredentialWatch reports a failed attempt and waits before the
// next one. cause is the raw failure, err what callers of Resolve see. Within
// the grace of a transport break nothing is published and the last snapshot
// stays usable (WithAccessWatchGrace). The pause grows over a run of failures
// and starts over when the watch answered since the previous one (outage
// zero); what callers see stays the same for the whole pause.
func (c *AccessCredentialCache) retryAccessCredentialWatch(entry *accessCredentialCacheEntry, request *controlv1.WatchAccessCredentialRequest, outage *time.Time, backoff *accessWatchBackoff, cause, err error) bool {
	now := time.Now()
	if outage.IsZero() {
		*outage = now
		backoff.reset()
	}
	if !c.withinWatchGrace(entry, request, *outage, now, cause) {
		c.publishUnavailable(entry, err, "watch-unavailable")
	}
	return c.waitAccessWatchRetry(entry.ctx, backoff)
}

// withinWatchGrace reports whether the entry may keep its snapshot through
// this failure: a grace is configured, the watch had a cursor to resume from,
// the failure is a transport break, the outage is younger than the grace and
// the snapshot has not expired.
func (c *AccessCredentialCache) withinWatchGrace(entry *accessCredentialCacheEntry, request *controlv1.WatchAccessCredentialRequest, outage, now time.Time, cause error) bool {
	if c.watchGrace <= 0 || request.GetAfterResourceVersion() == "" || now.Sub(outage) >= c.watchGrace || !isWatchTransportBreak(cause) {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return entry.snapshot != nil && entry.snapshot.Credential.GetExpiresAt().AsTime().After(now)
}

// isWatchTransportBreak tells a watch that ended on its transport — the
// serving gateway replica went away, the connection broke — from an answer
// the registry gave. Only a break may keep the last snapshot through the grace.
func isWatchTransportBreak(err error) bool {
	if err == nil || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	switch status.Code(err) {
	case codes.Unavailable, codes.Canceled, codes.Aborted:
		return true
	default:
		return false
	}
}

func normalizeAccessCredentialWatchError(err error) error {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, io.EOF) {
		return ErrAccessCredentialUnavailable
	}
	return registryReadError("receive access credential watch", err)
}

// registryCallError keeps the text of a failed registry call but not its gRPC
// status. The code answers Scout's own call to the registry, while the error
// reaches clients as the cause of their cluster request: a wrapped
// Unauthenticated would sign the web user out, because both status.FromError
// and the gRPC server look through %w. publishUnavailable supplies the
// sentinel callers classify on.
func registryCallError(operation string, err error) error {
	return fmt.Errorf("%s: %v", operation, err)
}

// registryReadError is registryCallError that keeps one cause: the registry
// answers an expired credential with ACCESS_CREDENTIAL_EXPIRED, and callers
// must see ErrAccessCredentialExpired (UNHEALTHY at once, until a new one)
// rather than a transient "unavailable" — on every Scout replica, whether or
// not it held the credential before it expired.
func registryReadError(operation string, err error) error {
	switch tunnelwire.ReasonOf(err) {
	case tunnelwire.ReasonAccessCredentialExpired:
		return fmt.Errorf("%s: %w", operation, ErrAccessCredentialExpired)
	case tunnelwire.ReasonClusterNotRegistered:
		return fmt.Errorf("%s: %w", operation, ErrClusterNotRegistered)
	}
	return registryCallError(operation, err)
}

// consume applies the stream's responses until it ends. The first response
// clears outage: the watch is back.
func (c *AccessCredentialCache) consume(entry *accessCredentialCacheEntry, request *controlv1.WatchAccessCredentialRequest, stream AccessCredentialStream, outage *time.Time) (bool, error) {
	for {
		response, err := stream.Recv()
		if err != nil {
			return false, err
		}
		*outage = time.Time{}
		terminal, applyErr := c.applyWatchResponse(entry, request, response)
		if applyErr != nil {
			c.publishUnavailable(entry, applyErr, "watch-event-invalid")
			return false, applyErr
		}
		if terminal {
			return true, nil
		}
	}
}

func (c *AccessCredentialCache) applyWatchResponse(entry *accessCredentialCacheEntry, request *controlv1.WatchAccessCredentialRequest, response *controlv1.WatchAccessCredentialResponse) (bool, error) {
	if response == nil {
		return false, fmt.Errorf("%w: empty watch response", ErrAccessCredentialUnavailable)
	}
	registrationUID := response.GetRegistrationUid()
	resourceVersion := response.GetResourceVersion()
	if registrationUID == "" || resourceVersion == "" {
		return false, fmt.Errorf("%w: watch cursor is incomplete", ErrAccessCredentialUnavailable)
	}
	if request.GetAfterRegistrationUid() != "" && request.GetAfterRegistrationUid() != registrationUID {
		c.publishTerminal(entry, ErrAccessCredentialDeleted, "registration-replaced")
		return true, nil
	}

	switch response.GetType() {
	case controlv1.AccessCredentialChangeType_ACCESS_CREDENTIAL_CHANGE_TYPE_UPSERTED:
		if err := validateAccessCredential(response.GetCredential(), entry.clusterID, time.Now()); err != nil {
			return false, err
		}
		request.AfterRegistrationUid = registrationUID
		request.AfterResourceVersion = resourceVersion
		c.publishSnapshot(entry, CachedAccessCredential{
			RegistrationUID: registrationUID,
			ResourceVersion: resourceVersion,
			Credential:      response.GetCredential(),
		})
		return false, nil
	case controlv1.AccessCredentialChangeType_ACCESS_CREDENTIAL_CHANGE_TYPE_TOMBSTONE:
		request.AfterRegistrationUid = registrationUID
		request.AfterResourceVersion = resourceVersion
		c.publishUnavailable(entry, ErrAccessCredentialRevoked, "credential-tombstone")
		return false, nil
	case controlv1.AccessCredentialChangeType_ACCESS_CREDENTIAL_CHANGE_TYPE_DELETED:
		c.publishTerminal(entry, ErrAccessCredentialDeleted, "registration-deleted")
		return true, nil
	default:
		return false, fmt.Errorf("%w: unsupported watch change type %q", ErrAccessCredentialUnavailable, response.GetType())
	}
}

func validateAccessCredential(credential *controlv1.AgentAccessCredential, clusterID string, now time.Time) error {
	if credential == nil {
		return fmt.Errorf("%w: credential payload is missing", ErrAccessCredentialUnavailable)
	}
	if credential.GetClusterId() != clusterID || credential.GetState() != controlv1.AccessCredentialState_ACCESS_CREDENTIAL_STATE_CURRENT {
		return fmt.Errorf("%w: credential identity or state is invalid", ErrAccessCredentialUnavailable)
	}
	if err := validateAccessCredentialRevisions(credential); err != nil {
		return err
	}
	if err := validateAccessCredentialPayload(credential); err != nil {
		return err
	}
	expiresAt := credential.GetExpiresAt()
	if expiresAt == nil || !expiresAt.IsValid() || !expiresAt.AsTime().After(now) {
		return fmt.Errorf("%w: %w", ErrAccessCredentialUnavailable, ErrAccessCredentialExpired)
	}
	return nil
}

func validateAccessCredentialRevisions(credential *controlv1.AgentAccessCredential) error {
	if credential.GetSchemaVersion() != 1 || credential.GetAccessRevision() == 0 || credential.GetIdentityRevision() == 0 || credential.GetLifecycleGeneration() == 0 {
		return fmt.Errorf("%w: credential revision tuple is incomplete", ErrAccessCredentialUnavailable)
	}
	return nil
}

func validateAccessCredentialPayload(credential *controlv1.AgentAccessCredential) error {
	if credential.GetRouteHost() == "" || credential.GetApiHost() == "" || credential.GetApiPort() == 0 || credential.GetApiPort() > 65535 || credential.GetTlsServerName() == "" || len(credential.GetCaBundlePem()) == 0 || credential.GetBearerToken() == "" || credential.GetAudience() == "" {
		return fmt.Errorf("%w: credential payload is incomplete", ErrAccessCredentialUnavailable)
	}
	return nil
}

func (c *AccessCredentialCache) publishSnapshot(entry *accessCredentialCacheEntry, candidate CachedAccessCredential) {
	candidate.Credential = proto.Clone(candidate.Credential).(*controlv1.AgentAccessCredential)
	c.mu.Lock()
	if c.entries[entry.clusterID] != entry || c.closed {
		c.mu.Unlock()
		return
	}
	// A credential proves the registration: an earlier not-registered answer
	// (the cluster enrolled since) must not outlive this entry.
	delete(c.notRegistered, entry.clusterID)
	previous := cloneCachedAccessCredential(entry.snapshot)
	if candidate.Version() == entry.rejectedVersion {
		entry.snapshot = nil
		entry.routine = nil
		entry.err = fmt.Errorf("%w: %w", ErrAccessCredentialUnavailable, ErrAccessCredentialRejected)
		entry.ready = true
		c.stopExpiryLocked(entry)
		c.notifyLocked(entry)
		c.mu.Unlock()
		return
	}
	entry.rejectedVersion = AccessCredentialVersion{}
	samePayload := previous.Credential != nil && previous.RegistrationUID == candidate.RegistrationUID && sameCachedAccessCredentialPayload(previous.Credential, candidate.Credential)
	if samePayload {
		candidate.AuthorizationGeneration = previous.AuthorizationGeneration
	} else {
		c.clock++
		candidate.AuthorizationGeneration = c.clock
		entry.lastUsed = c.clock
		entry.recordRoutineLocked(previous, candidate, c.routineLimit, time.Now())
	}
	entry.snapshot = &candidate
	entry.lastVersion = candidate.Version()
	entry.lastAuthorizationGeneration = candidate.AuthorizationGeneration
	entry.err = nil
	entry.ready = true
	entry.terminal = false
	c.resetExpiryLocked(entry, candidate)
	c.notifyLocked(entry)
	invalidatedAt := time.Now()
	c.mu.Unlock()
	if !samePayload && previous.Credential != nil {
		c.dispatchInvalidations([]AccessCredentialInvalidation{{
			ClusterID: entry.clusterID, Previous: previous.Version(), AuthorizationGeneration: previous.AuthorizationGeneration, Reason: "credential-updated", OccurredAt: invalidatedAt,
			RoutineRenewal: isRoutineAccessRenewal(previous, candidate),
		}})
	} else if !samePayload {
		c.dispatchAvailability(entry.clusterID)
	}
}

func (c *AccessCredentialCache) publishUnavailable(entry *accessCredentialCacheEntry, err error, reason string) {
	if err == nil {
		err = ErrAccessCredentialUnavailable
	}
	c.mu.Lock()
	if c.entries[entry.clusterID] != entry || c.closed || entry.terminal {
		c.mu.Unlock()
		return
	}
	if errors.Is(err, ErrClusterNotRegistered) {
		// No such cluster: it leaves the cache (access_cache_unregistered.go).
		invalidations := c.retireNotRegisteredLocked(entry, err)
		c.mu.Unlock()
		c.dispatchInvalidations(invalidations)
		return
	}
	previous := cloneCachedAccessCredential(entry.snapshot)
	invalidations := entryInvalidations(entry, previous, reason, reason == "credential-tombstone")
	entry.snapshot = nil
	entry.routine = nil
	entry.err = errors.Join(ErrAccessCredentialUnavailable, err)
	entry.ready = true
	c.stopExpiryLocked(entry)
	c.notifyLocked(entry)
	invalidatedAt := time.Now()
	for i := range invalidations {
		invalidations[i].OccurredAt = invalidatedAt
	}
	c.mu.Unlock()
	c.dispatchInvalidations(invalidations)
}

func (c *AccessCredentialCache) publishTerminal(entry *accessCredentialCacheEntry, err error, reason string) {
	c.mu.Lock()
	if c.entries[entry.clusterID] != entry || c.closed {
		c.mu.Unlock()
		return
	}
	previous := cloneCachedAccessCredential(entry.snapshot)
	invalidations := entryInvalidations(entry, previous, reason, true)
	entry.rejectedVersion = AccessCredentialVersion{}
	entry.snapshot = nil
	entry.routine = nil
	entry.err = err
	entry.ready = true
	entry.terminal = true
	c.stopExpiryLocked(entry)
	c.notifyLocked(entry)
	invalidatedAt := time.Now()
	for i := range invalidations {
		invalidations[i].OccurredAt = invalidatedAt
	}
	c.mu.Unlock()
	c.dispatchInvalidations(invalidations)
}

func (c *AccessCredentialCache) resetExpiryLocked(entry *accessCredentialCacheEntry, snapshot CachedAccessCredential) {
	c.stopExpiryLocked(entry)
	version := snapshot.Version()
	delay := time.Until(snapshot.Credential.GetExpiresAt().AsTime())
	entry.expiry = time.AfterFunc(delay, func() {
		c.expire(entry, version)
	})
}

func (c *AccessCredentialCache) expire(entry *accessCredentialCacheEntry, expected AccessCredentialVersion) {
	c.mu.Lock()
	if c.entries[entry.clusterID] != entry || entry.snapshot == nil || entry.snapshot.Version() != expected || c.closed {
		c.mu.Unlock()
		return
	}
	previous := cloneCachedAccessCredential(entry.snapshot)
	entry.snapshot = nil
	entry.routine = nil
	entry.err = fmt.Errorf("%w: %w", ErrAccessCredentialUnavailable, ErrAccessCredentialExpired)
	entry.ready = true
	entry.expiry = nil
	c.notifyLocked(entry)
	invalidatedAt := time.Now()
	c.mu.Unlock()
	c.dispatchInvalidations([]AccessCredentialInvalidation{{
		ClusterID: entry.clusterID, Previous: previous.Version(), AuthorizationGeneration: previous.AuthorizationGeneration, Reason: "credential-expired", OccurredAt: invalidatedAt,
	}})
}

func (c *AccessCredentialCache) retireEntryLocked(entry *accessCredentialCacheEntry, err error, reason string) []AccessCredentialInvalidation {
	previous := cloneCachedAccessCredential(entry.snapshot)
	invalidations := entryInvalidations(entry, previous, reason, true)
	entry.cancel()
	c.stopExpiryLocked(entry)
	entry.snapshot = nil
	entry.routine = nil
	entry.err = err
	entry.ready = true
	entry.terminal = true
	c.notifyLocked(entry)
	invalidatedAt := time.Now()
	for i := range invalidations {
		invalidations[i].OccurredAt = invalidatedAt
	}
	return invalidations
}

func entryInvalidations(entry *accessCredentialCacheEntry, previous CachedAccessCredential, reason string, includeLast bool) []AccessCredentialInvalidation {
	if previous.Credential != nil {
		return []AccessCredentialInvalidation{{
			ClusterID: entry.clusterID, Previous: previous.Version(), AuthorizationGeneration: previous.AuthorizationGeneration, Reason: reason, OccurredAt: time.Now(),
		}}
	}
	if !includeLast || entry.lastAuthorizationGeneration == 0 {
		return nil
	}
	return []AccessCredentialInvalidation{{
		ClusterID: entry.clusterID, Previous: entry.lastVersion, AuthorizationGeneration: entry.lastAuthorizationGeneration, Reason: reason, OccurredAt: time.Now(),
	}}
}

func (c *AccessCredentialCache) notifyLocked(entry *accessCredentialCacheEntry) {
	close(entry.changed)
	entry.changed = make(chan struct{})
}

func (c *AccessCredentialCache) stopExpiryLocked(entry *accessCredentialCacheEntry) {
	if entry.expiry != nil {
		entry.expiry.Stop()
		entry.expiry = nil
	}
}

func cloneCachedAccessCredential(snapshot *CachedAccessCredential) CachedAccessCredential {
	if snapshot == nil {
		return CachedAccessCredential{}
	}
	clone := *snapshot
	if snapshot.Credential != nil {
		clone.Credential = proto.Clone(snapshot.Credential).(*controlv1.AgentAccessCredential)
	}
	return clone
}

func sameCachedAccessCredentialPayload(left, right *controlv1.AgentAccessCredential) bool {
	if left == nil || right == nil {
		return left == right
	}
	leftClone := proto.Clone(left).(*controlv1.AgentAccessCredential)
	rightClone := proto.Clone(right).(*controlv1.AgentAccessCredential)
	leftClone.ResourceVersion = ""
	rightClone.ResourceVersion = ""
	return proto.Equal(leftClone, rightClone)
}

func isRoutineAccessRenewal(previous, current CachedAccessCredential) bool {
	old, next := previous.Credential, current.Credential
	if old == nil || next == nil || previous.RegistrationUID == "" || previous.RegistrationUID != current.RegistrationUID ||
		old.GetAccessRevision() >= next.GetAccessRevision() ||
		old.GetBearerToken() == next.GetBearerToken() ||
		old.GetIdentityRevision() != next.GetIdentityRevision() ||
		old.GetLifecycleGeneration() != next.GetLifecycleGeneration() ||
		!next.GetExpiresAt().AsTime().After(old.GetExpiresAt().AsTime()) {
		return false
	}
	oldClone := proto.Clone(old).(*controlv1.AgentAccessCredential)
	nextClone := proto.Clone(next).(*controlv1.AgentAccessCredential)
	oldClone.ResourceVersion, nextClone.ResourceVersion = "", ""
	oldClone.AccessRevision, nextClone.AccessRevision = 0, 0
	oldClone.BearerToken, nextClone.BearerToken = "", ""
	oldClone.ExpiresAt, nextClone.ExpiresAt = nil, nil
	return proto.Equal(oldClone, nextClone)
}

func waitAccessCredentialRetry(ctx context.Context, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func (c *AccessCredentialCache) dispatchInvalidations(invalidations []AccessCredentialInvalidation) {
	c.mu.Lock()
	handler := c.onInvalidate
	c.mu.Unlock()
	if handler == nil {
		return
	}
	for _, invalidation := range invalidations {
		handler(invalidation)
	}
}

func (c *AccessCredentialCache) dispatchAvailability(clusterID string) {
	c.mu.Lock()
	handler := c.onAvailable
	c.mu.Unlock()
	if handler != nil {
		handler(clusterID)
	}
}

// Close cancels every stream, stops expiry timers, invalidates usable versions,
// and waits for all serial receive loops to exit.
func (c *AccessCredentialCache) Close() {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed = true
	c.cancel()
	invalidations := make([]AccessCredentialInvalidation, 0, len(c.entries))
	for clusterID, entry := range c.entries {
		delete(c.entries, clusterID)
		invalidations = append(invalidations, c.retireEntryLocked(entry, ErrAccessCredentialCacheClosed, "cache-closed")...)
	}
	c.mu.Unlock()
	c.dispatchInvalidations(invalidations)
	c.wg.Wait()
}
