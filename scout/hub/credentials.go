// credentials.go reconciles agent credential rotations on each Scout replica
// of VorPilot Server.
package hub

import (
	"context"
	"errors"
	"sync"
	"time"

	"vortilis.com/vorpilot/internal/core/session"
	"vortilis.com/vorpilot/internal/enterprise/agentconfig"
	"vortilis.com/vorpilot/internal/enterprise/catalog"
	"vortilis.com/vorpilot/internal/enterprise/registry"
	"vortilis.com/vorpilot/internal/enterprise/remotecluster"
	"vortilis.com/vorpilot/internal/kubernetes"
	"vortilis.com/vorpilot/internal/kubernetes/informer"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// agentCredentialLifecycle coalesces access-cache notifications into one
// replica-local worker. The cache's serial watch must never wait for informer
// rebuilds or session finalization. The pending set is bounded by watched
// clusters; the single wakeup channel cannot grow with rotation frequency.
type agentCredentialLifecycle struct {
	ctx     context.Context
	cancel  context.CancelFunc
	done    chan struct{}
	wake    chan struct{}
	mu      sync.Mutex
	pending map[string]credentialReconcile

	provider            *remotecluster.Provider
	access              *registry.AccessCredentialCache
	clusters            *kubernetes.ClusterManager
	clients             *kubernetes.ClientPool
	informers           *informer.InformerPool
	sessions            *session.SessionManager
	logger              *logpkg.Logger
	retryDelay          time.Duration
	refreshTimeout      time.Duration
	sessionCloseTimeout time.Duration
	// observeCredential, when set, hears every credential event of an agent
	// cluster on this replica: the catalog's health monitor voids or repeats
	// its check by the kind of change (a no-op off the leader).
	observeCredential func(clusterID string, change catalog.AgentCredentialChange)
	// accessScopes are the access scopes of agent clusters:
	// Reset when a credential ends, Forget when the key stops being an agent's
	// (accessScopeAction). nil-safe *access.Registry; nil without one.
	accessScopes accessScopes
}

// accessScopes is the part of *access.Registry the lifecycle drives.
type accessScopes interface {
	Forget(clusterID string)
	Reset(clusterID string)
}

type credentialReconcile struct {
	cutoff     time.Time
	invalidate bool
	terminate  bool
}

func newAgentCredentialLifecycle(
	provider *remotecluster.Provider,
	access *registry.AccessCredentialCache,
	clusters *kubernetes.ClusterManager,
	clients *kubernetes.ClientPool,
	informers *informer.InformerPool,
	sessions *session.SessionManager,
	logger *logpkg.Logger,
	cfg agentconfig.AgentEnrollmentConfig,
	observeCredential func(clusterID string, change catalog.AgentCredentialChange),
	scopes accessScopes,
) *agentCredentialLifecycle {
	ctx, cancel := context.WithCancel(context.Background())
	l := &agentCredentialLifecycle{
		ctx: ctx, cancel: cancel, done: make(chan struct{}), wake: make(chan struct{}, 1),
		pending: make(map[string]credentialReconcile), provider: provider, access: access,
		clusters: clusters, clients: clients, informers: informers, sessions: sessions, logger: logger,
		retryDelay:          cfg.CredentialReconcileRetryDelay,
		refreshTimeout:      cfg.CredentialInformerRefreshTimeout,
		sessionCloseTimeout: cfg.CredentialSessionCloseTimeout,
		observeCredential:   observeCredential,
		accessScopes:        scopes,
	}
	sessions.ConfigureCredentialSessionCloseTimeout(cfg.CredentialSessionCloseTimeout)
	provider.SetInvalidationHandler(l.notify)
	go l.run()
	return l
}

func (l *agentCredentialLifecycle) notify(event registry.AccessCredentialInvalidation) {
	// A direct kubeconfig context named rc-* has exact-name priority. Never let
	// its coinciding ID enter the agent lifecycle.
	if !l.clusters.IsRemoteCluster(event.ClusterID) || l.ctx.Err() != nil {
		return
	}
	// A routine renewal fences no session admission: clients of the
	// replaced version keep working with the new token, so exec and PF may be
	// opened during it. Its time is not a fence cutoff either — moving the
	// pending cutoff to it would keep ReleaseClusterSessionFence from matching
	// the cutoff a non-routine event of the same batch set.
	fences := terminatesAccess(event) // false for availability and routine renewals
	if l.sessions != nil && fences {
		event.OccurredAt = l.sessions.FenceClusterSessions(event.ClusterID)
	}
	if fences {
		// O(1) and lock-light, so done here at once rather than after the
		// worker's queue; reconcile repeats it for retries.
		l.clusters.InvalidateRemoteDiscovery(event.ClusterID)
	}
	if l.observeCredential != nil {
		l.observeCredential(event.ClusterID, credentialChangeOf(event)) // also O(1)
	}
	l.mu.Lock()
	pending := l.pending[event.ClusterID]
	if fences && event.OccurredAt.After(pending.cutoff) {
		pending.cutoff = event.OccurredAt
	}
	if event.Reason != "credential-available" {
		pending.invalidate = true
		pending.terminate = pending.terminate || terminatesAccess(event)
	}
	l.pending[event.ClusterID] = pending
	l.mu.Unlock()
	select {
	case l.wake <- struct{}{}:
	default:
	}
}

// credentialChangeOf names what an access-cache event means for the leader's
// health check of the cluster. An eviction is told apart so that it starts no
// check of its own (that check would evict the next cluster), a 401 so that it
// does not void the check that saw it.
func credentialChangeOf(event registry.AccessCredentialInvalidation) catalog.AgentCredentialChange {
	switch event.Reason {
	case "credential-available":
		return catalog.AgentCredentialAvailable
	case "api-unauthorized":
		return catalog.AgentCredentialRejected
	case "capacity-evicted":
		return catalog.AgentCredentialEvicted
	default:
		return catalog.AgentCredentialReplaced
	}
}

// terminatesAccess reports whether an access-cache event ends what the old
// credential stood for — a revocation, an expiry, a route, identity or trust
// change — rather than renewing the access token alone. Availability is not
// an invalidation at all.
func terminatesAccess(event registry.AccessCredentialInvalidation) bool {
	if event.Reason == "credential-available" {
		return false
	}
	return !event.RoutineRenewal || event.Reason != "credential-updated"
}

// dropsAgentDiscovery reports whether a reconcile drops this replica's
// discovery snapshot of the cluster: when the key is no longer an agent
// key, or the invalidation ended the old credential. A routine access-token
// renewal keeps it: discovery does not depend on the token.
func dropsAgentDiscovery(isAgent bool, state credentialReconcile) bool {
	return !isAgent || state.terminate
}

// swapsClients reports whether a reconcile only swaps the running reflectors' client:
// an invalidation that did not end the old credential — a routine
// access-token renewal — with a current credential to build the new client from.
func swapsClients(state credentialReconcile, available bool) bool {
	return state.invalidate && !state.terminate && available
}

// onlyIdentityNotActed reports a reconcile error whose every cause is an
// informer entry the caller credential no longer acts as: the entries stay
// stopped, rather than read with the hub's own rights, and each retry fails the
// same way — a warning, not an error every retry delay. A hub acts as its
// callers with a license and without, so this is a process built without
// licensing. Any other cause keeps the error.
func onlyIdentityNotActed(err error) bool {
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		causes := joined.Unwrap()
		for _, cause := range causes {
			if !onlyIdentityNotActed(cause) {
				return false
			}
		}
		return len(causes) > 0
	}
	return errors.Is(err, informer.ErrIdentityNotActed)
}

// credentialInformers is the part of *informer.InformerPool a reconcile drives.
type credentialInformers interface {
	SwapClusterCredential(ctx context.Context, clusterName string) error
	RefreshClusterCredential(ctx context.Context, clusterName string, available bool) error
	RetryClusterCredential(ctx context.Context, clusterName string, available bool) error
}

// refreshCredentialInformers brings the cluster's informers onto the current
// credential. A routine renewal swaps the running ones' client (an entry whose swap
// fails is rebuilt on its own) and also revives held entries left stopped — a stopped
// entry has no client to swap, and the queue may have folded an availability event or
// a failed rebuild's retry into this renewal. Any other invalidation rebuilds; a retry
// revives only stopped entries. No path asks for another invalidating pass: a retry
// that swapped again would rebuild every client of the cluster every retry delay.
func refreshCredentialInformers(
	ctx context.Context, informers credentialInformers, id string, state credentialReconcile, available bool,
) error {
	switch {
	case swapsClients(state, available):
		return errors.Join(
			informers.SwapClusterCredential(ctx, id),
			informers.RetryClusterCredential(ctx, id, available),
		)
	case state.invalidate:
		return informers.RefreshClusterCredential(ctx, id, available)
	default:
		return informers.RetryClusterCredential(ctx, id, available)
	}
}

// accessScopeAction is what a reconcile does to the cluster's access scopes.
// A key that is no longer an agent's is forgotten. An ended
// credential of an agent — revoked, removed, expired, but also a 401, a broken
// registry watch, an eviction, after which the cluster stays served — resets
// them: their followers re-evaluate, where Forget would stop them silently and
// leave open "All namespaces" streams on a dead scope. A routine
// renewal keeps them: the reviews impersonate the caller's groups, so their
// answer does not depend on the token.
func accessScopeAction(isAgent bool, state credentialReconcile) (forget, reset bool) {
	if !isAgent {
		return true, false
	}
	return false, state.terminate
}

func (l *agentCredentialLifecycle) takePending() map[string]credentialReconcile {
	l.mu.Lock()
	defer l.mu.Unlock()
	pending := l.pending
	l.pending = make(map[string]credentialReconcile)
	return pending
}

func (l *agentCredentialLifecycle) run() {
	defer close(l.done)
	for {
		select {
		case <-l.ctx.Done():
			return
		case <-l.wake:
		}
		for {
			pending := l.takePending()
			if len(pending) == 0 {
				break
			}
			failed := make(map[string]credentialReconcile)
			for id, state := range pending {
				if l.ctx.Err() != nil {
					return
				}
				if retry, err := l.reconcile(id, state); err != nil {
					if onlyIdentityNotActed(err) {
						l.logger.TypedWarnf(logpkg.LogTypeKubernetes, "agent credential lifecycle for %s: %v", id, err)
					} else {
						l.logger.TypedErrorf(logpkg.LogTypeKubernetes, "agent credential lifecycle for %s: %v", id, err)
					}
					failed[id] = retry
				}
			}
			if len(failed) > 0 {
				timer := time.NewTimer(l.retryDelay)
				select {
				case <-l.ctx.Done():
					timer.Stop()
					return
				case <-timer.C:
				}
				l.mu.Lock()
				for id, retry := range failed {
					current := l.pending[id]
					if retry.cutoff.After(current.cutoff) {
						current.cutoff = retry.cutoff
					}
					current.invalidate = current.invalidate || retry.invalidate
					current.terminate = current.terminate || retry.terminate
					l.pending[id] = current
				}
				l.mu.Unlock()
			}
		}
	}
}

func (l *agentCredentialLifecycle) reconcile(id string, state credentialReconcile) (credentialReconcile, error) {
	isAgent := l.clusters.IsRemoteCluster(id)
	if dropsAgentDiscovery(isAgent, state) {
		l.clusters.InvalidateRemoteDiscovery(id)
	}
	if l.accessScopes != nil {
		switch forget, reset := accessScopeAction(isAgent, state); {
		case forget:
			l.accessScopes.Forget(id)
		case reset:
			l.accessScopes.Reset(id)
		}
	}
	if !isAgent {
		l.sessions.ReleaseClusterSessionFence(id, state.cutoff)
		return credentialReconcile{}, nil
	}
	// Old transports are already fenced by the access cache: after any change but a
	// routine renewal every request through them is refused (accessBearerRoundTripper
	// → BeginRequest); after a routine renewal they go on with the new token.
	// Streams already open may finish. Drop the cluster-only pooled
	// clients, so new ones carry the current version. A routine renewal
	// (only the access token changed) swaps the running reflectors' client and keeps
	// their stores and watches — no relist of the cluster on every renewal;
	// any other invalidation rebuilds the active reflectors without replacing their
	// ManagedInformer. Only a security/availability invalidation ends established
	// sessions; an access-only renewal preserves their streams.
	if state.invalidate {
		if err := l.clients.InvalidateCluster(id); err != nil {
			return state, err
		}
		l.sessions.ReleaseClusterSessionFence(id, state.cutoff)
	}
	retry := credentialReconcile{cutoff: state.cutoff}
	available := l.access.HasCurrent(id)
	ctx, cancel := context.WithTimeout(l.ctx, l.refreshTimeout)
	defer cancel()
	refreshErr := refreshCredentialInformers(ctx, l.informers, id, state, available)
	var sessionErr error
	if state.terminate && !state.cutoff.IsZero() {
		closeCtx, closeCancel := context.WithTimeout(l.ctx, l.sessionCloseTimeout)
		sessionErr = l.sessions.CloseSessionsForClusterBeforeContext(closeCtx, id, state.cutoff)
		closeCancel()
		if sessionErr != nil {
			retry.invalidate = true
			retry.terminate = true
		}
	}
	return retry, errors.Join(refreshErr, sessionErr)
}

func (l *agentCredentialLifecycle) Close() {
	l.provider.SetInvalidationHandler(nil)
	l.cancel()
	<-l.done
}
