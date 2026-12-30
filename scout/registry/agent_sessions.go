// agent_sessions.go owns bounded replica-local agent sessions: the lifecycle
// control stream and the tunnel connection of every agent instance on this
// replica. Durable registration remains in Kubernetes; only cancellable
// handles live here.
//
// TUNNEL HANDOVER. An instance holds at most one current and one
// outgoing tunnel connection on a replica. When the agent renews its
// certificate it connects again under the new one; that connection becomes
// current only after its durable recheck, and the previous current becomes
// outgoing: it keeps its streams and takes new dials only when the replica
// has nothing better; the agent closes it once it empties (it was told it
// retires), and the gateway at its certificate's expiry.
// Certificates of one trust epoch are ordered by issue time (NotBefore), then
// expiry; on a tie the latest admission wins. An older certificate than the
// one served is refused (Aborted). A new trust epoch, a revoke, another CA key
// or the registration's removal still close everything at once.
package registry

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/watch"
)

var (
	ErrAgentSessionNotReady  = errors.New("agent lifecycle reconciliation is not ready")
	ErrAgentSessionReplaced  = errors.New("agent lifecycle session was replaced")
	ErrAgentSessionLifecycle = errors.New("agent lifecycle epoch changed")
	ErrAgentCAKeyChanged     = errors.New("agent CA key changed")
	// ErrAgentTunnelStale refuses a tunnel connection under an older
	// certificate than the one this replica serves the instance with. The
	// agent retries; it is no reason to recover the identity.
	ErrAgentTunnelStale = errors.New("agent tunnel certificate is older than the one served")
	// ErrAgentTunnelHandedOver ends an outgoing tunnel connection when a third
	// one takes over.
	ErrAgentTunnelHandedOver = errors.New("agent tunnel connection was handed over twice")
)

// AgentSessionRecheck reloads the exact persisted certificate epoch after a
// provisional connection is installed.
type AgentSessionRecheck func(context.Context) (AgentPrincipal, Registration, error)

type agentInstanceSessions struct {
	// control is the lifecycle stream: the latest one wins.
	control *AgentSession
	// tunnel and outgoing are the current and the outgoing tunnel connection
	// (see TUNNEL HANDOVER); pending are tunnel admissions still rechecking.
	tunnel   *AgentSession
	outgoing *AgentSession
	pending  map[*AgentSession]struct{}
}

func (i *agentInstanceSessions) empty() bool {
	return i.control == nil && i.tunnel == nil && i.outgoing == nil && len(i.pending) == 0
}

type agentSessionState struct {
	identityRevision    uint64
	lifecycleGeneration uint64
	sessions            map[string]*agentInstanceSessions
}

// AgentSession is one exact-token handle. A late Close cannot remove a newer
// session that reused the same instance ID.
type AgentSession struct {
	owner      *AgentSessionCoordinator
	clusterID  string
	instanceID string
	tunnel     bool
	token      uint64
	principal  AgentPrincipal
	active     bool
	outgoing   atomic.Bool
	ctx        context.Context
	cancel     context.CancelCauseFunc
}

func (s *AgentSession) Done() <-chan struct{} { return s.ctx.Done() }
func (s *AgentSession) Err() error            { return context.Cause(s.ctx) }
func (s *AgentSession) Context() context.Context {
	return s.ctx
}
func (s *AgentSession) Principal() AgentPrincipal {
	return s.principal
}

// Outgoing reports a tunnel connection that a newer one of the same instance
// took over: it serves new dials only when nothing better is left.
func (s *AgentSession) Outgoing() bool { return s.outgoing.Load() }

// Close removes only this exact handle and is safe after replacement.
func (s *AgentSession) Close() {
	if s == nil || s.owner == nil {
		return
	}
	s.owner.removeExact(s, context.Canceled)
}

// AgentSessionCoordinator linearizes provisional admission with durable
// revoke/recovery updates and reconciles missed Kubernetes watch events.
type AgentSessionCoordinator struct {
	store                  Store
	retryDelay             time.Duration
	pageSize               int64
	maxClusters            int
	maxInstancesPerCluster int

	mu              sync.Mutex
	ready           bool
	agentCAKeyHash  string
	resourceVersion string
	nextToken       uint64
	clusters        map[string]*agentSessionState
}

func NewAgentSessionCoordinator(store Store, retryDelay time.Duration, pageSize int64, maxClusters, maxInstancesPerCluster int) (*AgentSessionCoordinator, error) {
	if store == nil || retryDelay <= 0 || pageSize <= 0 || maxClusters <= 0 || maxInstancesPerCluster <= 0 {
		return nil, fmt.Errorf("agent session store, retry, page, and capacity bounds are required")
	}
	return &AgentSessionCoordinator{
		store: store, retryDelay: retryDelay, pageSize: pageSize,
		maxClusters: maxClusters, maxInstancesPerCluster: maxInstancesPerCluster,
		clusters: make(map[string]*agentSessionState),
	}, nil
}

// Initialize completes one atomic paginated snapshot before the agent listener
// starts accepting lifecycle sessions.
func (c *AgentSessionCoordinator) Initialize(ctx context.Context) error {
	return c.relist(ctx)
}

// Run watches after the initialized snapshot and performs bounded delayed
// relists after any watch failure or expiry.
func (c *AgentSessionCoordinator) Run(ctx context.Context) error {
	defer c.shutdown()
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		c.mu.Lock()
		resourceVersion := c.resourceVersion
		c.mu.Unlock()
		watcher, err := c.store.Watch(ctx, resourceVersion)
		if err == nil {
			err = c.consumeWatch(ctx, watcher)
			watcher.Stop()
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		c.setReady(false)
		if err := waitAgentSessionRetry(ctx, c.retryDelay); err != nil {
			return err
		}
		for {
			if err := c.relist(ctx); err == nil {
				break
			}
			if err := waitAgentSessionRetry(ctx, c.retryDelay); err != nil {
				return err
			}
		}
	}
}

func (c *AgentSessionCoordinator) shutdown() {
	var detached []*AgentSession
	c.mu.Lock()
	c.ready = false
	for clusterID, state := range c.clusters {
		detached = append(detached, detachAllAgentSessions(state)...)
		delete(c.clusters, clusterID)
	}
	c.mu.Unlock()
	cancelAgentSessions(detached, context.Canceled)
}

// Admit installs a provisional control handle, rechecks durable certificate
// state, and activates only the same exact token and trust epoch. The latest
// control stream of an instance replaces the previous one.
func (c *AgentSessionCoordinator) Admit(ctx context.Context, principal AgentPrincipal, instanceID string, recheck AgentSessionRecheck) (*AgentSession, error) {
	session, detached, err := c.install(principal, instanceID, false, recheck)
	if err != nil {
		return nil, err
	}
	cancelAgentSessions(detached, ErrAgentSessionReplaced)
	rechecked, registration, err := recheck(ctx)
	if err != nil || !sameAgentPrincipal(principal, rechecked) || !registrationAllowsPrincipal(registration, rechecked) {
		c.removeExact(session, ErrAgentSessionLifecycle)
		if err != nil {
			return nil, err
		}
		return nil, ErrAgentSessionLifecycle
	}
	c.mu.Lock()
	instance := c.instanceLocked(principal.ClusterID, instanceID)
	if instance != nil && instance.control == session && c.epochCurrentLocked(principal) {
		session.active = true
		c.mu.Unlock()
		return session, nil
	}
	cause := c.rejectionCauseLocked(principal)
	c.removeExactLocked(session)
	c.mu.Unlock()
	session.cancel(cause)
	return nil, cause
}

// AdmitTunnel installs a provisional tunnel connection without touching the
// instance's others, rechecks durable certificate state, and only then
// rotates: the current connection becomes outgoing (an earlier outgoing one
// closes) when the new certificate is newer, or is replaced when it is the
// same certificate — the agent no longer holds it (a half-open connection).
// A failed recheck changes nothing but the provisional handle. A certificate
// older than the one served gets ErrAgentTunnelStale.
func (c *AgentSessionCoordinator) AdmitTunnel(ctx context.Context, principal AgentPrincipal, instanceID string, recheck AgentSessionRecheck) (*AgentSession, error) {
	if principal.IssuedAt.IsZero() {
		return nil, ErrInvalidAgentCertificate
	}
	session, _, err := c.install(principal, instanceID, true, recheck)
	if err != nil {
		return nil, err
	}
	rechecked, registration, err := recheck(ctx)
	if err != nil || !sameAgentPrincipal(principal, rechecked) || !registrationAllowsPrincipal(registration, rechecked) {
		c.removeExact(session, ErrAgentSessionLifecycle)
		if err != nil {
			return nil, err
		}
		return nil, ErrAgentSessionLifecycle
	}
	c.mu.Lock()
	instance := c.instanceLocked(principal.ClusterID, instanceID)
	if !instance.hasPending(session) || !c.epochCurrentLocked(principal) {
		cause := c.rejectionCauseLocked(principal)
		c.removeExactLocked(session)
		c.mu.Unlock()
		session.cancel(cause)
		return nil, cause
	}
	delete(instance.pending, session)
	var replaced, handedOver *AgentSession
	switch current := instance.freshestTunnel(); {
	case current == nil:
	case sameCertificate(current.principal, principal):
		// The agent does not hold it any more (it passed the duplicate check).
		replaced = current
	case newerCertificate(principal, current.principal):
	default:
		c.removeExactLocked(session)
		c.mu.Unlock()
		session.cancel(ErrAgentTunnelStale)
		return nil, ErrAgentTunnelStale
	}
	if replaced != nil {
		instance.dropTunnel(replaced)
	}
	if instance.tunnel != nil {
		handedOver = instance.outgoing
		instance.outgoing = instance.tunnel
		instance.outgoing.outgoing.Store(true)
	}
	instance.tunnel = session
	session.active = true
	c.mu.Unlock()
	if replaced != nil {
		replaced.cancel(ErrAgentSessionReplaced)
	}
	if handedOver != nil {
		handedOver.cancel(ErrAgentTunnelHandedOver)
	}
	return session, nil
}

// install validates and installs one provisional handle; for a control
// stream it also detaches the instance's previous one (returned, to cancel
// outside the lock).
func (c *AgentSessionCoordinator) install(principal AgentPrincipal, instanceID string, tunnel bool, recheck AgentSessionRecheck) (*AgentSession, []*AgentSession, error) {
	if principal.ClusterID == "" || principal.IdentityRevision == 0 || principal.LifecycleGeneration == 0 || principal.CertificateSerial == "" || principal.PublicKeyHash == "" || principal.CAKeyHash == "" || principal.ExpiresAt.IsZero() || recheck == nil {
		return nil, nil, ErrInvalidAgentCertificate
	}
	if !utf8.ValidString(instanceID) || utf8.RuneCountInString(instanceID) < 1 || utf8.RuneCountInString(instanceID) > 253 || strings.TrimSpace(instanceID) != instanceID {
		return nil, nil, fmt.Errorf("%w: instance_id must contain 1 to 253 non-whitespace-trimmed characters", ErrInvalidRegistrationInput)
	}
	sessionCtx, cancel := context.WithCancelCause(context.Background())
	var detached []*AgentSession
	c.mu.Lock()
	defer c.mu.Unlock()
	fail := func(err error) (*AgentSession, []*AgentSession, error) {
		cancel(err)
		cancelAgentSessions(detached, ErrAgentSessionReplaced)
		return nil, nil, err
	}
	if !c.ready {
		return fail(ErrAgentSessionNotReady)
	}
	if c.agentCAKeyHash == "" || principal.CAKeyHash != c.agentCAKeyHash {
		return fail(ErrAgentCAKeyChanged)
	}
	state := c.clusters[principal.ClusterID]
	if state == nil {
		if len(c.clusters) >= c.maxClusters {
			return fail(ErrLiveClusterLimit)
		}
		state = &agentSessionState{
			identityRevision: principal.IdentityRevision, lifecycleGeneration: principal.LifecycleGeneration,
			sessions: make(map[string]*agentInstanceSessions),
		}
		c.clusters[principal.ClusterID] = state
	} else {
		comparison := compareAgentEpoch(principal.IdentityRevision, principal.LifecycleGeneration, state.identityRevision, state.lifecycleGeneration)
		if comparison < 0 {
			return fail(ErrAgentSessionLifecycle)
		}
		if comparison > 0 {
			detached = detachAllAgentSessions(state)
			state.identityRevision = principal.IdentityRevision
			state.lifecycleGeneration = principal.LifecycleGeneration
		}
	}
	instance := state.sessions[instanceID]
	if instance == nil {
		if len(state.sessions) >= c.maxInstancesPerCluster {
			if len(state.sessions) == 0 {
				delete(c.clusters, principal.ClusterID)
			}
			return fail(ErrLiveInstanceLimit)
		}
		instance = &agentInstanceSessions{}
		state.sessions[instanceID] = instance
	}
	if c.nextToken == math.MaxUint64 {
		if instance.empty() {
			delete(state.sessions, instanceID)
		}
		if len(state.sessions) == 0 {
			delete(c.clusters, principal.ClusterID)
		}
		return fail(ErrRegistryInvariant)
	}
	c.nextToken++
	session := &AgentSession{
		owner: c, clusterID: principal.ClusterID, instanceID: instanceID, tunnel: tunnel, token: c.nextToken,
		principal: principal, ctx: sessionCtx, cancel: cancel,
	}
	if tunnel {
		if instance.pending == nil {
			instance.pending = make(map[*AgentSession]struct{}, 1)
		}
		instance.pending[session] = struct{}{}
	} else {
		if instance.control != nil {
			detached = append(detached, instance.control)
		}
		instance.control = session
	}
	return session, detached, nil
}

func (c *AgentSessionCoordinator) instanceLocked(clusterID, instanceID string) *agentInstanceSessions {
	state := c.clusters[clusterID]
	if state == nil {
		return nil
	}
	return state.sessions[instanceID]
}

// epochCurrentLocked reports whether principal still matches the admission
// watermark and the cluster's trust epoch. CALLER HOLDS mu.
func (c *AgentSessionCoordinator) epochCurrentLocked(principal AgentPrincipal) bool {
	state := c.clusters[principal.ClusterID]
	return state != nil && c.ready && c.agentCAKeyHash == principal.CAKeyHash &&
		state.identityRevision == principal.IdentityRevision && state.lifecycleGeneration == principal.LifecycleGeneration
}

func (c *AgentSessionCoordinator) rejectionCauseLocked(principal AgentPrincipal) error {
	if c.agentCAKeyHash == "" || c.agentCAKeyHash != principal.CAKeyHash {
		return ErrAgentCAKeyChanged
	}
	return ErrAgentSessionLifecycle
}

func (i *agentInstanceSessions) hasPending(session *AgentSession) bool {
	if i == nil {
		return false
	}
	_, ok := i.pending[session]
	return ok
}

// freshestTunnel is the admitted tunnel connection a new one is compared
// with: the current, or the outgoing one when the current is gone.
func (i *agentInstanceSessions) freshestTunnel() *AgentSession {
	if i.tunnel != nil {
		return i.tunnel
	}
	return i.outgoing
}

func (i *agentInstanceSessions) dropTunnel(session *AgentSession) {
	switch session {
	case i.tunnel:
		i.tunnel = nil
	case i.outgoing:
		i.outgoing = nil
	}
}

// HoldsTunnel reports whether this replica serves an admitted, open tunnel
// connection of the instance under the same certificate. The tunnel listener
// asks before any API read: an agent that still holds that connection and
// dials this replica again through the load balancer is refused as a
// duplicate, instead of replacing a working connection.
func (c *AgentSessionCoordinator) HoldsTunnel(clusterID, instanceID, serial, publicKeyHash string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	instance := c.instanceLocked(clusterID, instanceID)
	if instance == nil {
		return false
	}
	for _, session := range []*AgentSession{instance.tunnel, instance.outgoing} {
		if session != nil && session.active && session.ctx.Err() == nil &&
			session.principal.CertificateSerial == serial && session.principal.PublicKeyHash == publicKeyHash {
			return true
		}
	}
	return false
}

// ApplyAgentCAKeyHash advances the admission watermark and closes sessions
// authenticated by any other CA key. An empty hash is fail-closed and is used
// while projected CA material is invalid.
func (c *AgentSessionCoordinator) ApplyAgentCAKeyHash(current string) {
	var detached []*AgentSession
	c.mu.Lock()
	c.agentCAKeyHash = current
	for clusterID, state := range c.clusters {
		for instanceID, instance := range state.sessions {
			detached = append(detached, instance.detachWhere(func(session *AgentSession) bool {
				return current == "" || session.principal.CAKeyHash != current
			})...)
			if instance.empty() {
				delete(state.sessions, instanceID)
			}
		}
		if len(state.sessions) == 0 {
			delete(c.clusters, clusterID)
		}
	}
	c.mu.Unlock()
	cancelAgentSessions(detached, ErrAgentCAKeyChanged)
}

// detachWhere removes and returns the instance's sessions matching drop.
func (i *agentInstanceSessions) detachWhere(drop func(*AgentSession) bool) []*AgentSession {
	var detached []*AgentSession
	for _, slot := range []**AgentSession{&i.control, &i.tunnel, &i.outgoing} {
		if *slot != nil && drop(*slot) {
			detached = append(detached, *slot)
			*slot = nil
		}
	}
	for session := range i.pending {
		if drop(session) {
			detached = append(detached, session)
			delete(i.pending, session)
		}
	}
	return detached
}

// ApplyRegistration closes stale handles immediately after a local mutation or
// when the Kubernetes watch observes a newer durable epoch.
func (c *AgentSessionCoordinator) ApplyRegistration(registration Registration) {
	if registration.ClusterID == "" || registration.IdentityRevision == 0 || registration.LifecycleGeneration == 0 {
		return
	}
	var detached []*AgentSession
	c.mu.Lock()
	state := c.clusters[registration.ClusterID]
	if state != nil {
		comparison := compareAgentEpoch(registration.IdentityRevision, registration.LifecycleGeneration, state.identityRevision, state.lifecycleGeneration)
		if comparison >= 0 {
			if comparison > 0 {
				state.identityRevision = registration.IdentityRevision
				state.lifecycleGeneration = registration.LifecycleGeneration
			}
			if !allowsAgentCredentials(registration.Phase) || comparison > 0 {
				detached = detachAllAgentSessions(state)
			}
		}
		if len(state.sessions) == 0 {
			delete(c.clusters, registration.ClusterID)
		}
	}
	c.mu.Unlock()
	cancelAgentSessions(detached, ErrAgentSessionLifecycle)
}

func (c *AgentSessionCoordinator) ApplyDeleted(clusterID string) {
	var detached []*AgentSession
	c.mu.Lock()
	if state := c.clusters[clusterID]; state != nil {
		detached = detachAllAgentSessions(state)
		delete(c.clusters, clusterID)
	}
	c.mu.Unlock()
	cancelAgentSessions(detached, ErrAgentSessionLifecycle)
}

func (c *AgentSessionCoordinator) relist(ctx context.Context) error {
	c.setReady(false)
	c.mu.Lock()
	seen := make(map[string]bool, len(c.clusters))
	for clusterID := range c.clusters {
		seen[clusterID] = false
	}
	c.mu.Unlock()
	var resourceVersion, continueToken string
	for {
		snapshot, err := c.store.List(ctx, ListOptions{PageSize: c.pageSize, ContinueToken: continueToken})
		if err != nil {
			return err
		}
		if resourceVersion == "" {
			resourceVersion = snapshot.ResourceVersion
		} else if snapshot.ResourceVersion != resourceVersion {
			return fmt.Errorf("%w: agent session snapshot resource version changed", ErrRegistryInvariant)
		}
		for _, registration := range snapshot.Registrations {
			if _, tracked := seen[registration.ClusterID]; tracked {
				seen[registration.ClusterID] = true
			}
			c.ApplyRegistration(registration)
		}
		continueToken = snapshot.ContinueToken
		if continueToken == "" {
			break
		}
	}
	var detached []*AgentSession
	c.mu.Lock()
	for clusterID, wasSeen := range seen {
		if wasSeen {
			continue
		}
		if state := c.clusters[clusterID]; state != nil {
			detached = append(detached, detachAllAgentSessions(state)...)
			delete(c.clusters, clusterID)
		}
	}
	c.resourceVersion = resourceVersion
	c.ready = true
	c.mu.Unlock()
	cancelAgentSessions(detached, ErrAgentSessionLifecycle)
	return nil
}

func (c *AgentSessionCoordinator) consumeWatch(ctx context.Context, watcher watch.Interface) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case event, ok := <-watcher.ResultChan():
			if !ok {
				return errors.New("agent lifecycle watch closed")
			}
			if event.Type == watch.Error {
				return apierrors.FromObject(event.Object)
			}
			accessor, err := meta.Accessor(event.Object)
			if err != nil {
				return err
			}
			c.mu.Lock()
			c.resourceVersion = accessor.GetResourceVersion()
			c.mu.Unlock()
			if event.Type == watch.Bookmark {
				continue
			}
			registration, err := c.store.Decode(event.Object)
			if err != nil {
				return err
			}
			if event.Type == watch.Deleted {
				c.ApplyDeleted(registration.ClusterID)
			} else {
				c.ApplyRegistration(registration)
			}
		}
	}
}

func (c *AgentSessionCoordinator) setReady(ready bool) {
	c.mu.Lock()
	c.ready = ready
	c.mu.Unlock()
}

func (c *AgentSessionCoordinator) removeExact(session *AgentSession, cause error) {
	c.mu.Lock()
	c.removeExactLocked(session)
	c.mu.Unlock()
	session.cancel(cause)
}

func (c *AgentSessionCoordinator) removeExactLocked(session *AgentSession) {
	state := c.clusters[session.clusterID]
	if state == nil {
		return
	}
	instance := state.sessions[session.instanceID]
	if instance == nil {
		return
	}
	switch {
	case instance.control == session:
		instance.control = nil
	case instance.tunnel == session:
		instance.tunnel = nil
	case instance.outgoing == session:
		instance.outgoing = nil
	default:
		if _, ok := instance.pending[session]; !ok {
			return
		}
		delete(instance.pending, session)
	}
	if instance.empty() {
		delete(state.sessions, session.instanceID)
	}
	if len(state.sessions) == 0 {
		delete(c.clusters, session.clusterID)
	}
}

func detachAllAgentSessions(state *agentSessionState) []*AgentSession {
	detached := make([]*AgentSession, 0, len(state.sessions)*2)
	for instanceID, instance := range state.sessions {
		detached = append(detached, instance.detachWhere(func(*AgentSession) bool { return true })...)
		delete(state.sessions, instanceID)
	}
	return detached
}

func cancelAgentSessions(sessions []*AgentSession, cause error) {
	for _, session := range sessions {
		session.cancel(cause)
	}
}

func compareAgentEpoch(identity, lifecycle, otherIdentity, otherLifecycle uint64) int {
	if identity == otherIdentity && lifecycle == otherLifecycle {
		return 0
	}
	if identity >= otherIdentity && lifecycle >= otherLifecycle {
		return 1
	}
	return -1
}

func sameAgentPrincipal(left, right AgentPrincipal) bool {
	return left.ClusterID == right.ClusterID && left.IdentityRevision == right.IdentityRevision &&
		left.LifecycleGeneration == right.LifecycleGeneration && left.CertificateSerial == right.CertificateSerial &&
		left.PublicKeyHash == right.PublicKeyHash && left.CAKeyHash == right.CAKeyHash &&
		left.IssuedAt.Equal(right.IssuedAt) && left.ExpiresAt.Equal(right.ExpiresAt)
}

func sameCertificate(left, right AgentPrincipal) bool {
	return left.CertificateSerial == right.CertificateSerial && left.PublicKeyHash == right.PublicKeyHash
}

// newerCertificate orders two certificates of one trust epoch by issue time,
// then expiry; equal ones (both are truncated to the second) count as newer,
// so the latest admission wins a tie.
func newerCertificate(candidate, served AgentPrincipal) bool {
	if !candidate.IssuedAt.Equal(served.IssuedAt) {
		return candidate.IssuedAt.After(served.IssuedAt)
	}
	return !candidate.ExpiresAt.Before(served.ExpiresAt)
}

func registrationAllowsPrincipal(registration Registration, principal AgentPrincipal) bool {
	return registration.ClusterID == principal.ClusterID && registration.IdentityRevision == principal.IdentityRevision &&
		registration.LifecycleGeneration == principal.LifecycleGeneration && allowsAgentCredentials(registration.Phase)
}

func waitAgentSessionRetry(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
