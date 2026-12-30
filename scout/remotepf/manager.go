// Package remotepf is the remote port-forward data plane: the
// records and terminal lifecycle of remote sessions, the wire-v2 multiplexer a
// vorpf helper attaches to, and the authority lease calls. It sees the session
// package only through its public API: the session manager publishes the
// sessions (registry invariants, admission fences, reaper, credential rotation,
// shutdown) and hands them back to Manager, the owner of external sessions
// (session.ExternalSessions), to finalize.
//
// manager.go owns remote session identity, attachment and terminal lifecycle
// independently from request contexts; reconcile.go the authority side.
//
// Lock order: the policy cache's lock → Manager.mu → the session manager's
// lock. record.mu is a leaf under Manager.mu: nothing calls the session manager
// or the cache while holding it. Manager never calls the cache while holding
// Manager.mu, and the session manager never calls Manager while holding its own.
package remotepf

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"vortilis.com/vorpilot/internal/core/session"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
	"vortilis.com/vorpilot/internal/enterprise/pfconfig"
)

// State is the manager-owned remote helper lifecycle.
type State string

const (
	StatePending  State = "pending-helper"
	StateAttached State = "attached"
	StateClosing  State = "closing"
	StateClosed   State = "closed"
)

var (
	// ErrSessionLimit is the process-wide admission bound.
	ErrSessionLimit = errors.New("remote port-forward session limit reached")
	// ErrOwnerLimit is the per-owner admission bound.
	ErrOwnerLimit = errors.New("remote port-forward owner session limit reached")
	// ErrAlreadyAttached refuses a second helper of an attached session: its
	// single-use link was presented again.
	ErrAlreadyAttached = errors.New("port-forward helper is already attached")
)

// Registration contains authority facts established before a remote session is
// exposed to its creator.
type Registration struct {
	NormalizedOwner string
	LeaseID         string
	AuthorityEpoch  string
	OwnerGeneration uint64
	Admission       *session.SessionAdmission
	// OwnerGroups are the owner's verified OIDC groups at creation, unmapped;
	// the visibility closure (CloseRemotePortForwardsWhere) decides by them, the
	// admin decision included.
	OwnerGroups []string
	// OwnerUser is the owner's verified user name as the guard gave it, not
	// normalized: the closures see it (the owner's UserGroups object is asked
	// by it, whose name is the exact user's). The guard
	// gives lower-case names today, so it equals the normalized owner; it is
	// kept apart so a change of either cannot make the object unfindable.
	// Empty: the normalized owner stands in.
	OwnerUser string
	// Request is the creator's idempotency key and request fingerprint;
	// zero when the client sent no key.
	Request Request
}

type record struct {
	session *session.PortForwardSession
	owner   string
	// Visibility identity of the owner: its user as the guard gave it
	// and its groups; immutable after registration.
	ownerUser   string
	ownerGroups []string
	// Idempotency key of the creating request and the moment the pending-helper
	// wait ends; immutable after registration.
	request         Request
	pendingDeadline time.Time

	mu                sync.RWMutex
	state             State
	leaseID           string
	authorityEpoch    string
	ownerGeneration   uint64
	authorityVersion  uint64
	reconcileSequence uint64
	attachment        *Attachment

	ctx       context.Context
	cancel    context.CancelFunc
	done      chan struct{}
	ownedDone chan struct{}
	timer     *time.Timer
}

func (r *record) authority() (string, uint64) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.owner, r.ownerGeneration
}

// Manager owns the remote port-forward sessions of one process.
type Manager struct {
	// Immutable after New.
	sessions   *session.SessionManager
	instanceID string
	runtime    pfconfig.Config
	cache      PolicyCache
	authority  PortForwardAuthority

	// writerSend observes every writer Send; nil without metrics. Written once
	// by RegisterMetrics while the runtime is built — before the manager is
	// published to the service and before sessions are served — and only read
	// afterwards, so it needs no lock.
	writerSend prometheus.Observer

	mu sync.RWMutex
	// records are the live sessions, finalizing those in their terminal path
	// (already unpublished). Invariant: an ID published as external in the
	// session manager has an entry in one of them.
	records    map[string]*record
	finalizing map[string]*record
	// closed is set by Shutdown: registration is refused from then on.
	closed            bool
	reconcileEpoch    string
	reconcileSequence uint64
	retiredEpochs     [8]string
	retiredEpochNext  int

	// transportWG counts attachments whose RPC handler has not returned yet
	// (phase-two transport observation, ObserveAttachmentReturn).
	transportWG sync.WaitGroup
}

var _ session.ExternalSessions = (*Manager)(nil)

var closedFinalizeDone = func() <-chan struct{} {
	done := make(chan struct{})
	close(done)
	return done
}()

// New builds the remote port-forward manager and installs it as the session
// manager's owner of external sessions. cache and authority are nil on the
// main Scout, which serves remote port-forward without the dedicated runtime;
// both are required for the scout-pf runtime. Call during application
// construction, before sessions are served.
func New(sessions *session.SessionManager, instanceID string, runtime pfconfig.Config, cache PolicyCache, authority PortForwardAuthority) (*Manager, error) {
	if sessions == nil {
		return nil, fmt.Errorf("session manager is required")
	}
	if cache != nil {
		if err := runtime.Validate(pfconfig.Role); err != nil {
			return nil, err
		}
		if strings.TrimSpace(instanceID) == "" {
			return nil, fmt.Errorf("port-forward instance ID is required")
		}
	}
	m := &Manager{
		sessions: sessions, instanceID: strings.TrimSpace(instanceID), runtime: runtime,
		cache: cache, authority: authority,
		records: make(map[string]*record), finalizing: make(map[string]*record),
	}
	if err := sessions.SetExternalSessions(m); err != nil {
		return nil, err
	}
	return m, nil
}

// RegisterAdmitted publishes a pending remote session. With a policy cache the
// admitted lease is revalidated without the cache's lock, then the record is
// published inside the cache's short final mutation boundary.
func (m *Manager) RegisterAdmitted(ctx context.Context, pfs *session.PortForwardSession, registration Registration) error {
	if pfs == nil {
		return fmt.Errorf("remote port-forward session is required")
	}
	if m.cache == nil {
		return m.register(pfs, registration)
	}
	rpcTimeout := m.runtime.Authority.RPCTimeout
	if m.authority == nil || m.instanceID == "" || rpcTimeout <= 0 {
		return ErrAuthorityStale
	}
	check := NewOperationCheck{
		Operation:       NewOperationAdmittedCreate,
		SessionID:       pfs.ID(),
		NormalizedOwner: registration.NormalizedOwner,
		OwnerGeneration: registration.OwnerGeneration,
		AuthorityEpoch:  registration.AuthorityEpoch,
	}
	return m.cache.ValidateAndPublish(ctx, check, func() error {
		validationCtx, cancel := context.WithTimeout(ctx, rpcTimeout)
		defer cancel()
		response, err := m.authority.TouchPortForwards(validationCtx, &controlv1.TouchPortForwardsRequest{
			PfInstanceId: m.instanceID, AuthorityEpoch: registration.AuthorityEpoch,
			Leases: []*controlv1.PortForwardLeaseTouch{{
				SessionId: pfs.ID(), LeaseId: registration.LeaseID, OwnerGeneration: registration.OwnerGeneration,
			}},
		})
		if err != nil {
			return fmt.Errorf("revalidate admitted port-forward lease: %w", err)
		}
		return validateAdmittedLease(response, pfs.ID(), registration)
	}, func() error { return m.register(pfs, registration) })
}

func validateAdmittedLease(response *controlv1.TouchPortForwardsResponse, sessionID string, registration Registration) error {
	if response == nil || response.GetAuthorityEpoch() != registration.AuthorityEpoch {
		return ErrAuthorityStale
	}
	for _, lease := range response.GetLeases() {
		if lease.GetSessionId() != sessionID || lease.GetLeaseId() != registration.LeaseID {
			continue
		}
		if lease.GetDecision() != controlv1.PortForwardPolicyDecision_PORT_FORWARD_POLICY_DECISION_ALLOW || lease.GetOwnerGeneration() != registration.OwnerGeneration {
			return ErrPolicyDenied
		}
		return nil
	}
	return ErrAuthorityStale
}

// register publishes the session and its record in one Manager.mu section —
// limits, PublishExternal, the record, AdoptContext — so a terminal path the
// session manager starts right after publication (reaper, rotation, closing
// by cluster) finds the record: its Finalize waits for Manager.mu.
func (m *Manager) register(pfs *session.PortForwardSession, registration Registration) error {
	if pfs == nil || pfs.Mode() != session.ModeRemote {
		return fmt.Errorf("remote port-forward session is required")
	}
	owner := strings.ToLower(strings.TrimSpace(registration.NormalizedOwner))
	if owner == "" || owner != registration.NormalizedOwner {
		return fmt.Errorf("verified normalized owner is required")
	}
	if registration.LeaseID == "" && m.cache != nil {
		return fmt.Errorf("authority lease is required")
	}
	ownerUser := registration.OwnerUser
	if ownerUser == "" {
		ownerUser = owner
	} else if strings.ToLower(strings.TrimSpace(ownerUser)) != owner {
		return fmt.Errorf("the owner's user name does not match the normalized owner")
	}

	m.mu.Lock()
	if err := m.checkLimitsLocked(owner); err != nil {
		m.mu.Unlock()
		return err
	}
	if err := m.sessions.PublishExternal(pfs, registration.Admission); err != nil {
		m.mu.Unlock()
		return err
	}
	managerCtx, cancel := context.WithCancel(context.Background())
	r := &record{
		session: pfs, owner: owner, state: StatePending,
		ownerUser:   ownerUser,
		ownerGroups: append([]string(nil), registration.OwnerGroups...),
		request:     registration.Request,
		leaseID:     registration.LeaseID, authorityEpoch: registration.AuthorityEpoch,
		ownerGeneration: registration.OwnerGeneration,
		ctx:             managerCtx, cancel: cancel, done: make(chan struct{}), ownedDone: make(chan struct{}),
	}
	pendingTimeout := m.runtime.DataPlane.PendingAttachTimeout
	if pendingTimeout > 0 {
		r.pendingDeadline = time.Now().Add(pendingTimeout)
	}
	m.records[pfs.ID()] = r
	pfs.AdoptContext(managerCtx, cancel)
	m.mu.Unlock()

	if pendingTimeout > 0 {
		timer := time.AfterFunc(pendingTimeout, func() {
			m.Finalize(pfs.ID(), FinalizeReasonPendingTimeout)
		})
		r.mu.Lock()
		if r.state == StatePending {
			r.timer = timer
		} else {
			timer.Stop()
		}
		r.mu.Unlock()
	}
	return nil
}

// checkLimitsLocked checks the manager's own admission bounds; the session
// manager checks shutdown, the admission fence and ID uniqueness in
// PublishExternal. The caller holds m.mu for writing.
func (m *Manager) checkLimitsLocked(owner string) error {
	if m.closed {
		return session.ErrShuttingDown
	}
	limits := m.runtime.DataPlane
	if limits.MaxRemoteSessions > 0 && len(m.records) >= limits.MaxRemoteSessions {
		return ErrSessionLimit
	}
	if limits.MaxSessionsPerOwner > 0 {
		ownerCount := 0
		for _, r := range m.records {
			if r.owner == owner {
				ownerCount++
			}
		}
		if ownerCount >= limits.MaxSessionsPerOwner {
			return ErrOwnerLimit
		}
	}
	return nil
}

// Claim atomically grants the sole helper attachment after a fresh authority
// check. A rejected second helper cannot mutate the first; ErrAlreadyAttached
// tells the caller that there is a first one.
func (m *Manager) Claim(ctx context.Context, sessionID string) (*Attachment, error) {
	m.mu.RLock()
	r := m.records[sessionID]
	m.mu.RUnlock()
	if r == nil {
		return nil, fmt.Errorf("session %s not found", sessionID)
	}
	owner, generation := r.authority()
	if m.cache != nil {
		if err := m.cache.CheckNew(ctx, NewOperationCheck{Operation: NewOperationAttach, SessionID: sessionID, NormalizedOwner: owner, OwnerGeneration: generation}); err != nil {
			return nil, err
		}
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.state == StateAttached {
		return nil, ErrAlreadyAttached
	}
	if r.state != StatePending || r.attachment != nil {
		return nil, errors.New("port-forward session is closing")
	}
	attachment := newAttachment(r.ctx, sessionTarget{r.session}, m.runtime.DataPlane, func(openCtx context.Context) error {
		if m.cache == nil {
			return nil
		}
		err := m.cache.CheckNew(openCtx, NewOperationCheck{Operation: NewOperationOpen, SessionID: sessionID, NormalizedOwner: owner, OwnerGeneration: generation})
		if errors.Is(err, ErrPolicyDenied) {
			m.Finalize(sessionID, FinalizeReasonAuthorityDeny)
		}
		return err
	})
	attachment.writerSend = m.writerSend
	r.attachment = attachment
	r.state = StateAttached
	// Count phase-two transport observation before the record can enter
	// finalization (it needs r.mu). This keeps Shutdown from racing
	// WaitGroup.Add.
	m.transportWG.Add(1)
	if r.timer != nil {
		r.timer.Stop()
	}
	return attachment, nil
}

// ObserveAttachmentReturn performs phase-two observation only after the RPC
// handler has committed to return and grpc-go can tear down blocked Send/Recv.
func (m *Manager) ObserveAttachmentReturn(attachment *Attachment) {
	if attachment == nil {
		return
	}
	go func() {
		defer m.transportWG.Done()
		attachment.waitTransport()
	}()
}

// Listed is one remote session of an owner with its helper state.
type Listed struct {
	Session *session.PortForwardSession
	State   State
}

// ListForOwner returns the remote sessions owned by the verified caller; an
// empty owner owns none, so a caller never observes another owner's record.
func (m *Manager) ListForOwner(owner string) []Listed {
	owner = strings.ToLower(strings.TrimSpace(owner))
	if owner == "" {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	result := make([]Listed, 0)
	for _, r := range m.records {
		if r.owner != owner {
			continue
		}
		r.mu.RLock()
		state := r.state
		r.mu.RUnlock()
		result = append(result, Listed{Session: r.session, State: state})
	}
	return result
}

// IsRemote reports whether the manager holds a live record for sessionID.
func (m *Manager) IsRemote(sessionID string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.records[sessionID] != nil
}

// CloseForOwner finalizes the caller's remote session; another owner's
// session (or an empty owner) is refused before any mutation.
func (m *Manager) CloseForOwner(sessionID, owner string) error {
	owner = strings.ToLower(strings.TrimSpace(owner))
	m.mu.RLock()
	r := m.records[sessionID]
	m.mu.RUnlock()
	if r == nil {
		return fmt.Errorf("session %s not found", sessionID)
	}
	if owner == "" || r.owner != owner {
		return fmt.Errorf("session %s is not owned by caller", sessionID)
	}
	m.Finalize(sessionID, session.FinalizeReasonUserClose)
	return nil
}

// Finalize converges every remote terminal path without blocking on base gRPC
// I/O (session.ExternalSessions).
func (m *Manager) Finalize(sessionID string, reason session.FinalizeReason) session.FinalizeResult {
	return m.finalize(sessionID, reason, nil)
}

// finalization is a terminal path begun under m.mu and continued outside it.
type finalization struct {
	record     *record
	attachment *Attachment
}

func (m *Manager) finalize(sessionID string, reason session.FinalizeReason, expected *authoritySnapshot) session.FinalizeResult {
	m.mu.Lock()
	begun, result := m.finalizeLocked(sessionID, expected)
	m.mu.Unlock()
	if begun == nil {
		return result
	}
	return m.continueFinalization(*begun, reason)
}

// finalizeLocked is the part of the terminal path under m.mu: the record turns
// closing, rejects new work, moves to finalizing and is unpublished. Nothing
// here waits; the terminal frame, the lease release and the joins run in
// continueFinalization. A nil finalization means none began, and result is
// the answer. The caller holds m.mu for writing.
func (m *Manager) finalizeLocked(sessionID string, expected *authoritySnapshot) (*finalization, session.FinalizeResult) {
	r := m.records[sessionID]
	if r == nil && expected == nil {
		r = m.finalizing[sessionID]
	}
	if r == nil {
		return nil, session.FinalizeResult{Done: closedFinalizeDone}
	}
	r.mu.Lock()
	if expected != nil && r.authoritySnapshotLocked() != *expected {
		r.mu.Unlock()
		return nil, session.FinalizeResult{Done: closedFinalizeDone}
	}
	if r.state == StateClosing || r.state == StateClosed {
		done := r.done
		r.mu.Unlock()
		return nil, session.FinalizeResult{Done: done, HandlerMustReturn: true}
	}
	r.state = StateClosing
	attachment := r.attachment
	if attachment != nil {
		attachment.rejectNewWork()
	}
	r.mu.Unlock()
	delete(m.records, sessionID)
	m.finalizing[sessionID] = r
	m.sessions.UnpublishExternal(sessionID)
	return &finalization{record: r, attachment: attachment}, session.FinalizeResult{}
}

func (m *Manager) continueFinalization(f finalization, reason session.FinalizeReason) session.FinalizeResult {
	r := f.record
	r.mu.Lock()
	timer := r.timer
	leaseID := r.leaseID
	authorityEpoch := r.authorityEpoch
	r.mu.Unlock()
	if timer != nil {
		timer.Stop()
	}
	if f.attachment != nil {
		f.attachment.stop(reason)
	}
	r.cancel()
	go m.completeFinalization(r, f.attachment, leaseID, authorityEpoch)
	return session.FinalizeResult{Started: true, HandlerMustReturn: f.attachment != nil, Done: r.done}
}

func (m *Manager) completeFinalization(r *record, attachment *Attachment, leaseID, authorityEpoch string) {
	_ = r.session.Stop()
	if m.authority != nil && leaseID != "" {
		ctx, cancel := context.WithTimeout(context.Background(), m.runtime.Authority.RPCTimeout)
		_, _ = m.authority.ReleasePortForward(ctx, &controlv1.ReleasePortForwardRequest{
			PfInstanceId: m.instanceID, AuthorityEpoch: authorityEpoch,
			SessionId: r.session.ID(), LeaseId: leaseID,
		})
		cancel()
	}
	if attachment != nil && !attachment.waitOwned(m.runtime.DataPlane.JoinTimeout) {
		close(r.done)
		go func() {
			attachment.waitOwnedUnbounded()
			close(r.ownedDone)
			m.finishFinalization(r, false)
		}()
		return
	}
	close(r.ownedDone)
	m.finishFinalization(r, true)
}

func (m *Manager) finishFinalization(r *record, closeDone bool) {
	r.mu.Lock()
	r.state = StateClosed
	r.mu.Unlock()
	if closeDone {
		close(r.done)
	}
	m.mu.Lock()
	delete(m.finalizing, r.session.ID())
	m.mu.Unlock()
}

// Shutdown finalizes every remote session and waits, until ctx ends, for their
// owned work and the return of their attach handlers (session.ExternalSessions:
// the session manager calls it with its shutdown budget once it stopped
// admitting). Owned work still running after its JoinTimeout is reported as an
// error. Registration is refused from the first call on.
func (m *Manager) Shutdown(ctx context.Context) error {
	m.mu.Lock()
	m.closed = true
	waiting := make([]*record, 0, len(m.finalizing))
	for _, r := range m.finalizing {
		waiting = append(waiting, r)
	}
	ids := make([]string, 0, len(m.records))
	for id := range m.records {
		ids = append(ids, id)
	}
	begun := make([]finalization, 0, len(ids))
	for _, id := range ids {
		if f, _ := m.finalizeLocked(id, nil); f != nil {
			begun = append(begun, *f)
		}
	}
	m.mu.Unlock()

	for _, f := range begun {
		m.continueFinalization(f, session.FinalizeReasonShutdown)
		waiting = append(waiting, f.record)
	}
	for _, r := range waiting {
		select {
		case <-r.done:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	for _, r := range waiting {
		select {
		case <-r.ownedDone:
		default:
			return fmt.Errorf("remote port-forward session %s owned work did not stop within %s", r.session.ID(), m.runtime.DataPlane.JoinTimeout)
		}
	}
	transportDone := make(chan struct{})
	go func() { m.transportWG.Wait(); close(transportDone) }()
	select {
	case <-transportDone:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
