// service.go implements atomic PF admission leases and the ordered bounded
// policy feed served by the current main Scout leader.
package pfauthority

import (
	"context"
	"math"
	"sync"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
)

type ownerPolicy struct {
	generation uint64
	denied     bool
	revoked    bool
}

type authorityLease struct {
	id              string
	instanceID      string
	requestID       string
	sessionID       string
	owner           string
	ownerGeneration uint64
	expiresAt       time.Time
}

type policySubscriber struct {
	events      chan *controlv1.WatchPortForwardPolicyResponse
	invalidated chan struct{}
}

const (
	maxAuthorityIDBytes    = 256
	maxAuthorityOwnerBytes = 320
)

func validAuthorityID(value string) bool {
	return value != "" && len(value) <= maxAuthorityIDBytes
}

func validAuthorityOwner(value string) bool {
	return value != "" && len(value) <= maxAuthorityOwnerBytes && normalizeOwner(value) == value
}

// Service is the single-process authority state for one main Scout replica.
// All admission, reconcile, touch, release, sequence, and subscriber mutations
// are serialized by mu, making last-seat admission atomic.
type Service struct {
	controlv1.UnimplementedPortForwardAuthorityServiceServer

	mu                sync.Mutex
	policy            PolicySource
	leaseDuration     time.Duration
	queueCapacity     int
	maxActiveSessions int
	now               func() time.Time

	epoch               string
	epochCtx            context.Context
	sequence            uint64
	nextGeneration      uint64
	ownerPolicyRevision uint64
	migrationFenced     bool
	carryFenceToEpoch   bool
	deploymentAllowed   bool
	owners              map[string]ownerPolicy
	leases              map[string]*authorityLease
	idempotency         map[string]string
	subscribers         map[*policySubscriber]struct{}
	closed              bool
	cancel              context.CancelFunc
	done                chan struct{}
}

// NewService creates the authority and starts one bounded heartbeat/expiry
// loop. Close or cancellation of ctx terminates that goroutine.
func NewService(ctx context.Context, policy PolicySource, leaseDuration, heartbeatInterval time.Duration, queueCapacity, maxActiveSessions int) *Service {
	serviceCtx, cancel := context.WithCancel(ctx)
	s := &Service{
		policy:            policy,
		leaseDuration:     leaseDuration,
		queueCapacity:     queueCapacity,
		maxActiveSessions: maxActiveSessions,
		now:               time.Now,
		owners:            make(map[string]ownerPolicy),
		leases:            make(map[string]*authorityLease),
		idempotency:       make(map[string]string),
		subscribers:       make(map[*policySubscriber]struct{}),
		cancel:            cancel,
		done:              make(chan struct{}),
	}
	if policy != nil {
		s.deploymentAllowed = policy.DeploymentAllowed()
		// A replica that starts while deployment policy is denied must not
		// forget that security boundary if policy is re-enabled before the
		// first authority RPC establishes its initial epoch.
		s.migrationFenced = !s.deploymentAllowed
		s.carryFenceToEpoch = s.migrationFenced
		policy.OnDeploymentChange(s.onDeploymentChange)
		policy.OnOwnerChange(s.onOwnerChange)
		if source, ok := policy.(revokePolicySource); ok {
			source.OnOwnerRevoke(s.onOwnerRevoke)
		}
		if source, ok := policy.(releasePolicySource); ok {
			source.OnSeatRelease(s.onSeatRelease)
		}
	}
	go s.run(serviceCtx, heartbeatInterval)
	return s
}

func (s *Service) run(ctx context.Context, heartbeatInterval time.Duration) {
	defer close(s.done)
	ticker := time.NewTicker(heartbeatInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			s.closeSubscribers()
			return
		case <-ticker.C:
			s.publishHeartbeat()
		}
	}
}

// Close stops heartbeats and closes every feed. It is idempotent.
func (s *Service) Close() {
	if s == nil {
		return
	}
	s.cancel()
	<-s.done
}

func (s *Service) closeSubscribers() {
	s.mu.Lock()
	if !s.closed {
		s.closed = true
		for id := range s.leases {
			s.releaseSeatLocked(id)
		}
		s.leases = make(map[string]*authorityLease)
		s.idempotency = make(map[string]string)
		for sub := range s.subscribers {
			s.closeSubscriberLocked(sub)
			delete(s.subscribers, sub)
		}
	}
	s.mu.Unlock()
}

func (s *Service) onDeploymentChange() {
	if s.policy == nil {
		return
	}
	allowed := s.policy.DeploymentAllowed()
	s.mu.Lock()
	if s.deploymentAllowed == allowed {
		s.mu.Unlock()
		return
	}
	s.deploymentAllowed = allowed
	if !allowed {
		s.armMigrationFenceLocked()
	}
	if s.epoch != "" {
		typeValue := controlv1.PortForwardPolicyUpdateType_PORT_FORWARD_POLICY_UPDATE_TYPE_DEPLOYMENT_DENY
		reason := controlv1.PortForwardPolicyReason_PORT_FORWARD_POLICY_REASON_DEPLOYMENT_DISABLED
		if allowed {
			typeValue = controlv1.PortForwardPolicyUpdateType_PORT_FORWARD_POLICY_UPDATE_TYPE_DEPLOYMENT_ALLOW
			reason = controlv1.PortForwardPolicyReason_PORT_FORWARD_POLICY_REASON_UNSPECIFIED
		}
		s.publishLocked(updateEvent{value: &controlv1.PortForwardPolicyUpdate{Type: typeValue, Reason: reason}})
	}
	s.mu.Unlock()
}

// onOwnerChange ends a blocked owner's leases and lets an unblocked one ask
// again. It does not arm the migration fence: a block is a record of the policy
// document (visibility/access.go), which the next leader and scout-pf read for
// themselves, while the fence would make that leader refuse the running
// port-forwards of every user.
func (s *Service) onOwnerChange(owner string, blocked bool) {
	owner = normalizeOwner(owner)
	if !validAuthorityOwner(owner) {
		return
	}
	s.mu.Lock()
	s.advanceOwnerPolicyRevisionLocked()
	state, exists := s.owners[owner]
	if blocked {
		state.generation = s.nextRevocationGenerationLocked()
		state.revoked = true
	} else if !exists && s.nextGeneration != 0 {
		// A blocked owner's lease may have been cleaned up before the allow
		// callback. Preserve the process-wide cutoff rather than publishing a
		// backwards generation that could revive an old local session.
		state.generation = s.nextGeneration
		state.revoked = true
	}
	state.denied = blocked
	s.owners[owner] = state
	if s.epoch != "" {
		typeValue := controlv1.PortForwardPolicyUpdateType_PORT_FORWARD_POLICY_UPDATE_TYPE_OWNER_ALLOW
		reason := controlv1.PortForwardPolicyReason_PORT_FORWARD_POLICY_REASON_UNSPECIFIED
		if blocked {
			typeValue = controlv1.PortForwardPolicyUpdateType_PORT_FORWARD_POLICY_UPDATE_TYPE_OWNER_REVOKE
			reason = controlv1.PortForwardPolicyReason_PORT_FORWARD_POLICY_REASON_USER_BLOCKED
		}
		s.publishLocked(updateEvent{value: &controlv1.PortForwardPolicyUpdate{
			Type: typeValue, NormalizedOwner: owner, OwnerGeneration: state.generation, Reason: reason,
		}})
	}
	s.pruneOwnerLocked(owner)
	s.mu.Unlock()
}

// onOwnerRevoke ends the leases of an owner whose token was revoked. Only this
// process remembers it: the migration fence keeps the owner out if the same
// process becomes the leader again, and another replica knows nothing of it —
// there the identity provider's answer to the next session decides.
func (s *Service) onOwnerRevoke(owner string) { s.revokeOwner(owner, true) }

// onSeatRelease ends the leases of an owner whose seat was freed. The hold is
// in the policy document, so there is nothing for the fence to carry
// (onOwnerChange).
func (s *Service) onSeatRelease(owner string) { s.revokeOwner(owner, false) }

func (s *Service) revokeOwner(owner string, fence bool) {
	owner = normalizeOwner(owner)
	if !validAuthorityOwner(owner) {
		return
	}
	blocked := s.policy != nil && s.policy.OwnerBlocked(owner)
	s.mu.Lock()
	s.advanceOwnerPolicyRevisionLocked()
	state := s.owners[owner]
	state.generation = s.nextRevocationGenerationLocked()
	state.denied = blocked
	state.revoked = true
	s.owners[owner] = state
	if fence {
		s.armMigrationFenceLocked()
	}
	if s.epoch != "" {
		s.publishLocked(updateEvent{value: &controlv1.PortForwardPolicyUpdate{
			Type:            controlv1.PortForwardPolicyUpdateType_PORT_FORWARD_POLICY_UPDATE_TYPE_OWNER_REVOKE,
			NormalizedOwner: owner, OwnerGeneration: state.generation,
			Reason: controlv1.PortForwardPolicyReason_PORT_FORWARD_POLICY_REASON_OWNER_GENERATION,
		}})
	}
	s.pruneOwnerLocked(owner)
	s.mu.Unlock()
}

func (s *Service) armMigrationFenceLocked() {
	s.migrationFenced = true
	if s.epoch == "" || s.epochCtx == nil || s.epochCtx.Err() != nil {
		s.carryFenceToEpoch = true
	}
}

func (s *Service) advanceOwnerPolicyRevisionLocked() {
	if s.ownerPolicyRevision < math.MaxUint64 {
		s.ownerPolicyRevision++
	}
}

func (s *Service) syncEpochLocked(epoch epochValue) {
	if s.epoch == epoch.id {
		s.epochCtx = epoch.ctx
		return
	}
	// Security callbacks can precede the first RPC of either the process's first
	// leadership tenure or a later reacquired tenure. The previous tenure's
	// cancelled context distinguishes those events from a fence belonging only
	// to the completed epoch.
	preserveTenureFence := s.carryFenceToEpoch
	for sub := range s.subscribers {
		s.closeSubscriberLocked(sub)
		delete(s.subscribers, sub)
	}
	for id := range s.leases {
		s.releaseSeatLocked(id)
	}
	s.epoch = epoch.id
	s.epochCtx = epoch.ctx
	s.sequence = 1
	s.leases = make(map[string]*authorityLease)
	s.idempotency = make(map[string]string)
	s.owners = make(map[string]ownerPolicy)
	s.migrationFenced = preserveTenureFence
	s.carryFenceToEpoch = false
	if s.policy != nil {
		s.deploymentAllowed = s.policy.DeploymentAllowed()
		if !s.deploymentAllowed {
			s.migrationFenced = true
		}
	}
}

func (s *Service) requireEpoch(ctx context.Context) (epochValue, error) {
	epoch, ok := epochFromContext(ctx)
	if !ok || epoch.ctx.Err() != nil {
		return epochValue{}, status.Error(codes.Unavailable, "leadership epoch is unavailable")
	}
	return epoch, nil
}

func (s *Service) syncRequestEpochLocked(epoch epochValue) error {
	if epoch.ctx.Err() != nil || !epoch.current() {
		return status.Error(codes.Unavailable, "leadership epoch is unavailable")
	}
	s.syncEpochLocked(epoch)
	return nil
}

func (s *Service) purgeExpiredLocked(now time.Time) {
	for id, lease := range s.leases {
		if !lease.expiresAt.After(now) {
			s.releaseSeatLocked(id)
			delete(s.leases, id)
			delete(s.idempotency, idempotencyKey(lease.instanceID, lease.requestID))
			s.pruneOwnerLocked(lease.owner)
		}
	}
}

func (s *Service) removeSessionLeasesLocked(instanceID, sessionID string) {
	for id, lease := range s.leases {
		if lease.instanceID == instanceID && lease.sessionID == sessionID {
			s.releaseSeatLocked(id)
			delete(s.leases, id)
			delete(s.idempotency, idempotencyKey(lease.instanceID, lease.requestID))
			s.pruneOwnerLocked(lease.owner)
		}
	}
}

func idempotencyKey(instanceID, requestID string) string { return instanceID + "\x00" + requestID }

func (s *Service) nextLeaseGenerationLocked() (uint64, bool) {
	// MaxUint64 is reserved as a terminal revoke cutoff. Issuing it to a
	// session would make a strictly newer revocation impossible.
	if s.nextGeneration >= math.MaxUint64-1 {
		return 0, false
	}
	s.nextGeneration++
	return s.nextGeneration, true
}

func (s *Service) nextRevocationGenerationLocked() uint64 {
	if s.nextGeneration < math.MaxUint64 {
		s.nextGeneration++
	}
	return s.nextGeneration
}

func (s *Service) observeLeaseGenerationLocked(generation uint64) {
	if generation != math.MaxUint64 && generation > s.nextGeneration {
		s.nextGeneration = generation
	}
}

func (s *Service) releaseSeatLocked(leaseID string) {
	if policy, ok := s.policy.(seatPolicySource); ok {
		policy.ReleasePortForwardSeat(leaseID)
	}
}

func (s *Service) reserveSeatLocked(lease *authorityLease) bool {
	maxUsers := 0
	if s.policy != nil {
		maxUsers = s.policy.MaxUsers()
	}
	if policy, ok := s.policy.(seatPolicySource); ok {
		return policy.ReservePortForwardSeat(lease.id, lease.owner, maxUsers)
	}
	occupied := s.occupiedOwnersLocked()
	_, exists := occupied[lease.owner]
	return exists || maxUsers == 0 || len(occupied) < maxUsers
}

func (s *Service) pruneOwnerLocked(owner string) {
	for _, lease := range s.leases {
		if lease.owner == owner {
			return
		}
	}
	delete(s.owners, owner)
}

func (s *Service) ownerPolicyLocked(owner string, blocked bool) ownerPolicy {
	state, exists := s.owners[owner]
	if !exists && blocked {
		state.generation = s.nextRevocationGenerationLocked()
		state.revoked = true
	}
	// The answer just read, not what was remembered: a block lifted before this
	// service heard of it brings no callback, and would deny for as long as a
	// lease keeps the owner here. The revision guards against a stale read.
	state.denied = blocked
	s.owners[owner] = state
	return state
}

func (s *Service) occupiedOwnersLocked() map[string]struct{} {
	owners := make(map[string]struct{})
	if s.policy != nil {
		for _, owner := range s.policy.ActiveUsers() {
			if owner = normalizeOwner(owner); owner != "" {
				owners[owner] = struct{}{}
			}
		}
	}
	for _, lease := range s.leases {
		owners[lease.owner] = struct{}{}
	}
	return owners
}

func (s *Service) admissionReasonLocked(owner string, blocked bool) (controlv1.PortForwardPolicyReason, ownerPolicy) {
	state := s.ownerPolicyLocked(owner, blocked)
	if !s.deploymentAllowed {
		return controlv1.PortForwardPolicyReason_PORT_FORWARD_POLICY_REASON_DEPLOYMENT_DISABLED, state
	}
	if state.denied {
		return controlv1.PortForwardPolicyReason_PORT_FORWARD_POLICY_REASON_USER_BLOCKED, state
	}
	return controlv1.PortForwardPolicyReason_PORT_FORWARD_POLICY_REASON_UNSPECIFIED, state
}

func deniedAdmission(epoch string, sequence uint64, reason controlv1.PortForwardPolicyReason) *controlv1.AdmitPortForwardResponse {
	return &controlv1.AdmitPortForwardResponse{Decision: controlv1.PortForwardPolicyDecision_PORT_FORWARD_POLICY_DECISION_DENY, Reason: reason, AuthorityEpoch: epoch, Sequence: sequence}
}

// AdmitPortForward atomically checks policy and reserves occupancy.
func (s *Service) AdmitPortForward(ctx context.Context, req *controlv1.AdmitPortForwardRequest) (*controlv1.AdmitPortForwardResponse, error) {
	epoch, err := s.requireEpoch(ctx)
	if err != nil {
		return nil, err
	}
	owner := normalizeOwner(req.GetNormalizedOwner())
	if req == nil || !validAuthorityID(req.GetPfInstanceId()) || !validAuthorityID(req.GetCreateRequestId()) || !validAuthorityID(req.GetProposedSessionId()) || !validAuthorityOwner(req.GetNormalizedOwner()) || owner != req.GetNormalizedOwner() {
		return nil, status.Error(codes.InvalidArgument, "complete normalized admission identity is required")
	}
	return s.admitWithStableOwnerPolicy(ctx, epoch, req, owner)
}

func (s *Service) admitWithStableOwnerPolicy(ctx context.Context, epoch epochValue, req *controlv1.AdmitPortForwardRequest, owner string) (*controlv1.AdmitPortForwardResponse, error) {
	// OwnerBlocked is read outside s.mu: the policy is a foreign call, and a
	// block that lands between the read and the admission calls onOwnerChange,
	// which takes s.mu and advances the revision. The retry gives the read
	// seqlock semantics: an admission never uses an answer from before a block
	// this service already applied.
	for {
		if err := context.Cause(ctx); err != nil {
			return nil, err
		}
		s.mu.Lock()
		if err := s.syncRequestEpochLocked(epoch); err != nil {
			s.mu.Unlock()
			return nil, err
		}
		revision := s.ownerPolicyRevision
		if revision == math.MaxUint64 {
			response := deniedAdmission(s.epoch, s.sequence, controlv1.PortForwardPolicyReason_PORT_FORWARD_POLICY_REASON_OWNER_GENERATION)
			s.mu.Unlock()
			return response, nil
		}
		s.mu.Unlock()

		blocked := s.policy != nil && s.policy.OwnerBlocked(owner)
		now := s.now()
		s.mu.Lock()
		if err := s.syncRequestEpochLocked(epoch); err != nil {
			s.mu.Unlock()
			return nil, err
		}
		if revision != s.ownerPolicyRevision {
			s.mu.Unlock()
			continue
		}
		response, err := s.admitPortForwardLocked(req, owner, blocked, now)
		s.mu.Unlock()
		return response, err
	}
}

// admitPortForwardLocked performs the admission mutation after OwnerBlocked was
// read outside s.mu and its callback revision was revalidated under s.mu.
func (s *Service) admitPortForwardLocked(req *controlv1.AdmitPortForwardRequest, owner string, blocked bool, now time.Time) (*controlv1.AdmitPortForwardResponse, error) {
	s.purgeExpiredLocked(now)
	key := idempotencyKey(req.GetPfInstanceId(), req.GetCreateRequestId())
	if response, lookupErr, handled := s.idempotentAdmissionLocked(req, owner, key, blocked); handled {
		return response, lookupErr
	}
	reason, _ := s.admissionReasonLocked(owner, blocked)
	if reason != controlv1.PortForwardPolicyReason_PORT_FORWARD_POLICY_REASON_UNSPECIFIED {
		s.pruneOwnerLocked(owner)
		return deniedAdmission(s.epoch, s.sequence, reason), nil
	}
	generation, generationAvailable := s.nextLeaseGenerationLocked()
	if !generationAvailable {
		s.pruneOwnerLocked(owner)
		return deniedAdmission(s.epoch, s.sequence, controlv1.PortForwardPolicyReason_PORT_FORWARD_POLICY_REASON_OWNER_GENERATION), nil
	}
	lease := &authorityLease{
		id: uuid.NewString(), instanceID: req.GetPfInstanceId(), requestID: req.GetCreateRequestId(),
		sessionID: req.GetProposedSessionId(), owner: owner, ownerGeneration: generation,
		expiresAt: now.Add(s.leaseDuration),
	}
	if !s.reserveSeatLocked(lease) {
		s.pruneOwnerLocked(owner)
		return deniedAdmission(s.epoch, s.sequence, controlv1.PortForwardPolicyReason_PORT_FORWARD_POLICY_REASON_SEAT_LIMIT), nil
	}
	s.leases[lease.id] = lease
	s.idempotency[key] = lease.id
	return s.admitAllowedLocked(lease), nil
}

func (s *Service) idempotentAdmissionLocked(req *controlv1.AdmitPortForwardRequest, owner, key string, blocked bool) (*controlv1.AdmitPortForwardResponse, error, bool) {
	leaseID := s.idempotency[key]
	if leaseID == "" {
		return nil, nil, false
	}
	lease := s.leases[leaseID]
	if lease == nil {
		delete(s.idempotency, key)
		return nil, nil, false
	}
	if lease.owner != owner || lease.sessionID != req.GetProposedSessionId() {
		return nil, status.Error(codes.InvalidArgument, "admission idempotency key was reused with different identity"), true
	}
	reason, state := s.admissionReasonLocked(owner, blocked)
	if reason == controlv1.PortForwardPolicyReason_PORT_FORWARD_POLICY_REASON_UNSPECIFIED && (!state.revoked || lease.ownerGeneration > state.generation) {
		return s.admitAllowedLocked(lease), nil, true
	}
	if reason == controlv1.PortForwardPolicyReason_PORT_FORWARD_POLICY_REASON_UNSPECIFIED {
		reason = controlv1.PortForwardPolicyReason_PORT_FORWARD_POLICY_REASON_OWNER_GENERATION
	}
	delete(s.leases, lease.id)
	s.releaseSeatLocked(lease.id)
	delete(s.idempotency, key)
	s.pruneOwnerLocked(lease.owner)
	return deniedAdmission(s.epoch, s.sequence, reason), nil, true
}

func (s *Service) admitAllowedLocked(lease *authorityLease) *controlv1.AdmitPortForwardResponse {
	return &controlv1.AdmitPortForwardResponse{
		Decision:       controlv1.PortForwardPolicyDecision_PORT_FORWARD_POLICY_DECISION_ALLOW,
		Lease:          &controlv1.PortForwardLease{LeaseId: lease.id, NormalizedOwner: lease.owner, OwnerGeneration: lease.ownerGeneration, ExpiresAt: timestamppb.New(lease.expiresAt)},
		AuthorityEpoch: s.epoch, Sequence: s.sequence,
	}
}

// ReconcilePortForwards returns one authoritative current-epoch lease per
// allowed session. Existing and partial-retry leases are renewed in place.
func (s *Service) ReconcilePortForwards(ctx context.Context, req *controlv1.ReconcilePortForwardsRequest) (*controlv1.ReconcilePortForwardsResponse, error) {
	epoch, err := s.requireEpoch(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.validateReconcileRequest(req); err != nil {
		return nil, err
	}
	for {
		if err := context.Cause(ctx); err != nil {
			return nil, err
		}
		s.mu.Lock()
		if err := s.syncRequestEpochLocked(epoch); err != nil {
			s.mu.Unlock()
			return nil, err
		}
		revision := s.ownerPolicyRevision
		s.mu.Unlock()
		if revision == math.MaxUint64 {
			return nil, status.Error(codes.ResourceExhausted, "owner policy revision exhausted")
		}

		blockedOwners := s.readBlockedOwners(req.GetActiveSessions())
		now := s.now()
		s.mu.Lock()
		if err := s.syncRequestEpochLocked(epoch); err != nil {
			s.mu.Unlock()
			return nil, err
		}
		if revision != s.ownerPolicyRevision {
			s.mu.Unlock()
			continue
		}
		response := s.reconcilePortForwardsLocked(req, blockedOwners, now)
		s.mu.Unlock()
		return response, nil
	}
}

func (s *Service) readBlockedOwners(activeSessions []*controlv1.ActivePortForward) map[string]bool {
	blockedOwners := make(map[string]bool, len(activeSessions))
	if s.policy == nil {
		return blockedOwners
	}
	for _, active := range activeSessions {
		owner := normalizeOwner(active.GetNormalizedOwner())
		blockedOwners[owner] = s.policy.OwnerBlocked(owner)
	}
	return blockedOwners
}

func (s *Service) reconcilePortForwardsLocked(req *controlv1.ReconcilePortForwardsRequest, blockedOwners map[string]bool, now time.Time) *controlv1.ReconcilePortForwardsResponse {
	s.purgeExpiredLocked(now)
	response := &controlv1.ReconcilePortForwardsResponse{AuthorityEpoch: s.epoch, SnapshotSequence: s.sequence, DeploymentAllowed: s.deploymentAllowed}
	for _, active := range req.GetActiveSessions() {
		owner := normalizeOwner(active.GetNormalizedOwner())
		response.Sessions = append(response.Sessions, s.reconcileOneLocked(req.GetPfInstanceId(), req.GetObservedAuthorityEpoch(), active, now, blockedOwners[owner]))
	}
	return response
}

func (s *Service) validateReconcileRequest(req *controlv1.ReconcilePortForwardsRequest) error {
	if req == nil || !validAuthorityID(req.GetPfInstanceId()) {
		return status.Error(codes.InvalidArgument, "pf_instance_id is required")
	}
	if len(req.GetActiveSessions()) > s.maxActiveSessions {
		return status.Error(codes.ResourceExhausted, "active port-forward reconcile exceeds configured limit")
	}
	for _, active := range req.GetActiveSessions() {
		leaseValid := active != nil && (active.GetLeaseId() == "" || validAuthorityID(active.GetLeaseId()))
		if !leaseValid || !validAuthorityID(active.GetSessionId()) || !validAuthorityOwner(active.GetNormalizedOwner()) {
			return status.Error(codes.InvalidArgument, "active port-forward identity exceeds authority bounds")
		}
	}
	return nil
}

func (s *Service) reconcileOneLocked(instanceID, observedEpoch string, active *controlv1.ActivePortForward, now time.Time, blocked bool) *controlv1.ReconcilePortForwardDecision {
	owner := normalizeOwner(active.GetNormalizedOwner())
	decision := &controlv1.ReconcilePortForwardDecision{SessionId: active.GetSessionId()}
	reason, state := s.admissionReasonLocked(owner, blocked)
	decision.OwnerGeneration = active.GetOwnerGeneration()
	if reason == controlv1.PortForwardPolicyReason_PORT_FORWARD_POLICY_REASON_UNSPECIFIED && state.revoked && active.GetOwnerGeneration() <= state.generation {
		reason = controlv1.PortForwardPolicyReason_PORT_FORWARD_POLICY_REASON_OWNER_GENERATION
		decision.OwnerGeneration = state.generation
	}
	if reason == controlv1.PortForwardPolicyReason_PORT_FORWARD_POLICY_REASON_UNSPECIFIED && active.GetOwnerGeneration() == math.MaxUint64 {
		reason = controlv1.PortForwardPolicyReason_PORT_FORWARD_POLICY_REASON_OWNER_GENERATION
		decision.OwnerGeneration = math.MaxUint64
	}
	current := s.findSessionLeaseLocked(instanceID, active.GetSessionId())
	if reason == controlv1.PortForwardPolicyReason_PORT_FORWARD_POLICY_REASON_UNSPECIFIED && current != nil && current.owner == owner && current.ownerGeneration == active.GetOwnerGeneration() {
		s.observeLeaseGenerationLocked(active.GetOwnerGeneration())
		current.expiresAt = now.Add(s.leaseDuration)
		decision.Decision = controlv1.PortForwardPolicyDecision_PORT_FORWARD_POLICY_DECISION_ALLOW
		decision.LeaseId = current.id
		decision.LeaseExpiresAt = timestamppb.New(current.expiresAt)
		return decision
	}
	if reason == controlv1.PortForwardPolicyReason_PORT_FORWARD_POLICY_REASON_UNSPECIFIED {
		reason = s.missingReconcileLeaseReasonLocked(observedEpoch)
	}
	if reason != controlv1.PortForwardPolicyReason_PORT_FORWARD_POLICY_REASON_UNSPECIFIED {
		s.removeSessionLeasesLocked(instanceID, active.GetSessionId())
		decision.Decision = controlv1.PortForwardPolicyDecision_PORT_FORWARD_POLICY_DECISION_DENY
		decision.Reason = reason
		return decision
	}
	lease := &authorityLease{id: uuid.NewString(), instanceID: instanceID, sessionID: active.GetSessionId(), owner: owner, ownerGeneration: active.GetOwnerGeneration(), expiresAt: now.Add(s.leaseDuration)}
	if !s.reserveSeatLocked(lease) {
		s.removeSessionLeasesLocked(instanceID, active.GetSessionId())
		decision.Decision = controlv1.PortForwardPolicyDecision_PORT_FORWARD_POLICY_DECISION_DENY
		decision.Reason = controlv1.PortForwardPolicyReason_PORT_FORWARD_POLICY_REASON_SEAT_LIMIT
		return decision
	}
	s.observeLeaseGenerationLocked(active.GetOwnerGeneration())
	s.removeSessionLeasesLocked(instanceID, active.GetSessionId())
	s.owners[owner] = state
	s.leases[lease.id] = lease
	decision.Decision = controlv1.PortForwardPolicyDecision_PORT_FORWARD_POLICY_DECISION_ALLOW
	decision.LeaseId = lease.id
	decision.LeaseExpiresAt = timestamppb.New(lease.expiresAt)
	return decision
}

func (s *Service) missingReconcileLeaseReasonLocked(observedEpoch string) controlv1.PortForwardPolicyReason {
	if observedEpoch == s.epoch {
		return controlv1.PortForwardPolicyReason_PORT_FORWARD_POLICY_REASON_LEASE_EXPIRED
	}
	if s.migrationFenced {
		return controlv1.PortForwardPolicyReason_PORT_FORWARD_POLICY_REASON_AUTHORITY_EPOCH
	}
	return controlv1.PortForwardPolicyReason_PORT_FORWARD_POLICY_REASON_UNSPECIFIED
}

func (s *Service) findSessionLeaseLocked(instanceID, sessionID string) *authorityLease {
	for _, lease := range s.leases {
		if lease.instanceID == instanceID && lease.sessionID == sessionID {
			return lease
		}
	}
	return nil
}

// TouchPortForwards renews exact current-epoch leases in one atomic batch.
func (s *Service) TouchPortForwards(ctx context.Context, req *controlv1.TouchPortForwardsRequest) (*controlv1.TouchPortForwardsResponse, error) {
	epoch, err := s.requireEpoch(ctx)
	if err != nil {
		return nil, err
	}
	if req == nil || !validAuthorityID(req.GetPfInstanceId()) || !validAuthorityID(req.GetAuthorityEpoch()) {
		return nil, status.Error(codes.InvalidArgument, "pf_instance_id is required")
	}
	if len(req.GetLeases()) > s.maxActiveSessions {
		return nil, status.Error(codes.ResourceExhausted, "port-forward touch batch exceeds configured limit")
	}
	for _, touch := range req.GetLeases() {
		if touch == nil || !validAuthorityID(touch.GetSessionId()) || !validAuthorityID(touch.GetLeaseId()) {
			return nil, status.Error(codes.InvalidArgument, "port-forward touch identity exceeds authority bounds")
		}
	}
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.syncRequestEpochLocked(epoch); err != nil {
		return nil, err
	}
	s.purgeExpiredLocked(now)
	response := &controlv1.TouchPortForwardsResponse{AuthorityEpoch: s.epoch, Sequence: s.sequence}
	for _, touch := range req.GetLeases() {
		response.Leases = append(response.Leases, s.touchStatusLocked(req, touch, now))
	}
	return response, nil
}

func (s *Service) touchStatusLocked(req *controlv1.TouchPortForwardsRequest, touch *controlv1.PortForwardLeaseTouch, now time.Time) *controlv1.PortForwardLeaseStatus {
	result := &controlv1.PortForwardLeaseStatus{SessionId: touch.GetSessionId(), LeaseId: touch.GetLeaseId()}
	lease := s.leases[touch.GetLeaseId()]
	state := ownerPolicy{}
	if lease != nil {
		state = s.owners[lease.owner]
		result.OwnerGeneration = lease.ownerGeneration
	}
	reason := controlv1.PortForwardPolicyReason_PORT_FORWARD_POLICY_REASON_LEASE_EXPIRED
	if req.GetAuthorityEpoch() != s.epoch {
		reason = controlv1.PortForwardPolicyReason_PORT_FORWARD_POLICY_REASON_AUTHORITY_EPOCH
	} else if s.touchAllowedLocked(req, touch, lease, state) {
		lease.expiresAt = now.Add(s.leaseDuration)
		result.Decision = controlv1.PortForwardPolicyDecision_PORT_FORWARD_POLICY_DECISION_ALLOW
		result.ExpiresAt = timestamppb.New(lease.expiresAt)
		return result
	} else if state.denied {
		reason = controlv1.PortForwardPolicyReason_PORT_FORWARD_POLICY_REASON_USER_BLOCKED
	} else if !s.deploymentAllowed {
		reason = controlv1.PortForwardPolicyReason_PORT_FORWARD_POLICY_REASON_DEPLOYMENT_DISABLED
	} else if lease != nil && state.revoked && touch.GetOwnerGeneration() <= state.generation {
		reason = controlv1.PortForwardPolicyReason_PORT_FORWARD_POLICY_REASON_OWNER_GENERATION
	}
	result.Decision = controlv1.PortForwardPolicyDecision_PORT_FORWARD_POLICY_DECISION_DENY
	result.Reason = reason
	return result
}

func (s *Service) touchAllowedLocked(req *controlv1.TouchPortForwardsRequest, touch *controlv1.PortForwardLeaseTouch, lease *authorityLease, state ownerPolicy) bool {
	return lease != nil && lease.instanceID == req.GetPfInstanceId() && lease.sessionID == touch.GetSessionId() &&
		lease.ownerGeneration == touch.GetOwnerGeneration() && (!state.revoked || touch.GetOwnerGeneration() > state.generation) &&
		!state.denied && s.deploymentAllowed
}

// ReleasePortForward idempotently removes one exact occupancy lease.
func (s *Service) ReleasePortForward(ctx context.Context, req *controlv1.ReleasePortForwardRequest) (*controlv1.ReleasePortForwardResponse, error) {
	epoch, err := s.requireEpoch(ctx)
	if err != nil {
		return nil, err
	}
	if req == nil || !validAuthorityID(req.GetPfInstanceId()) || !validAuthorityID(req.GetAuthorityEpoch()) || !validAuthorityID(req.GetSessionId()) || !validAuthorityID(req.GetLeaseId()) {
		return nil, status.Error(codes.InvalidArgument, "release request is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.syncRequestEpochLocked(epoch); err != nil {
		return nil, err
	}
	response := &controlv1.ReleasePortForwardResponse{AuthorityEpoch: s.epoch, Sequence: s.sequence}
	if req.GetAuthorityEpoch() != s.epoch {
		return response, nil
	}
	lease := s.leases[req.GetLeaseId()]
	if lease == nil || lease.instanceID != req.GetPfInstanceId() || lease.sessionID != req.GetSessionId() {
		return response, nil
	}
	delete(s.leases, lease.id)
	s.releaseSeatLocked(lease.id)
	delete(s.idempotency, idempotencyKey(lease.instanceID, lease.requestID))
	s.pruneOwnerLocked(lease.owner)
	response.Released = true
	return response, nil
}

func (s *Service) snapshotLocked() *controlv1.PortForwardPolicySnapshot {
	// Per-owner state is deliberately reconciled session-by-session. Omitting
	// owner history keeps the mandatory snapshot bounded at maximum session
	// configuration without losing any active deny or generation decision.
	return &controlv1.PortForwardPolicySnapshot{DeploymentAllowed: s.deploymentAllowed, ObservedAt: timestamppb.New(s.now())}
}

// WatchPortForwardPolicy starts every feed with a full current-epoch snapshot.
func (s *Service) WatchPortForwardPolicy(req *controlv1.WatchPortForwardPolicyRequest, stream controlv1.PortForwardAuthorityService_WatchPortForwardPolicyServer) error {
	epoch, err := s.requireEpoch(stream.Context())
	if err != nil {
		return err
	}
	if req == nil || !validAuthorityID(req.GetPfInstanceId()) || len(req.GetAfterAuthorityEpoch()) > maxAuthorityIDBytes {
		return status.Error(codes.InvalidArgument, "bounded pf_instance_id is required")
	}
	sub := &policySubscriber{events: make(chan *controlv1.WatchPortForwardPolicyResponse, s.queueCapacity), invalidated: make(chan struct{})}
	s.mu.Lock()
	if err := s.syncRequestEpochLocked(epoch); err != nil {
		s.mu.Unlock()
		return err
	}
	if s.closed {
		s.mu.Unlock()
		return status.Error(codes.Unavailable, "port-forward authority is shutting down")
	}
	s.subscribers[sub] = struct{}{}
	sub.events <- &controlv1.WatchPortForwardPolicyResponse{AuthorityEpoch: s.epoch, Sequence: s.sequence, EventType: &controlv1.WatchPortForwardPolicyResponse_Snapshot{Snapshot: s.snapshotLocked()}}
	s.mu.Unlock()
	defer s.removeSubscriber(sub)
	sendDone := make(chan error, 1)
	// The writer is the sole Send owner. On overflow or leadership loss the
	// handler returns without joining it; grpc-go transport teardown then
	// unblocks an in-flight Send and the buffered result lets the writer exit.
	go func() {
		for event := range sub.events {
			if err := stream.Send(event); err != nil {
				sendDone <- err
				return
			}
		}
		sendDone <- status.Error(codes.Unavailable, "policy feed requires resync")
	}()
	for {
		select {
		case <-stream.Context().Done():
			return stream.Context().Err()
		case <-sub.invalidated:
			return status.Error(codes.Unavailable, "policy feed requires resync")
		case err := <-sendDone:
			return err
		}
	}
}

func (s *Service) removeSubscriber(sub *policySubscriber) {
	s.mu.Lock()
	if _, exists := s.subscribers[sub]; exists {
		delete(s.subscribers, sub)
		s.closeSubscriberLocked(sub)
	}
	s.mu.Unlock()
}

func (s *Service) closeSubscriberLocked(sub *policySubscriber) {
	close(sub.invalidated)
	close(sub.events)
}

func (s *Service) publishLocked(event isPolicyEvent) {
	s.sequence++
	response := &controlv1.WatchPortForwardPolicyResponse{AuthorityEpoch: s.epoch, Sequence: s.sequence}
	event.apply(response)
	for sub := range s.subscribers {
		select {
		case sub.events <- response:
		default:
			delete(s.subscribers, sub)
			s.closeSubscriberLocked(sub)
		}
	}
}

// isPolicyEvent abstracts generated oneof wrappers without exposing them.
type isPolicyEvent interface {
	apply(*controlv1.WatchPortForwardPolicyResponse)
}

type updateEvent struct {
	value *controlv1.PortForwardPolicyUpdate
}

func (e updateEvent) apply(r *controlv1.WatchPortForwardPolicyResponse) {
	r.EventType = &controlv1.WatchPortForwardPolicyResponse_Update{Update: e.value}
}

type heartbeatEvent struct {
	value *controlv1.PortForwardPolicyHeartbeat
}

func (e heartbeatEvent) apply(r *controlv1.WatchPortForwardPolicyResponse) {
	r.EventType = &controlv1.WatchPortForwardPolicyResponse_Heartbeat{Heartbeat: e.value}
}

func (s *Service) publishHeartbeat() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.epoch == "" {
		return
	}
	s.purgeExpiredLocked(s.now())
	s.publishLocked(heartbeatEvent{value: &controlv1.PortForwardPolicyHeartbeat{ObservedAt: timestamppb.New(s.now())}})
}

var _ controlv1.PortForwardAuthorityServiceServer = (*Service)(nil)
