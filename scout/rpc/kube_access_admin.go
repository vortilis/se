// kube_access_admin.go is the admin half of KubeAccessService:
// every token with its user's lease and what a UserGroups object
// applied, revoke a user's tokens, reset leases,
// extend one user's lease with its groups unchanged, and the kubectl policy
// (defaults, per-cluster overrides, lease and expiry settings) with
// compare-and-swap on the policy document's revision.
//
// A policy write that loosens an expiry (idle days or the absolute lifetime
// longer or off) first runs GC under the stored policy, so a token already
// dead under the old values cannot come back under the new ones.
package rpc

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/catalog"
	sescoutv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/kubeaccess"
	"vortilis.com/vorpilot/internal/enterprise/oidc"
	"vortilis.com/vorpilot/internal/enterprise/visibility"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

func (s *KubeAccessService) requireAdmin(ctx context.Context) (caller, error) {
	c, err := s.callerOf(ctx)
	if err != nil {
		return caller{}, err
	}
	if !s.oidcCfg.IsAdmin(ctx) {
		return caller{}, status.Error(codes.PermissionDenied, "admin access required")
	}
	return c, nil
}

// ListKubeTokens lists every token with its user.
func (s *KubeAccessService) ListKubeTokens(ctx context.Context, _ *sescoutv1.ListKubeTokensRequest) (*sescoutv1.ListKubeTokensResponse, error) {
	if _, err := s.requireAdmin(ctx); err != nil {
		return nil, err
	}
	response := &sescoutv1.ListKubeTokensResponse{}
	settings, settingsErr := s.backend.Policy.Snapshot().Kubectl()
	users := map[string]kubeUserState{}
	for _, token := range s.backend.Reader.AllTokens() {
		out := tokenToProto(token, true)
		state, known := users[token.User]
		if !known {
			state = s.userState(ctx, token.User, settings, settingsErr == nil)
			users[token.User] = state
		}
		out.LeaseExpiresAt, out.GroupsFromObject, out.KubectlDisabled = state.lease, state.fromObject, state.disabled
		response.Tokens = append(response.Tokens, out)
	}
	sortTokens(response.Tokens)
	return response, nil
}

// kubeUserState is what the admin listing shows of a user's grant: the end of
// the live lease (nil when none) and what a UserGroups object
// applied to it.
type kubeUserState struct {
	lease      *timestamppb.Timestamp
	fromObject bool
	disabled   bool
}

// userState reads user's grant; the lease only when settings are loaded.
func (s *KubeAccessService) userState(ctx context.Context, user string, settings visibility.KubectlSettings, withLease bool) kubeUserState {
	grant, err := s.backend.Reader.Grant(ctx, user)
	if err != nil || grant == nil {
		return kubeUserState{}
	}
	state := kubeUserState{fromObject: grant.FromUserGroups(), disabled: grant.Disabled}
	if end, ok := kubeaccess.LeaseEnd(grant, settings); withLease && ok && end.After(s.now()) {
		state.lease = timestamppb.New(end)
	}
	return state
}

// ExtendKubeLease gives one user's lease the policy's full length from now,
// with the groups it already has.
func (s *KubeAccessService) ExtendKubeLease(ctx context.Context, req *sescoutv1.ExtendKubeLeaseRequest) (*sescoutv1.ExtendKubeLeaseResponse, error) {
	admin, err := s.requireAdmin(ctx)
	if err != nil {
		return nil, err
	}
	if req.GetUser() == "" {
		return nil, status.Error(codes.InvalidArgument, "user is required")
	}
	settings, err := s.settings()
	if err != nil {
		return nil, err
	}
	// A lease would not help a user whose object turned kubectl off.
	if grant, err := s.backend.Reader.Grant(ctx, req.GetUser()); err == nil && grant != nil && grant.Disabled {
		return nil, status.Error(codes.FailedPrecondition, "kubectl access is turned off for this user by their UserGroups object; change the object instead")
	}
	until, err := s.backend.Writer.Extend(ctx, req.GetUser(), settings)
	var seat *oidc.SeatError
	switch {
	case errors.Is(err, oidc.ErrUserBlocked):
		return nil, status.Error(codes.FailedPrecondition, "this user is blocked; unblock them first")
	case errors.As(err, &seat) && seat.Hold > 0:
		return nil, status.Error(codes.FailedPrecondition, "this user's seat was just freed; try again in a few minutes")
	case err != nil:
		return nil, writerStatus(err)
	}
	s.log.TypedInfof(logpkg.LogTypeAuth, "kubectl access: %s extended the lease of %s until %s with its groups unchanged",
		admin.user, req.GetUser(), until.Format(time.RFC3339))
	return &sescoutv1.ExtendKubeLeaseResponse{LeaseExpiresAt: timestamppb.New(until)}, nil
}

// RevokeUserKubeTokens revokes every token of a user.
func (s *KubeAccessService) RevokeUserKubeTokens(ctx context.Context, req *sescoutv1.RevokeUserKubeTokensRequest) (*sescoutv1.RevokeUserKubeTokensResponse, error) {
	admin, err := s.requireAdmin(ctx)
	if err != nil {
		return nil, err
	}
	if req.GetUser() == "" {
		return nil, status.Error(codes.InvalidArgument, "user is required")
	}
	revoked, err := s.backend.Writer.RevokeUser(ctx, req.GetUser())
	if err != nil {
		return nil, writerStatus(err)
	}
	s.log.TypedInfof(logpkg.LogTypeAuth, "kubectl access: %s revoked %d tokens of %s", admin.user, revoked, req.GetUser())
	return &sescoutv1.RevokeUserKubeTokensResponse{Revoked: int32(revoked)}, nil
}

// ResetKubeLeases ends one user's lease or everyone's.
func (s *KubeAccessService) ResetKubeLeases(ctx context.Context, req *sescoutv1.ResetKubeLeasesRequest) (*sescoutv1.ResetKubeLeasesResponse, error) {
	admin, err := s.requireAdmin(ctx)
	if err != nil {
		return nil, err
	}
	if (req.GetUser() == "") == !req.GetAll() {
		return nil, status.Error(codes.InvalidArgument, "set exactly one of user and all")
	}
	if req.GetUser() != "" {
		if err := s.backend.Writer.ResetLease(ctx, req.GetUser()); err != nil {
			return nil, writerStatus(err)
		}
		s.log.TypedInfof(logpkg.LogTypeAuth, "kubectl access: %s reset the lease of %s", admin.user, req.GetUser())
		return &sescoutv1.ResetKubeLeasesResponse{}, nil
	}
	snapshot := s.backend.Policy.Snapshot()
	settings, err := snapshot.Kubectl()
	if err != nil {
		return nil, status.Error(codes.Unavailable, "the kubectl access policy is not available yet")
	}
	settings = cloneSettings(settings)
	settings.LeaseResetBefore = s.now().UTC()
	if _, err := s.backend.Policy.SetKubectl(ctx, settings, snapshot.Revision()); err != nil {
		return nil, policyWriteStatus(err)
	}
	s.log.TypedInfof(logpkg.LogTypeAuth, "kubectl access: %s reset every lease", admin.user)
	return &sescoutv1.ResetKubeLeasesResponse{}, nil
}

// GetKubectlPolicy returns the policy and the rule of every catalog member.
// An invalid stored section reads as the defaults with unreadable set, so an
// admin can replace it: until then kubectl is closed to everyone.
func (s *KubeAccessService) GetKubectlPolicy(ctx context.Context, _ *sescoutv1.GetKubectlPolicyRequest) (*sescoutv1.GetKubectlPolicyResponse, error) {
	if _, err := s.requireAdmin(ctx); err != nil {
		return nil, err
	}
	snapshot := s.backend.Policy.Snapshot()
	if !snapshot.Loaded() {
		return nil, status.Error(codes.Unavailable, "the policy is not loaded yet")
	}
	settings, unreadable := snapshot.Kubectl()
	if unreadable != nil {
		settings = visibility.DefaultKubectlSettings()
	}
	members, ready, err := s.backend.Catalog.AdminMembers()
	if err != nil || !ready {
		return nil, status.Error(codes.Unavailable, "the cluster catalog is not ready")
	}
	response := &sescoutv1.GetKubectlPolicyResponse{
		Revision: snapshot.Revision(), Policy: kubectlPolicyToProto(settings), LeaseCapHours: int32(s.backend.Rules.Cap()),
		Unreadable: unreadable != nil,
	}
	for _, member := range members {
		key := kubeMemberKey(member.Key, member.Provider)
		if stored, ok := settings.Clusters[member.Key]; ok && stored.Provider != key.Provider {
			// Written for the other connection of an rc-* id: it does not
			// apply, and a Get → Set round trip would rewrite it for this one.
			delete(response.Policy.Overrides, member.Key)
		}
		rule, explicit := settings.RuleFor(key)
		row := &sescoutv1.KubectlClusterRow{
			ClusterId: member.Key, DisplayName: member.DisplayName, Provider: member.Provider,
			Rule: ruleToProto(rule), Explicit: explicit,
		}
		row.Unsupported, row.UnsupportedReason = s.unsupported(key)
		response.Clusters = append(response.Clusters, row)
	}
	return response, nil
}

// SetKubectlPolicy replaces the policy with compare-and-swap.
func (s *KubeAccessService) SetKubectlPolicy(ctx context.Context, req *sescoutv1.SetKubectlPolicyRequest) (*sescoutv1.SetKubectlPolicyResponse, error) {
	admin, err := s.requireAdmin(ctx)
	if err != nil {
		return nil, err
	}
	members, ready, err := s.backend.Catalog.AdminMembers()
	if err != nil || !ready {
		return nil, status.Error(codes.Unavailable, "the cluster catalog is not ready")
	}
	snapshot := s.backend.Policy.Snapshot()
	// The GC below runs under the local snapshot's values: they must be the
	// ones the write replaces, or a loosening could revive tokens that a
	// newer stored policy already treats as dead.
	if snapshot.Revision() != req.GetExpectedRevision() {
		return nil, status.Error(codes.Aborted, "the policy changed meanwhile; reload and try again")
	}
	current, currentErr := snapshot.Kubectl()
	next, err := kubectlPolicyFromProto(req.GetPolicy(), members)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if currentErr == nil {
		keepAbsentClusterRules(next.Clusters, current.Clusters, members)
		next.LeaseResetBefore = current.LeaseResetBefore
		if loosensExpiry(current, next) {
			if _, _, err := s.backend.Writer.Collect(ctx, current); err != nil {
				s.log.TypedErrorf(logpkg.LogTypeAuth, "kubectl access: GC before loosening the policy failed: %v", err)
				return nil, status.Error(codes.Unavailable, "removing tokens expired under the current policy failed; try again")
			}
		}
	} else {
		// The stored rules cannot be read, a reset of every lease among them:
		// the leases it ended must not come back to life with the new rules.
		next.LeaseResetBefore = s.now().UTC()
	}
	revision, err := s.backend.Policy.SetKubectl(ctx, next, req.GetExpectedRevision())
	if err != nil {
		return nil, policyWriteStatus(err)
	}
	s.log.TypedInfof(logpkg.LogTypeAuth, "kubectl access: %s changed the kubectl policy", admin.user)
	return &sescoutv1.SetKubectlPolicyResponse{Revision: revision}, nil
}

// keepAbsentClusterRules carries the stored rules that apply to no catalog
// member now into next: the request does not say anything about them. A
// kubeconfig context may be away for a rotation: losing its "off" would hand
// it to the default when it comes back, as with the visibility entries, which
// outlive their cluster too. They go with a removed agent registration
// (visibility.Store.DeleteIf) or the reset of the orphan row that shows them.
// A new rule for an id replaces the one of its other connection.
func keepAbsentClusterRules(next, current map[string]visibility.KubectlClusterRule, members []catalog.AdminMember) {
	providers := make(map[string]visibility.Provider, len(members))
	for _, member := range members {
		providers[member.Key] = kubeMemberKey(member.Key, member.Provider).Provider
	}
	for id, rule := range current {
		if provider, present := providers[id]; present && provider == rule.Provider {
			continue
		}
		if _, replaced := next[id]; !replaced {
			next[id] = rule
		}
	}
}

// loosensExpiry reports a write that makes idle or absolute expiry longer or
// switches it off.
func loosensExpiry(current, next visibility.KubectlSettings) bool {
	longer := func(old, new int) bool { return old > 0 && (new == 0 || new > old) }
	return longer(current.IdleDays, next.IdleDays) || longer(current.MaxLifetimeDays, next.MaxLifetimeDays)
}

func policyWriteStatus(err error) error {
	switch {
	case errors.Is(err, visibility.ErrRevisionMismatch):
		return status.Error(codes.Aborted, "the policy changed meanwhile; reload and try again")
	case errors.Is(err, visibility.ErrInvalidKubectlPolicy):
		return status.Error(codes.InvalidArgument, err.Error())
	case errors.Is(err, visibility.ErrDocumentUnreadable):
		return status.Error(codes.FailedPrecondition, "the stored policy document is unreadable")
	case errors.Is(err, visibility.ErrDocumentTooLarge):
		return status.Error(codes.ResourceExhausted, err.Error())
	default:
		return status.Error(codes.Unavailable, "writing the policy failed")
	}
}

func sortTokens(tokens []*sescoutv1.KubeToken) {
	sort.Slice(tokens, func(i, j int) bool {
		if tokens[i].GetUser() != tokens[j].GetUser() {
			return tokens[i].GetUser() < tokens[j].GetUser()
		}
		return tokens[i].GetCreatedAt().AsTime().Before(tokens[j].GetCreatedAt().AsTime())
	})
}

// --- conversions -------------------------------------------------------------

func ruleToProto(rule visibility.KubectlRule) *sescoutv1.KubectlRule {
	if rule.Off {
		return &sescoutv1.KubectlRule{Mode: sescoutv1.KubectlMode_KUBECTL_MODE_OFF}
	}
	out := &sescoutv1.KubectlRule{Groups: rule.Policy.Groups}
	switch rule.Policy.Mode {
	case visibility.ModeAdminOnly:
		out.Mode = sescoutv1.KubectlMode_KUBECTL_MODE_ADMIN_ONLY
	case visibility.ModeGroups:
		out.Mode = sescoutv1.KubectlMode_KUBECTL_MODE_GROUPS
	case visibility.ModeAllAuthenticated:
		out.Mode = sescoutv1.KubectlMode_KUBECTL_MODE_ALL_AUTHENTICATED
	}
	return out
}

func ruleFromProto(rule *sescoutv1.KubectlRule) (visibility.KubectlRule, error) {
	switch rule.GetMode() {
	case sescoutv1.KubectlMode_KUBECTL_MODE_OFF:
		return visibility.KubectlRule{Off: true}, nil
	case sescoutv1.KubectlMode_KUBECTL_MODE_ADMIN_ONLY:
		return visibility.KubectlRule{Policy: visibility.Policy{Mode: visibility.ModeAdminOnly, Groups: rule.GetGroups()}}, nil
	case sescoutv1.KubectlMode_KUBECTL_MODE_GROUPS:
		return visibility.KubectlRule{Policy: visibility.Policy{Mode: visibility.ModeGroups, Groups: rule.GetGroups()}}, nil
	case sescoutv1.KubectlMode_KUBECTL_MODE_ALL_AUTHENTICATED:
		return visibility.KubectlRule{Policy: visibility.Policy{Mode: visibility.ModeAllAuthenticated, Groups: rule.GetGroups()}}, nil
	default:
		return visibility.KubectlRule{}, errors.New("a kubectl rule needs a mode")
	}
}

func kubectlPolicyToProto(settings visibility.KubectlSettings) *sescoutv1.KubectlPolicy {
	out := &sescoutv1.KubectlPolicy{
		DirectDefault:       ruleToProto(settings.Defaults[visibility.ProviderDirect]),
		AgentDefault:        ruleToProto(settings.Defaults[visibility.ProviderAgent]),
		Overrides:           make(map[string]*sescoutv1.KubectlRule, len(settings.Clusters)),
		LeaseHours:          int32(settings.LeaseHours),
		IdleDays:            int32(settings.IdleDays),
		MaxLifetimeDays:     int32(settings.MaxLifetimeDays),
		ContextPrefix:       settings.ContextPrefix,
		LeaseRenewalDefault: renewalModeToProto(settings.LeaseRenewal.ModeFor("")),
		LeaseRenewalUsers:   make(map[string]sescoutv1.LeaseRenewalMode, len(settings.LeaseRenewal.Users)),
	}
	if settings.LeaseRenewal.Default != "" {
		out.LeaseRenewalDefault = renewalModeToProto(settings.LeaseRenewal.Default)
	}
	for user, mode := range settings.LeaseRenewal.Users {
		out.LeaseRenewalUsers[user] = renewalModeToProto(mode)
	}
	for id, override := range settings.Clusters {
		out.Overrides[id] = ruleToProto(override.Rule)
	}
	return out
}

// kubectlPolicyFromProto converts a requested policy; an override's provider
// is the member's, and an override of a cluster that is not in the catalog is
// ignored: the stored one stays (keepAbsentClusterRules).
func kubectlPolicyFromProto(policy *sescoutv1.KubectlPolicy, members []catalog.AdminMember) (visibility.KubectlSettings, error) {
	if policy == nil {
		return visibility.KubectlSettings{}, errors.New("policy is required")
	}
	direct, err := ruleFromProto(policy.GetDirectDefault())
	if err != nil {
		return visibility.KubectlSettings{}, err
	}
	agent, err := ruleFromProto(policy.GetAgentDefault())
	if err != nil {
		return visibility.KubectlSettings{}, err
	}
	providers := make(map[string]pbv1.ClusterProvider, len(members))
	for _, member := range members {
		providers[member.Key] = member.Provider
	}
	settings := visibility.KubectlSettings{
		Defaults:        map[visibility.Provider]visibility.KubectlRule{visibility.ProviderDirect: direct, visibility.ProviderAgent: agent},
		Clusters:        make(map[string]visibility.KubectlClusterRule, len(policy.GetOverrides())),
		LeaseHours:      int(policy.GetLeaseHours()),
		IdleDays:        int(policy.GetIdleDays()),
		MaxLifetimeDays: int(policy.GetMaxLifetimeDays()),
		ContextPrefix:   policy.GetContextPrefix(),
	}
	renewal, err := leaseRenewalFromProto(policy.GetLeaseRenewalDefault(), policy.GetLeaseRenewalUsers())
	if err != nil {
		return visibility.KubectlSettings{}, err
	}
	settings.LeaseRenewal = renewal
	for id, override := range policy.GetOverrides() {
		provider, member := providers[id]
		if !member {
			// The cluster left the catalog (a kubeconfig context removed);
			// GetKubectlPolicy still returns its override, without the
			// provider it was written for. A Get → Set round trip must
			// succeed, so it is skipped here and not refused.
			continue
		}
		rule, err := ruleFromProto(override)
		if err != nil {
			return visibility.KubectlSettings{}, err
		}
		settings.Clusters[id] = visibility.KubectlClusterRule{Provider: kubeMemberKey(id, provider).Provider, Rule: rule}
	}
	return settings, settings.Validate()
}

// cloneSettings copies the maps of settings read from a snapshot (shared).
func cloneSettings(settings visibility.KubectlSettings) visibility.KubectlSettings {
	out := settings
	out.Defaults = make(map[visibility.Provider]visibility.KubectlRule, len(settings.Defaults))
	for provider, rule := range settings.Defaults {
		out.Defaults[provider] = rule
	}
	out.Clusters = make(map[string]visibility.KubectlClusterRule, len(settings.Clusters))
	for id, rule := range settings.Clusters {
		out.Clusters[id] = rule
	}
	out.LeaseRenewal.Users = make(map[string]visibility.RenewalMode, len(settings.LeaseRenewal.Users))
	for user, mode := range settings.LeaseRenewal.Users {
		out.LeaseRenewal.Users[user] = mode
	}
	return out
}

func renewalModeToProto(mode visibility.RenewalMode) sescoutv1.LeaseRenewalMode {
	if mode == visibility.RenewalKubectlUse {
		return sescoutv1.LeaseRenewalMode_LEASE_RENEWAL_MODE_KUBECTL_USE
	}
	return sescoutv1.LeaseRenewalMode_LEASE_RENEWAL_MODE_SIGN_IN
}

// leaseRenewalFromProto converts the requested modes: the default may be
// UNSPECIFIED (sign-in), an entry may not; names are normalized, and two that
// normalize alike must agree.
func leaseRenewalFromProto(defaultMode sescoutv1.LeaseRenewalMode, users map[string]sescoutv1.LeaseRenewalMode) (visibility.LeaseRenewal, error) {
	out := visibility.LeaseRenewal{Default: visibility.RenewalSignIn, Users: make(map[string]visibility.RenewalMode, len(users))}
	switch defaultMode {
	case sescoutv1.LeaseRenewalMode_LEASE_RENEWAL_MODE_UNSPECIFIED, sescoutv1.LeaseRenewalMode_LEASE_RENEWAL_MODE_SIGN_IN:
	case sescoutv1.LeaseRenewalMode_LEASE_RENEWAL_MODE_KUBECTL_USE:
		out.Default = visibility.RenewalKubectlUse
	default:
		return visibility.LeaseRenewal{}, errors.New("unknown lease renewal default")
	}
	for user, mode := range users {
		var renewal visibility.RenewalMode
		switch mode {
		case sescoutv1.LeaseRenewalMode_LEASE_RENEWAL_MODE_SIGN_IN:
			renewal = visibility.RenewalSignIn
		case sescoutv1.LeaseRenewalMode_LEASE_RENEWAL_MODE_KUBECTL_USE:
			renewal = visibility.RenewalKubectlUse
		default:
			return visibility.LeaseRenewal{}, fmt.Errorf("the lease renewal of %q needs a mode", user)
		}
		key := visibility.NormalizeRenewalUser(user)
		if previous, seen := out.Users[key]; seen && previous != renewal {
			return visibility.LeaseRenewal{}, fmt.Errorf("the lease renewal of %q is set twice with different modes", key)
		}
		out.Users[key] = renewal
	}
	return out, nil
}
