// cluster_visibility.go implements scout.v1.ClusterVisibilityService, the
// OIDC-admin API of the cluster catalog visibility policy:
// GetClusterVisibility lists the effective policy of every catalog member plus
// orphan document entries, SetClusterVisibility sets or resets one cluster's
// entry with compare-and-swap on the Secret revision, and
// BulkSetClusterVisibility does the same for many clusters in one write
// (cluster_visibility_bulk.go). SetDefaultClusterVisibility sets the policy of
// the clusters without an entry (cluster_visibility_default.go).
//
// The service is registered on every main Scout of VorPilot Server (Desktop and
// Server CE do not register it), but it only works where the catalog runs (every
// VorPilot Server inside a cluster); the wiring installs the policy store and
// the catalog through SetBackend. Without them every call is
// FailedPrecondition, and that check runs before the admin check so a non-admin
// learns nothing more than an admin.
//
// Order of the checks: no backend →
// FailedPrecondition; not an admin → PermissionDenied; request shape →
// InvalidArgument; policy not loaded → Unavailable; catalog not running or a
// source not ready yet → Unavailable (a partial view would show agent entries
// as orphans); unreadable local document → FailedPrecondition (before
// NotFound and Aborted, which an unreadable document cannot answer
// truthfully); then NotFound, policy validation and the store's CAS.
//
// Package rpc holds the hub's gRPC services that VorPilot Server adds to the
// core's, one file or more each: cluster visibility, kubectl access, the
// caller's session, the seats, the hub's settings and its chart sources.
package rpc

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync/atomic"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/catalog"
	sescoutv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/oidcconfig"
	"vortilis.com/vorpilot/internal/enterprise/visibility"
	"vortilis.com/vorpilot/internal/identity"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// ClusterVisibilityStore is the slice of *visibility.Store the admin API uses:
// the pod-local snapshot for reads and the CAS writes of one or many clusters
// and of the default. Snapshot never returns nil (a not-loaded snapshot
// instead).
type ClusterVisibilityStore interface {
	Snapshot() *visibility.Snapshot
	SetMany(ctx context.Context, changes []visibility.ClusterChange, expectedRevision string) (string, error)
	SetDefault(ctx context.Context, change visibility.DefaultChange, expectedRevision string) (string, error)
}

// ClusterVisibilityCatalog is the slice of *catalog.Catalog the admin API
// uses: the admin-complete member set and whether both sources delivered it.
type ClusterVisibilityCatalog interface {
	AdminMembers() (members []catalog.AdminMember, allSourcesReady bool, err error)
}

// clusterVisibilityBackend is installed as one pointer so a request never
// sees a store without its catalog.
type clusterVisibilityBackend struct {
	store   ClusterVisibilityStore
	catalog ClusterVisibilityCatalog
}

// ClusterVisibilityService serves the visibility admin API.
type ClusterVisibilityService struct {
	sescoutv1.UnimplementedClusterVisibilityServiceServer
	oidcCfg *oidcconfig.Config
	logger  *logpkg.Logger
	backend atomic.Pointer[clusterVisibilityBackend]
}

// NewClusterVisibilityService builds the service without a backend: until
// SetBackend every call answers FailedPrecondition. oidcCfg may be nil (a
// Server Scout without the OIDC guard): nobody is an admin there, and the
// missing backend answers first anyway.
func NewClusterVisibilityService(oidcCfg *oidcconfig.Config, logger *logpkg.Logger) (*ClusterVisibilityService, error) {
	if logger == nil {
		return nil, errors.New("cluster visibility service: logger is required")
	}
	return &ClusterVisibilityService{oidcCfg: oidcCfg, logger: logger}, nil
}

// SetBackend installs the policy store and the catalog (production: the pod's
// *visibility.Store and the leader's *catalog.Catalog). Both must be non-nil
// untyped values; passing either as nil removes the backend. Safe to call at
// any time; requests in flight keep the backend they started with.
func (s *ClusterVisibilityService) SetBackend(store ClusterVisibilityStore, cat ClusterVisibilityCatalog) {
	if store == nil || cat == nil {
		s.backend.Store(nil)
		return
	}
	s.backend.Store(&clusterVisibilityBackend{store: store, catalog: cat})
}

// GetClusterVisibility lists every catalog member with its effective policy,
// then the orphan entries of the document.
func (s *ClusterVisibilityService) GetClusterVisibility(ctx context.Context, _ *sescoutv1.GetClusterVisibilityRequest) (*sescoutv1.GetClusterVisibilityResponse, error) {
	backend, err := s.requireBackend()
	if err != nil {
		return nil, err
	}
	if err := s.requireAdmin(ctx); err != nil {
		return nil, err
	}
	view, err := backend.view()
	if err != nil {
		return nil, err
	}
	return &sescoutv1.GetClusterVisibilityResponse{
		Revision: view.snapshot.Revision(), Clusters: view.entries(), DefaultPolicy: defaultToProto(view.snapshot.Default()),
	}, nil
}

// SetClusterVisibility sets or resets one cluster's policy. Every call that
// reaches a deployment with a backend is audited, refusals included.
func (s *ClusterVisibilityService) SetClusterVisibility(ctx context.Context, request *sescoutv1.SetClusterVisibilityRequest) (*sescoutv1.SetClusterVisibilityResponse, error) {
	backend, err := s.requireBackend()
	if err != nil {
		return nil, err
	}
	response, err := s.set(ctx, backend, request)
	s.auditSet(ctx, request, response, err)
	return response, err
}

func (s *ClusterVisibilityService) set(ctx context.Context, backend *clusterVisibilityBackend, request *sescoutv1.SetClusterVisibilityRequest) (*sescoutv1.SetClusterVisibilityResponse, error) {
	if err := s.requireAdmin(ctx); err != nil {
		return nil, err
	}
	clusterID := request.GetClusterId()
	if clusterID == "" {
		return nil, status.Error(codes.InvalidArgument, "cluster_id is required")
	}
	reset := request.GetResetToDefault()
	if reset == (request.GetPolicy() != nil) {
		return nil, status.Error(codes.InvalidArgument, "exactly one of policy and reset_to_default is required")
	}
	view, err := backend.view()
	if err != nil {
		return nil, err
	}
	if !view.qualifies(clusterID, reset) {
		if reset {
			return nil, status.Errorf(codes.NotFound, "cluster %q is neither in the catalog nor in the visibility policy", clusterID)
		}
		return nil, status.Errorf(codes.NotFound, "cluster %q is not in the cluster catalog", clusterID)
	}
	change, entry, err := view.plan(clusterID, reset, request.GetPolicy())
	if err != nil {
		return nil, err
	}
	if request.GetClusterGone() {
		if change, err = view.forget(clusterID, reset); err != nil {
			return nil, err
		}
	}
	revision, err := backend.store.SetMany(ctx, []visibility.ClusterChange{{ClusterID: clusterID, Change: change}}, request.GetExpectedRevision())
	if err != nil {
		return nil, visibilityWriteStatus(err)
	}
	return &sescoutv1.SetClusterVisibilityResponse{Revision: revision, Entry: entry}, nil
}

// qualifies: a policy is for catalog members only, a reset for any id the
// catalog or the document holds.
func (v visibilityView) qualifies(clusterID string, reset bool) bool {
	if _, isMember := v.member(clusterID); isMember {
		return true
	}
	if !reset {
		return false
	}
	_, recorded := v.snapshot.Lookup(clusterID)
	_, hasRule := v.kubectlRules()[clusterID]
	return recorded || hasRule
}

// kubectlRules are the clusters' own kubectl rules; none while the section
// cannot be read.
func (v visibilityView) kubectlRules() map[string]visibility.KubectlClusterRule {
	settings, err := v.snapshot.Kubectl()
	if err != nil {
		return nil
	}
	return settings.Clusters
}

// plan builds one qualifying cluster's change and the row it leaves. The row
// is built from what is written rather than re-read after the write: the
// local snapshot may not have it yet (non-numeric revisions wait for the
// watch). A reset of an id that is not a member leaves only cluster_id.
func (v visibilityView) plan(clusterID string, reset bool, requested *sescoutv1.ClusterVisibilityPolicy) (visibility.Change, *sescoutv1.ClusterVisibilityEntry, error) {
	member, isMember := v.member(clusterID)
	entry := &sescoutv1.ClusterVisibilityEntry{ClusterId: clusterID}
	change := visibility.Reset()
	var written visibility.Policy
	if !reset {
		var err error
		if change, written, err = assignChange(member, requested); err != nil {
			return visibility.Change{}, nil, err
		}
	}
	if isMember {
		entry.DisplayName, entry.Provider = member.DisplayName, member.Provider
		if reset {
			provider, _ := visibilityProvider(member.Provider)
			entry.Policy = policyToProto(v.snapshot.DefaultFor(provider))
		} else {
			entry.Policy, entry.Explicit = policyToProto(written), true
		}
	}
	return change, entry, nil
}

// forget is the reset of a cluster the admin was shown as gone. The store's
// revision does not move with the catalog, so a cluster that came back since is
// a conflict of its own.
func (v visibilityView) forget(clusterID string, reset bool) (visibility.Change, error) {
	if !reset {
		return visibility.Change{}, status.Error(codes.InvalidArgument, "only a reset can be of a cluster that is gone")
	}
	if _, isMember := v.member(clusterID); isMember {
		return visibility.Change{}, status.Errorf(codes.Aborted, "cluster %q is back in the catalog; nothing was changed", clusterID)
	}
	return visibility.Forget(), nil
}

// assignChange builds the write of policy for a catalog member. The provider
// is the member's, never the caller's: a policy written for a direct context
// must not apply to an agent that later takes the id (and vice versa).
func assignChange(member catalog.AdminMember, requested *sescoutv1.ClusterVisibilityPolicy) (visibility.Change, visibility.Policy, error) {
	provider, ok := visibilityProvider(member.Provider)
	if !ok {
		return visibility.Change{}, visibility.Policy{}, status.Errorf(codes.Internal, "catalog member %q has no provider", member.Key)
	}
	policy, err := policyFromProto(requested)
	if err != nil {
		return visibility.Change{}, visibility.Policy{}, status.Error(codes.InvalidArgument, err.Error())
	}
	entry := visibility.Entry{Provider: provider, Policy: policy}
	agentShaped := catalog.IsAgentKey(member.Key)
	if err := entry.Validate(agentShaped); err != nil {
		return visibility.Change{}, visibility.Policy{}, status.Error(codes.InvalidArgument, err.Error())
	}
	return visibility.Assign(entry, agentShaped), policy, nil
}

// auditSet records every Set attempt at LogTypeAuth: who, which cluster,
// what was asked and how it ended.
func (s *ClusterVisibilityService) auditSet(ctx context.Context, request *sescoutv1.SetClusterVisibilityRequest, response *sescoutv1.SetClusterVisibilityResponse, err error) {
	requested := "reset"
	if !request.GetResetToDefault() {
		requested = request.GetPolicy().GetMode().String()
	}
	fields := map[string]any{
		"admin": identity.UserFromContext(ctx), "cluster_id": request.GetClusterId(), "mode": requested,
		"groups": len(request.GetPolicy().GetGroups()), "expected_revision": request.GetExpectedRevision(),
		"result": status.Code(err).String(),
	}
	if err != nil {
		fields["error"] = status.Convert(err).Message()
		s.logger.TypedWithFields(logpkg.LogTypeAuth, fields).Warn("Cluster visibility change refused")
		return
	}
	fields["revision"] = response.GetRevision()
	s.logger.TypedWithFields(logpkg.LogTypeAuth, fields).Info("Cluster visibility changed")
}

func (s *ClusterVisibilityService) requireBackend() (*clusterVisibilityBackend, error) {
	backend := s.backend.Load()
	if backend == nil {
		return nil, status.Error(codes.FailedPrecondition,
			"cluster visibility is not available on this deployment: it needs the cluster catalog (VorPilot Server)")
	}
	return backend, nil
}

func (s *ClusterVisibilityService) requireAdmin(ctx context.Context) error {
	if !s.oidcCfg.IsAdmin(ctx) {
		return status.Error(codes.PermissionDenied, "admin access required")
	}
	return nil
}

// visibilityView is one consistent read: a loaded, readable snapshot and the
// complete member set (sorted by key, as AdminMembers returns it).
type visibilityView struct {
	snapshot *visibility.Snapshot
	members  []catalog.AdminMember
}

// view applies the state checks shared by Get and Set, in contract order.
func (b *clusterVisibilityBackend) view() (visibilityView, error) {
	snapshot := b.store.Snapshot()
	if !snapshot.Loaded() {
		return visibilityView{}, status.Error(codes.Unavailable, visibility.ErrVisibilityNotLoaded.Error())
	}
	members, ready, err := b.catalog.AdminMembers()
	if err != nil {
		return visibilityView{}, catalog.ToStatus(err)
	}
	if !ready {
		return visibilityView{}, status.Error(codes.Unavailable, "cluster catalog has not loaded every cluster source yet")
	}
	if err := snapshot.Unreadable(); err != nil {
		return visibilityView{}, unreadableStatus(err)
	}
	return visibilityView{snapshot: snapshot, members: members}, nil
}

func (v visibilityView) member(clusterID string) (catalog.AdminMember, bool) {
	index := sort.Search(len(v.members), func(i int) bool { return v.members[i].Key >= clusterID })
	if index < len(v.members) && v.members[index].Key == clusterID {
		return v.members[index], true
	}
	return catalog.AdminMember{}, false
}

// entries renders members with their effective policy, then the orphans: a
// document entry with no member, or a valid entry of the other provider of a
// member's id (it applies to nobody now). An invalid entry of a member's id is
// not an orphan: it closes that member (admin-only, invalid). A kubectl rule
// without a member is an orphan too, on the row of its entry or on its own: it
// is kept for a cluster that is only away, and here an admin can remove it.
func (v visibilityView) entries() []*sescoutv1.ClusterVisibilityEntry {
	recorded := v.snapshot.Entries()
	rules := v.kubectlRules()
	out := make([]*sescoutv1.ClusterVisibilityEntry, 0, len(v.members)+len(recorded))
	for _, member := range v.members {
		effective := v.snapshot.Effective(memberKey(member))
		out = append(out, &sescoutv1.ClusterVisibilityEntry{
			ClusterId: member.Key, DisplayName: member.DisplayName, Provider: member.Provider,
			Policy: policyToProto(effective.Policy), Explicit: effective.Explicit, Invalid: effective.Invalid,
		})
	}
	for _, entry := range recorded {
		member, isMember := v.member(entry.ClusterID)
		if isMember && !v.snapshot.Effective(memberKey(member)).Mismatched {
			continue
		}
		row := orphanEntry(entry)
		if rule, ok := rules[entry.ClusterID]; ok && !isMember {
			row.KubectlRule = ruleToProto(rule.Rule)
		}
		out = append(out, row)
	}
	for id, rule := range rules {
		_, isMember := v.member(id)
		_, hasEntry := v.snapshot.Lookup(id)
		if isMember || hasEntry {
			continue
		}
		out = append(out, &sescoutv1.ClusterVisibilityEntry{
			ClusterId: id, Provider: protoProvider(rule.Provider), Orphan: true, KubectlRule: ruleToProto(rule.Rule),
			Policy: policyToProto(v.snapshot.DefaultFor(rule.Provider)),
		})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].GetClusterId() != out[j].GetClusterId() {
			return out[i].GetClusterId() < out[j].GetClusterId()
		}
		return !out[i].GetOrphan() && out[j].GetOrphan()
	})
	return out
}

// orphanEntry shows a recorded entry as written: its provider and policy, or
// admin-only with invalid=true when it is invalid for its id (it would close
// a cluster that comes back under that id).
func orphanEntry(entry visibility.RecordedEntry) *sescoutv1.ClusterVisibilityEntry {
	valid := entry.Err == nil && entry.Entry.Validate(catalog.IsAgentKey(entry.ClusterID)) == nil
	policy := visibility.AdminOnly()
	if valid {
		policy = entry.Entry.Policy
	}
	return &sescoutv1.ClusterVisibilityEntry{
		ClusterId: entry.ClusterID, Provider: protoProvider(entry.Entry.Provider), Policy: policyToProto(policy),
		Explicit: valid, Orphan: true, Invalid: !valid,
	}
}

// memberKey is the decision key of a member, with the same traits the
// catalog's viewers use (catalog.policyKey). An unknown provider yields a key
// whose effective policy is admin-only.
func memberKey(member catalog.AdminMember) visibility.Key {
	provider, _ := visibilityProvider(member.Provider)
	return visibility.Key{ID: member.Key, Provider: provider, AgentShaped: catalog.IsAgentKey(member.Key)}
}

func visibilityProvider(provider pbv1.ClusterProvider) (visibility.Provider, bool) {
	switch provider {
	case pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT:
		return visibility.ProviderDirect, true
	case pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE:
		return visibility.ProviderAgent, true
	default:
		return "", false
	}
}

func protoProvider(provider visibility.Provider) pbv1.ClusterProvider {
	switch provider {
	case visibility.ProviderDirect:
		return pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT
	case visibility.ProviderAgent:
		return pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE
	default:
		return pbv1.ClusterProvider_CLUSTER_PROVIDER_UNSPECIFIED
	}
}

// policyFromProto converts a requested policy. UNSPECIFIED and unknown enum
// numbers are rejected: an unset mode must never fall back to anything.
func policyFromProto(policy *sescoutv1.ClusterVisibilityPolicy) (visibility.Policy, error) {
	var mode visibility.Mode
	switch policy.GetMode() {
	case sescoutv1.ClusterVisibilityMode_CLUSTER_VISIBILITY_MODE_ALL_AUTHENTICATED:
		mode = visibility.ModeAllAuthenticated
	case sescoutv1.ClusterVisibilityMode_CLUSTER_VISIBILITY_MODE_GROUPS:
		mode = visibility.ModeGroups
	case sescoutv1.ClusterVisibilityMode_CLUSTER_VISIBILITY_MODE_ADMIN_ONLY:
		mode = visibility.ModeAdminOnly
	default:
		return visibility.Policy{}, fmt.Errorf("%w: policy mode %s", visibility.ErrInvalidPolicy, policy.GetMode())
	}
	return visibility.Policy{Mode: mode, Groups: append([]string(nil), policy.GetGroups()...)}, nil
}

// policyToProto copies the groups: snapshot groups are shared and immutable.
func policyToProto(policy visibility.Policy) *sescoutv1.ClusterVisibilityPolicy {
	var mode sescoutv1.ClusterVisibilityMode
	switch policy.Mode {
	case visibility.ModeAllAuthenticated:
		mode = sescoutv1.ClusterVisibilityMode_CLUSTER_VISIBILITY_MODE_ALL_AUTHENTICATED
	case visibility.ModeGroups:
		mode = sescoutv1.ClusterVisibilityMode_CLUSTER_VISIBILITY_MODE_GROUPS
	case visibility.ModeAdminOnly:
		mode = sescoutv1.ClusterVisibilityMode_CLUSTER_VISIBILITY_MODE_ADMIN_ONLY
	}
	return &sescoutv1.ClusterVisibilityPolicy{Mode: mode, Groups: append([]string(nil), policy.Groups...)}
}

// visibilityWriteStatus maps a Store.Set error to the admin API's status.
func visibilityWriteStatus(err error) error {
	switch {
	case errors.Is(err, visibility.ErrRevisionMismatch):
		return status.Error(codes.Aborted, err.Error())
	case errors.Is(err, visibility.ErrKubectlUnreadable):
		return status.Errorf(codes.FailedPrecondition,
			"%v; nothing was changed, and nobody has kubectl access until it is fixed: correct or delete the \"kubectl\" field of %s in the Secret %s (without it kubectl is for admins only)",
			err, visibility.DataKey, visibility.SecretName)
	case errors.Is(err, visibility.ErrInvalidPolicy), errors.Is(err, visibility.ErrInvalidKubectlPolicy):
		return status.Error(codes.InvalidArgument, err.Error())
	case errors.Is(err, visibility.ErrDocumentTooLarge):
		return status.Error(codes.ResourceExhausted, err.Error())
	case errors.Is(err, visibility.ErrDocumentUnreadable):
		return unreadableStatus(err)
	case errors.Is(err, visibility.ErrVisibilityNotLoaded):
		return status.Error(codes.Unavailable, err.Error())
	case errors.Is(err, context.DeadlineExceeded):
		return status.Error(codes.DeadlineExceeded, err.Error())
	case errors.Is(err, context.Canceled):
		return status.Error(codes.Canceled, err.Error())
	}
	return status.Errorf(codes.Internal, "write the cluster visibility policy: %v", err)
}

// unreadableStatus carries the recovery path: Scout never rewrites a document
// it cannot read (a newer replica may have written it), so the operator fixes
// it or deletes the Secret: every cluster then returns to its built-in default,
// every blocked user gets back in, and with the kubectl rules goes the record of
// the leases an administrator reset.
func unreadableStatus(err error) error {
	return status.Errorf(codes.FailedPrecondition,
		"%v; every cluster is admin-only until the Secret %s is fixed or deleted (kubectl delete secret %s restores the built-in defaults, which show direct clusters to every signed-in user, unblocks every blocked user, and drops the kubectl rules, so kubectl leases reset by an administrator work again)",
		err, visibility.SecretName, visibility.SecretName)
}
