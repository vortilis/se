// visibility.go is the per-session projection seam.
//
// Every catalog read and every subscription carries a Viewer that decides which
// members the session may observe. Two policies sit behind the interface:
//   - AdminOnlyAgents (every path without a policy store):
//     direct clusters for everyone, agent clusters for OIDC admins
//     (fail-closed). OIDCAdminVisibility adapts it to a request context.
//   - the policy viewer (policy_viewer.go): the session identity
//     decided against the catalog's current policy snapshot.
//
// A viewer answers Check with three outcomes — visible (nil), not visible
// (clusteraccess.ErrNotVisible) and "policy not loaded" (clusteraccess.
// ErrVisibilityNotLoaded) — because a few paths must tell "not loaded" apart:
// it becomes Unavailable for a non-admin instead of looking like a missing
// cluster. Sees is the boolean wrapper the projection uses.
package catalog

import (
	"context"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/clusteraccess"
	"vortilis.com/vorpilot/internal/enterprise/oidcconfig"
	"vortilis.com/vorpilot/internal/enterprise/visibility"
	"vortilis.com/vorpilot/internal/identity"
)

// Member identifies a catalog member for a visibility decision. It is a struct
// so a policy can grow fields without changing the Viewer signature.
type Member struct {
	Key      string
	Provider pbv1.ClusterProvider
}

// Viewer is one session's view of the catalog. Implementations must be safe
// for concurrent use and must never take Catalog.mu: the catalog calls them
// while holding it.
type Viewer interface {
	// Check decides one member: nil when the session may observe it,
	// clusteraccess.ErrVisibilityNotLoaded while the policy the decision needs is
	// not loaded (never for an admin), clusteraccess.ErrNotVisible otherwise.
	Check(member Member) error
	// Sees reports whether the session may observe the member
	// (Check(member) == nil).
	Sees(member Member) bool
	// SeesProvider reports whether the session can observe ANY member of the
	// provider. Readiness waiting is scoped by it: a viewer that cannot see
	// agent members never waits for the registry source.
	SeesProvider(provider pbv1.ClusterProvider) bool
	// Admin reports whether the session is an OIDC admin: an admin sees every
	// member and never waits for the policy.
	Admin() bool
}

// Visibility derives the Viewer for a request context.
type Visibility func(ctx context.Context) Viewer

// AdminOnlyAgents is the policy without a policy store: direct members are visible
// to every session, agent members only when isAdmin. It is the viewer of every
// catalog without such a store and never reports "not loaded".
func AdminOnlyAgents(isAdmin bool) Viewer { return adminOnlyAgents{admin: isAdmin} }

type adminOnlyAgents struct{ admin bool }

func (v adminOnlyAgents) Check(member Member) error {
	if v.SeesProvider(member.Provider) {
		return nil
	}
	return clusteraccess.ErrNotVisible
}

func (v adminOnlyAgents) Sees(member Member) bool { return v.Check(member) == nil }

func (v adminOnlyAgents) SeesProvider(provider pbv1.ClusterProvider) bool {
	switch provider {
	case pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT:
		return true
	case pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE:
		return v.admin
	default:
		return false
	}
}

func (v adminOnlyAgents) Admin() bool { return v.admin }

// OIDCAdminVisibility is the Visibility of catalogs without a policy store:
// admin is decided by cfg's admin groups (nil cfg → nobody is admin).
func OIDCAdminVisibility(cfg *oidcconfig.Config) Visibility {
	return func(ctx context.Context) Viewer {
		return AdminOnlyAgents(cfg.IsAdmin(ctx))
	}
}

// OIDCIdentity is the visibility identity of a request: the admin decision of
// cfg's admin groups and the groups the OIDC guard verified in
// the ID token (before any impersonation transform). nil cfg → nobody is
// admin. The groups slice is shared with the context and never mutated.
func OIDCIdentity(cfg *oidcconfig.Config) func(ctx context.Context) visibility.Identity {
	return func(ctx context.Context) visibility.Identity {
		return visibility.Identity{Admin: cfg.IsAdmin(ctx), Groups: identity.GroupsFromContext(ctx)}
	}
}

// memberOf is the Member of a published record.
func memberOf(record *pbv1.Cluster) Member {
	return Member{Key: record.GetId(), Provider: record.GetProvider()}
}

// sees applies a viewer to an optional record (nil = absent = not seen).
func sees(viewer Viewer, record *pbv1.Cluster) bool {
	return record != nil && viewer.Sees(memberOf(record))
}

// checkRecord is Check over an optional record: an absent record is
// ErrNotVisible, exactly like a member the viewer may not see.
func checkRecord(viewer Viewer, record *pbv1.Cluster) error {
	if record == nil {
		return clusteraccess.ErrNotVisible
	}
	return viewer.Check(memberOf(record))
}
