// policy_viewer.go is the policy viewer: a session identity decided by
// visibility.Decide against the catalog's CURRENT policy snapshot.
//
// The identity (admin flag, verified OIDC groups) is captured once per request
// or subscription; the policy is not. A viewer reads the catalog's policy
// through an atomic pointer on every decision, so a policy change is seen by
// every open subscription without rebuilding its viewer, and the read never
// takes Catalog.mu — viewers run while the catalog holds it (publishLocked,
// List, Subscribe), and re-taking it would deadlock.
//
// Consistency with the projection comes from the writer side: SetPolicy swaps
// the pointer under Catalog.mu (policy.go), so a reader holding Catalog.mu
// sees one policy for the whole read, and every subscriber's visible set is
// always {records the current policy shows it}.
//
// Key traits are derived here, not in the leaf package: the provider comes from
// the member's record, AgentShaped from IsAgentKey (the single definition of
// the rc-<uuid> shape).
package catalog

import (
	"context"
	"sync/atomic"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/visibility"
)

// policyView is one installed policy snapshot plus what the viewers derive
// from it on every request. Immutable once built.
type policyView struct {
	snapshot *visibility.Snapshot
	// agentIDs are the ids with a valid explicit agent entry (Effective.Explicit
	// for the agent provider): SeesProvider(AGENT) only has to decide these.
	agentIDs []string
}

func newPolicyView(snapshot *visibility.Snapshot) *policyView {
	view := &policyView{snapshot: snapshot}
	for _, recorded := range snapshot.Entries() {
		key := visibility.Key{ID: recorded.ClusterID, Provider: visibility.ProviderAgent, AgentShaped: IsAgentKey(recorded.ClusterID)}
		if snapshot.Effective(key).Explicit {
			view.agentIDs = append(view.agentIDs, recorded.ClusterID)
		}
	}
	return view
}

// policySnapshot is the snapshot of view; nil (not loaded) for a nil view.
func (p *policyView) policySnapshot() *visibility.Snapshot {
	if p == nil {
		return nil
	}
	return p.snapshot
}

// policyHolder is the catalog-level policy state:
// it outlives epochs and failovers, so a new epoch starts with the current
// policy and SetPolicy works outside an epoch too.
type policyHolder struct {
	// current is read without Catalog.mu and written only under it. nil until
	// the first SetPolicy: "not loaded".
	current atomic.Pointer[policyView]
	// loaded is closed by the first loaded snapshot; readiness waits on it.
	// Set once in New — never rebound.
	loaded chan struct{}
	// loadedClosed guards the single close. Guarded by Catalog.mu.
	loadedClosed bool
}

func (h *policyHolder) load() *policyView { return h.current.Load() }

// PolicyVisibility derives viewers that decide by identity against this
// catalog's current policy snapshot (SetPolicy). identity extracts the session
// identity from the request context (OIDCIdentity in production); nil means
// nobody is an admin and nobody has groups (fail-closed). Until the first
// loaded snapshot a non-admin sees nothing: reads wait for the policy up to the
// epoch readiness deadline and then fail with visibility.ErrVisibilityNotLoaded
// (→ Unavailable). Catalogs without a policy store use OIDCAdminVisibility.
func (c *Catalog) PolicyVisibility(identity func(ctx context.Context) visibility.Identity) Visibility {
	return func(ctx context.Context) Viewer {
		viewer := &policyViewer{holder: &c.policy}
		if identity != nil {
			viewer.identity = identity(ctx)
		}
		return viewer
	}
}

// policyViewer is one session's identity bound to a catalog's policy.
type policyViewer struct {
	holder   *policyHolder
	identity visibility.Identity
}

func (v *policyViewer) Check(member Member) error {
	return v.checkWith(v.holder.load(), member)
}

// checkWith decides member against a given installed policy: SetPolicy uses
// it to compare the policy being replaced with the new one.
func (v *policyViewer) checkWith(policy *policyView, member Member) error {
	key, ok := policyKey(member)
	if !ok {
		return visibility.ErrNotVisible // unknown provider: fail closed, admin included
	}
	return visibility.Decide(v.identity, policy.policySnapshot(), key).Err()
}

func (v *policyViewer) Sees(member Member) bool { return v.Check(member) == nil }

// SeesProvider: every session can see direct members (a new context may be
// shown to everyone, and waiting for the kubeconfig source costs nothing).
// Agent members: an admin, a session the default shows agent clusters to (any
// agent the registry adds without an entry), or one that an explicit agent
// entry shows. Otherwise the registry cannot add anything this session sees.
func (v *policyViewer) SeesProvider(provider pbv1.ClusterProvider) bool {
	switch provider {
	case pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT:
		return true
	case pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE:
		policy := v.holder.load()
		if policy.policySnapshot().DefaultShows(v.identity, visibility.ProviderAgent) {
			return true
		}
		for _, id := range policyAgentIDs(policy) {
			key := visibility.Key{ID: id, Provider: visibility.ProviderAgent, AgentShaped: true}
			if visibility.Decide(v.identity, policy.policySnapshot(), key).Visible() {
				return true
			}
		}
		return false
	default:
		return false
	}
}

func (v *policyViewer) Admin() bool { return v.identity.Admin }

// awaitsPolicy: only a non-admin decision depends on the policy.
func (v *policyViewer) awaitsPolicy() bool { return !v.identity.Admin }

func policyAgentIDs(policy *policyView) []string {
	if policy == nil {
		return nil
	}
	return policy.agentIDs
}

// policyKey is the decision key of a member; ok=false for a provider that is
// neither direct nor agent.
func policyKey(member Member) (visibility.Key, bool) {
	key := visibility.Key{ID: member.Key, AgentShaped: IsAgentKey(member.Key)}
	switch member.Provider {
	case pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT:
		key.Provider = visibility.ProviderDirect
	case pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE:
		key.Provider = visibility.ProviderAgent
	default:
		return visibility.Key{}, false
	}
	return key, true
}

// policyAwaiter is implemented by viewers whose decisions depend on the policy
// snapshot (a non-admin policy viewer, and directOnly around one).
type policyAwaiter interface {
	awaitsPolicy() bool
}

// awaitsPolicy reports whether reads for viewer must wait for the policy.
func awaitsPolicy(viewer Viewer) bool {
	awaiter, ok := viewer.(policyAwaiter)
	return ok && awaiter.awaitsPolicy()
}
