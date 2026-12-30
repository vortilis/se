// Package visibility is the cluster-catalog visibility policy: the policy
// model, its Secret-backed document and the pure decision "may this
// identity see this cluster".
//
// The package depends only on clusteraccess. It does not import kubernetes,
// catalog, oidc, k8sstatus, service or core: the caller passes the key traits (current
// provider of the key, whether the id has the agent rc-<uuid> shape) and the
// identity (admin flag, verified OIDC groups). That keeps one definition of
// each trait in its owning package. Outcome is an alias of the core's neutral
// type in clusteraccess, so the core gates and the service layer
// decide and refuse without importing the policy; the core's neutral access key
// (remote or not) becomes this package's Key through KeyOf, the
// caller adding the agent shape of the ID: providers and the key shape are the
// policy's.
//
// policy.go holds the model (modes, providers, entries), write validation and
// the decision function. The rules: fail-closed for anything unknown, the
// default (default.go) only for a missing entry or a valid entry of the other
// provider in a real rc-* collision.
package visibility

import (
	"fmt"
	"unicode/utf8"

	"vortilis.com/vorpilot/internal/clusteraccess"
)

// Mode is the visibility mode of one cluster.
type Mode string

const (
	// ModeAllAuthenticated shows the cluster to every authenticated session.
	ModeAllAuthenticated Mode = "all-authenticated"
	// ModeGroups shows the cluster to sessions sharing at least one group.
	ModeGroups Mode = "groups"
	// ModeAdminOnly shows the cluster to OIDC admins only.
	ModeAdminOnly Mode = "admin-only"
)

// Provider is the provider an entry was written for. It is stored with the
// entry so that a policy written for a direct context never applies to an
// agent cluster that later reuses the id (and vice versa). The values are
// those of the stored document.
type Provider string

const (
	// ProviderDirect is a kubeconfig context.
	ProviderDirect Provider = "direct"
	// ProviderAgent is an agent-connected cluster (rc-<uuid>).
	ProviderAgent Provider = "agent"
)

// Group bounds mirror the registration CRD visibility schema.
const (
	// MaxGroups is the largest number of groups of one entry.
	MaxGroups = 64
	// MaxGroupLength is the longest group name, in characters.
	MaxGroupLength = 253
)

// Policy is the mode and, for ModeGroups only, the group set.
type Policy struct {
	Mode   Mode
	Groups []string
}

// Entry is one cluster's record in the document.
type Entry struct {
	Provider Provider
	Policy   Policy
}

// Identity is the requesting session as the caller verified it: the admin
// decision and the groups of the verified ID token (before the caller
// credential maps them).
type Identity struct {
	Admin  bool
	Groups []string
}

// Key describes the cluster being decided. Provider is the key's CURRENT
// provider (a kubeconfig context exists → direct, otherwise an rc-* key →
// agent); AgentShaped is the syntactic rc-<non-empty> check of ID
// (agentconfig.IsAgentClusterKey), true for a kubeconfig context named like an
// agent key as well, whether or not agents are enabled.
type Key struct {
	ID          string
	Provider    Provider
	AgentShaped bool
}

// KeyOf is the policy's view of the core's neutral access key: the core's
// remote clusters are the agent's (the agent's provider is the only remote
// provider installed). agentShaped is the caller's syntactic check of the ID —
// this package does not import the key's definition.
func KeyOf(key clusteraccess.Key, agentShaped bool) Key {
	provider := ProviderDirect
	if key.Remote {
		provider = ProviderAgent
	}
	return Key{ID: key.ID, Provider: provider, AgentShaped: agentShaped}
}

// DefaultPolicy is the built-in default of a cluster without an
// applicable entry, while an administrator has set no hub-wide one: direct →
// all-authenticated, agent → admin-only. Unknown providers get admin-only
// (fail-closed). Decisions go through Snapshot.DefaultFor.
func DefaultPolicy(provider Provider) Policy {
	if provider == ProviderDirect {
		return Policy{Mode: ModeAllAuthenticated}
	}
	return Policy{Mode: ModeAdminOnly}
}

// AdminOnly is the fail-closed policy applied to invalid entries and to an
// unreadable document.
func AdminOnly() Policy { return Policy{Mode: ModeAdminOnly} }

// Validate checks the mode and the groups. Groups are allowed only with
// ModeGroups and must then be 1..MaxGroups unique valid UTF-8 strings of
// 1..MaxGroupLength characters.
func (p Policy) Validate() error {
	switch p.Mode {
	case ModeAllAuthenticated, ModeAdminOnly:
		if len(p.Groups) != 0 {
			return fmt.Errorf("%w: groups are only allowed with mode %q", ErrInvalidPolicy, ModeGroups)
		}
		return nil
	case ModeGroups:
		return validateGroups(p.Groups)
	default:
		return fmt.Errorf("%w: unknown mode %q", ErrInvalidPolicy, p.Mode)
	}
}

func validateGroups(groups []string) error {
	if len(groups) == 0 {
		return fmt.Errorf("%w: mode %q needs at least one group", ErrInvalidPolicy, ModeGroups)
	}
	if len(groups) > MaxGroups {
		return fmt.Errorf("%w: %d groups, at most %d allowed", ErrInvalidPolicy, len(groups), MaxGroups)
	}
	seen := make(map[string]struct{}, len(groups))
	for _, group := range groups {
		if !utf8.ValidString(group) {
			return fmt.Errorf("%w: group is not valid UTF-8", ErrInvalidPolicy)
		}
		if n := utf8.RuneCountInString(group); n < 1 || n > MaxGroupLength {
			return fmt.Errorf("%w: group must contain 1 to %d characters", ErrInvalidPolicy, MaxGroupLength)
		}
		if _, dup := seen[group]; dup {
			return fmt.Errorf("%w: duplicate group %q", ErrInvalidPolicy, group)
		}
		seen[group] = struct{}{}
	}
	return nil
}

// Validate checks the entry for a key whose id has the given agent shape:
// the provider must be exactly direct or agent, agent only on an agent-shaped
// id, and the policy must be valid. It is the same predicate the decision
// uses, so a write can never store what a read treats as invalid.
func (e Entry) Validate(agentShaped bool) error {
	switch e.Provider {
	case ProviderDirect:
	case ProviderAgent:
		if !agentShaped {
			return fmt.Errorf("%w: provider %q on a key that is not agent-shaped", ErrInvalidPolicy, ProviderAgent)
		}
	default:
		return fmt.Errorf("%w: unknown provider %q", ErrInvalidPolicy, e.Provider)
	}
	return e.Policy.Validate()
}

// Outcome is the result of a visibility decision (clusteraccess.Outcome; the
// zero value OutcomeInvisible fails closed).
type Outcome = clusteraccess.Outcome

const (
	// OutcomeInvisible: the identity may not see the cluster.
	OutcomeInvisible = clusteraccess.OutcomeInvisible
	// OutcomeVisible: the identity may see the cluster.
	OutcomeVisible = clusteraccess.OutcomeVisible
	// OutcomeNotLoaded: the policy is not loaded yet; a non-admin is refused
	// with ErrVisibilityNotLoaded (→ Unavailable), never widened.
	OutcomeNotLoaded = clusteraccess.OutcomeNotLoaded
)

// Decide is the visibility decision for one identity and key against a
// snapshot (nil = not loaded). Admins see everything, even before the policy
// loads; otherwise the effective policy of the key (Snapshot.Effective)
// decides. Pure: no I/O, no logging, safe for concurrent use.
func Decide(identity Identity, snapshot *Snapshot, key Key) Outcome {
	if identity.Admin {
		return OutcomeVisible
	}
	if !snapshot.Loaded() {
		return OutcomeNotLoaded
	}
	if !consistent(key) {
		return OutcomeInvisible
	}
	if allows(snapshot.Effective(key).Policy, identity.Groups) {
		return OutcomeVisible
	}
	return OutcomeInvisible
}

// consistent rejects caller input no member can have: an unknown provider or
// an agent provider on an id without the agent shape.
func consistent(k Key) bool {
	switch k.Provider {
	case ProviderDirect:
		return true
	case ProviderAgent:
		return k.AgentShaped
	default:
		return false
	}
}

// allows evaluates a policy for a non-admin with the given groups. Exact
// string comparison; one shared group is enough.
func allows(policy Policy, groups []string) bool {
	switch policy.Mode {
	case ModeAllAuthenticated:
		return true
	case ModeGroups:
		for _, want := range policy.Groups {
			for _, have := range groups {
				if want == have {
					return true
				}
			}
		}
		return false
	default:
		return false
	}
}
