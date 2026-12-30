// entry.go is the catalog member model as sources report it, plus the explicit
// mapping from the internal registry contract (scout.control.v1) to the public
// one (scout.v1).
//
// WHITELIST BY CONSTRUCTION. An agent member is an AgentRecord of exactly three
// public facts — cluster id, display name, phase — plus whether the agent must
// be upgraded, which only changes the text of its health error.
// AgentEntryFromRegistration copies those and nothing else, so route_host,
// Secret names, identity, resource_version, generation, identity/lifecycle
// revisions, metadata and visibility of a registration cannot reach a
// published message: there is no field to carry them.
//
// The two enum families number differently (control/v1: AGENT=1, DIRECT=2;
// scout.v1: DIRECT=1, AGENT=2), so the mapping is an explicit switch — never a
// numeric cast. Unknown values map to UNSPECIFIED.
package catalog

import (
	"fmt"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/agentconfig"
	controlv1 "vortilis.com/vorpilot/internal/enterprise/gen/go/scout/control/v1"
)

// AgentRecord is everything public about an agent registration.
type AgentRecord struct {
	// ClusterID is the stable routing key rc-<uuid>.
	ClusterID string
	// DisplayName is the registration display name; the published name is
	// derived from it by the naming rule (resolve.go).
	DisplayName string
	// Phase is the public registration phase.
	Phase pbv1.ClusterPhase
	// UpgradeRequired: the agent is older than the hub's tunnel protocol. Not
	// a field of its own on the record: "no agent connected" then reads as
	// "the agent must be upgraded" (health_catalog.go).
	UpgradeRequired bool
}

// Entry is one catalog member before naming, collision and viewer projection.
// Construct it with DirectEntry, AgentEntry or AgentEntryFromRegistration.
// Entries are values; the direct record they carry is shared read-only.
type Entry struct {
	key      string
	provider pbv1.ClusterProvider
	direct   *pbv1.Cluster
	agent    AgentRecord
}

// Key is the routing key (kubeconfig context for direct, rc-<uuid> for agent).
func (e Entry) Key() string { return e.key }

// Provider reports which provider the entry belongs to.
func (e Entry) Provider() pbv1.ClusterProvider { return e.provider }

// DirectEntry wraps a direct cluster published by kubernetes.DirectClusterProto
// (the single direct projection). Ownership transfers to the catalog: the
// message is shared with subscribers and must not be mutated afterwards.
func DirectEntry(cluster *pbv1.Cluster) (Entry, error) {
	if cluster == nil || cluster.GetId() == "" {
		return Entry{}, fmt.Errorf("%w: direct cluster without id", ErrInvalidEntry)
	}
	if cluster.GetProvider() != pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT {
		return Entry{}, fmt.Errorf("%w: direct cluster %q has provider %s (not built by kubernetes.DirectClusterProto)",
			ErrInvalidEntry, cluster.GetId(), cluster.GetProvider())
	}
	return Entry{key: cluster.GetId(), provider: pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT, direct: cluster}, nil
}

// IsAgentKey reports whether key has the rc-<uuid> shape of an agent cluster
// id. It is purely syntactic and says nothing about membership, which is what
// lets ProbeCluster / ForceRevalidate answer for rc-* on any replica without
// revealing whether the agent exists. It is
// agentconfig.IsAgentClusterKey, the single definition of the key shape.
func IsAgentKey(key string) bool {
	return agentconfig.IsAgentClusterKey(key)
}

// AgentEntry validates an AgentRecord (rc-<uuid> key) and wraps it.
func AgentEntry(record AgentRecord) (Entry, error) {
	if !IsAgentKey(record.ClusterID) {
		return Entry{}, fmt.Errorf("%w: agent cluster id %q is not rc-<uuid>", ErrInvalidEntry, record.ClusterID)
	}
	return Entry{key: record.ClusterID, provider: pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE, agent: record}, nil
}

// AgentEntryFromRegistration is the ONLY path from a registry registration to
// the catalog. Non-AGENT registrations (including provider=DIRECT and unknown
// providers) return ErrNotAgentRegistration: they never enter the catalog.
func AgentEntryFromRegistration(registration *controlv1.RemoteClusterRegistration) (Entry, error) {
	record, err := AgentRecordFromRegistration(registration)
	if err != nil {
		return Entry{}, err
	}
	return AgentEntry(record)
}

// AgentRecordFromRegistration is the whitelisted record of an agent
// registration, for callers that resolve names without a catalog
// (ResolveMembers). Non-AGENT registrations are ErrNotAgentRegistration.
func AgentRecordFromRegistration(registration *controlv1.RemoteClusterRegistration) (AgentRecord, error) {
	if registration == nil {
		return AgentRecord{}, fmt.Errorf("%w: nil registration", ErrInvalidEntry)
	}
	if ProviderFromRegistry(registration.GetProvider()) != pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE {
		return AgentRecord{}, fmt.Errorf("%w: %q has provider %s",
			ErrNotAgentRegistration, registration.GetClusterId(), registration.GetProvider())
	}
	if !IsAgentKey(registration.GetClusterId()) {
		return AgentRecord{}, fmt.Errorf("%w: agent cluster id %q is not rc-<uuid>", ErrInvalidEntry, registration.GetClusterId())
	}
	return AgentRecord{
		ClusterID:       registration.GetClusterId(),
		DisplayName:     registration.GetDisplayName(),
		Phase:           PhaseFromRegistry(registration.GetPhase()),
		UpgradeRequired: registration.GetAgentUpgradeRequired(),
	}, nil
}

// ProviderFromRegistry maps the internal registry provider to the public enum.
func ProviderFromRegistry(provider controlv1.RemoteClusterProvider) pbv1.ClusterProvider {
	switch provider {
	case controlv1.RemoteClusterProvider_REMOTE_CLUSTER_PROVIDER_AGENT:
		return pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE
	case controlv1.RemoteClusterProvider_REMOTE_CLUSTER_PROVIDER_DIRECT:
		return pbv1.ClusterProvider_CLUSTER_PROVIDER_DIRECT
	default:
		return pbv1.ClusterProvider_CLUSTER_PROVIDER_UNSPECIFIED
	}
}

// PhaseFromRegistry maps the internal registration phase to the public enum.
// An unknown (newer-gateway) phase is published as UNSPECIFIED rather than
// guessed: discovery starts only for ACTIVE, so UNSPECIFIED is inert.
func PhaseFromRegistry(phase controlv1.RemoteClusterRegistrationPhase) pbv1.ClusterPhase {
	switch phase {
	case controlv1.RemoteClusterRegistrationPhase_REMOTE_CLUSTER_REGISTRATION_PHASE_PENDING:
		return pbv1.ClusterPhase_CLUSTER_PHASE_PENDING
	case controlv1.RemoteClusterRegistrationPhase_REMOTE_CLUSTER_REGISTRATION_PHASE_ACTIVE:
		return pbv1.ClusterPhase_CLUSTER_PHASE_ACTIVE
	case controlv1.RemoteClusterRegistrationPhase_REMOTE_CLUSTER_REGISTRATION_PHASE_REVOKED:
		return pbv1.ClusterPhase_CLUSTER_PHASE_REVOKED
	case controlv1.RemoteClusterRegistrationPhase_REMOTE_CLUSTER_REGISTRATION_PHASE_ERROR:
		return pbv1.ClusterPhase_CLUSTER_PHASE_ERROR
	default:
		return pbv1.ClusterPhase_CLUSTER_PHASE_UNSPECIFIED
	}
}

// agentProto is the public projection of a visible agent member. Only the
// whitelisted AgentRecord facts plus the resolved name are set, with status
// UNKNOWN; the health monitor's result is laid over an ACTIVE member by
// withHealth. server/username/namespace stay empty.
func agentProto(key, name string, phase pbv1.ClusterPhase) *pbv1.Cluster {
	return &pbv1.Cluster{
		Id:       key,
		Context:  key,
		Name:     name,
		Status:   pbv1.ClusterStatus_CLUSTER_STATUS_UNKNOWN,
		Provider: pbv1.ClusterProvider_CLUSTER_PROVIDER_REMOTE,
		Phase:    phase,
	}
}
