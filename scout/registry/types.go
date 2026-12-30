// Package registry implements durable remote-cluster registration and bounded
// replica-local connection state for the tunnel gateway.
package registry

import (
	"math"
	"time"
)

const (
	// RegistrationSchemaVersion is the persisted CRD registration schema.
	RegistrationSchemaVersion uint32 = 1
	// VisibilitySchemaVersion versions the registration's visibility field,
	// which is unused (see VisibilityPolicy).
	VisibilitySchemaVersion uint32 = 1
	// MetadataSchemaVersion versions ClusterMetadata.
	MetadataSchemaVersion uint32 = 1
	maxPersistedRevision  uint64 = math.MaxInt64
)

// RegistrationPhase is durable lifecycle state. Live connectivity is not a phase.
type RegistrationPhase string

const (
	RegistrationPhasePending RegistrationPhase = "Pending"
	RegistrationPhaseActive  RegistrationPhase = "Active"
	RegistrationPhaseRevoked RegistrationPhase = "Revoked"
	RegistrationPhaseError   RegistrationPhase = "Error"
)

// VisibilityMode is the mode of the registration's unused visibility field
// (see VisibilityPolicy). New registrations persist VisibilityModeUnspecified.
type VisibilityMode string

const (
	VisibilityModeUnspecified      VisibilityMode = "unspecified"
	VisibilityModeAllAuthenticated VisibilityMode = "all-authenticated"
	VisibilityModeGroups           VisibilityMode = "groups"
	VisibilityModeAdminOnly        VisibilityMode = "admin-only"
)

// InstallationIdentity binds one persisted spoke installation to a cluster
// fingerprint without storing its opaque installation secret verbatim.
type InstallationIdentity struct {
	InstallationIDHash string
	ClusterFingerprint string
}

// VisibilityPolicy is the registration CRD's visibility field. It is not used:
// every cluster visibility policy, direct and
// agent, is kept in the Secret scout-cluster-visibility, written only through
// scout.v1.ClusterVisibilityService, and no visibility decision reads this
// field. The registry still persists and echoes it for CRD and wire
// compatibility; whatever a registration carries here has no effect on who
// sees the cluster.
type VisibilityPolicy struct {
	SchemaVersion uint32
	Mode          VisibilityMode
	Groups        []string
}

// ClusterMetadata is a registration's free attributes, bounded by the CRD schema.
type ClusterMetadata struct {
	SchemaVersion uint32
	Attributes    map[string]string
}

// Registration contains public durable metadata only. Credential payloads stay
// in the referenced Secret and live connections stay in LiveRegistry.
type Registration struct {
	SchemaVersion   uint32
	ClusterID       string
	UID             string
	ResourceVersion string
	Generation      int64
	Provider        string
	// DisplayName is the published name: the hub's override when an admin set
	// one, the agent's otherwise (AgentDisplayName).
	DisplayName string
	// AgentDisplayName is the name the agent reports (its agent.displayName):
	// given at enrollment, updated when a Control stream reports another one.
	AgentDisplayName string
	// AgentDisplayNameStartedAt is when the agent process that reported
	// AgentDisplayName started (Unix nanoseconds; 0 = unknown).
	AgentDisplayNameStartedAt int64
	// DisplayNameOverridden: DisplayName is the hub's override, not the agent's.
	DisplayNameOverridden          bool
	RouteHost                      string
	Identity                       InstallationIdentity
	Visibility                     VisibilityPolicy
	Metadata                       ClusterMetadata
	CredentialSecretName           string
	IdentityRevision               uint64
	AgentCredentialSecretName      string
	AccessCredentialSecretName     string
	accessCredentialInitialization string
	LifecycleGeneration            uint64
	Phase                          RegistrationPhase
	CreatedAt                      time.Time
	UpdatedAt                      time.Time
	// AgentUpgradeRequired: the agent connected with an older tunnel protocol
	// than this hub's and must be upgraded (kubernetes_agent_upgrade.go).
	AgentUpgradeRequired bool
}

// ResolveRequest supplies the stable spoke identity needed for idempotent
// create-or-get. Enrollment authorization is layered on top (package enrollment).
type ResolveRequest struct {
	InstallationID     string
	ClusterFingerprint string
	DisplayName        string
}

// ListOptions requests one bounded page from one Kubernetes list snapshot.
// ContinueToken is opaque and must be returned to Kubernetes unchanged.
type ListOptions struct {
	PageSize      int64
	ContinueToken string
}

// Snapshot is one page from an atomic Kubernetes list result.
type Snapshot struct {
	Registrations   []Registration
	ResourceVersion string
	ContinueToken   string
}
