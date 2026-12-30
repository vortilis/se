// resource.go defines the typed shape converted to and from the unstructured
// RemoteClusterRegistration CRD.
package registry

import metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

const (
	APIVersion = "agents.vortilis.com/v1alpha1"
	Kind       = "RemoteClusterRegistration"

	installationHashLabel          = "agents.vortilis.com/installation-hash"
	managedByLabel                 = "app.kubernetes.io/managed-by"
	managedByValue                 = "scout-tunnel-gateway"
	accessInitializationAnnotation = "agents.vortilis.com/access-initializing"
	// agentUpgradeRequiredAnnotation marks a registration whose agent speaks
	// an older tunnel protocol than the hub (kubernetes_agent_upgrade.go).
	agentUpgradeRequiredAnnotation = "agents.vortilis.com/agent-upgrade-required"
	// displayNameOverrideAnnotation holds the name an admin gave the cluster on
	// the hub; it takes the place of the agent's spec.displayName
	// (kubernetes_display_name.go).
	displayNameOverrideAnnotation = "agents.vortilis.com/display-name-override"
	// agentDisplayNameStartedAnnotation is the start time (Unix nanoseconds)
	// of the agent process whose name spec.displayName holds: reports of older
	// processes are ignored (kubernetes_display_name.go).
	agentDisplayNameStartedAnnotation = "agents.vortilis.com/agent-display-name-started"
)

type registrationResource struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              registrationSpec   `json:"spec"`
	Status            registrationStatus `json:"status,omitempty"`
}

type registrationSpec struct {
	SchemaVersion       int64                       `json:"schemaVersion"`
	ClusterID           string                      `json:"clusterId"`
	Provider            string                      `json:"provider"`
	DisplayName         string                      `json:"displayName"`
	RouteHost           string                      `json:"routeHost"`
	Identity            registrationIdentity        `json:"identity"`
	Visibility          registrationVisibility      `json:"visibility"`
	Metadata            registrationMetadata        `json:"metadata"`
	SecretRef           registrationLocalObjectRef  `json:"secretRef"`
	IdentityRevision    int64                       `json:"identityRevision,omitempty"`
	AgentCredentialRef  *registrationLocalObjectRef `json:"agentCredentialRef,omitempty"`
	AccessCredentialRef *registrationLocalObjectRef `json:"accessCredentialRef,omitempty"`
}

type registrationIdentity struct {
	InstallationIDHash string `json:"installationIdHash"`
	ClusterFingerprint string `json:"clusterFingerprint"`
}

type registrationVisibility struct {
	SchemaVersion int64    `json:"schemaVersion"`
	Mode          string   `json:"mode"`
	Groups        []string `json:"groups,omitempty"`
}

type registrationMetadata struct {
	SchemaVersion int64             `json:"schemaVersion"`
	Attributes    map[string]string `json:"attributes,omitempty"`
}

type registrationLocalObjectRef struct {
	Name string `json:"name"`
}

type registrationStatus struct {
	Phase               string `json:"phase,omitempty"`
	ObservedGeneration  int64  `json:"observedGeneration,omitempty"`
	LifecycleGeneration int64  `json:"lifecycleGeneration,omitempty"`
}
