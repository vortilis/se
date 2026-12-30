// Package hubcrds checks that the cluster's CRDs of the hub are recent enough
// for this hub before it writes objects of them. The API server prunes every
// field its CRD does not know without a word, so a hub on a CRD older than
// itself — installed by an older hub sharing the cluster, or by hand — would
// lose what it writes. A CRD carries vortilis.com/schema-revision (the chart
// vorpilot-crds, linked into the hub chart, sets it); one installed before the
// annotation existed is checked by its schema instead.
//
// schemas.go is this hub's copy of the revisions and property paths of the
// CRDs. Both must match the chart vorpilot-crds exactly: a field added to a CRD
// is a field added here, with a new revision.
package hubcrds

// Schema is one CRD as this hub needs it: the revision it was written for
// and every property path of its storage version's schema ("a.b" for a
// property, "a[]" for array items, "a{}" for map values).
type Schema struct {
	Name     string
	Revision int
	Paths    []string
}

// RemoteClusterRegistrations is written by the tunnel gateway.
var RemoteClusterRegistrations = Schema{
	Name:     "remoteclusterregistrations.agents.vortilis.com",
	Revision: 1,
	Paths: []string{
		"spec",
		"spec.accessCredentialRef",
		"spec.accessCredentialRef.name",
		"spec.agentCredentialRef",
		"spec.agentCredentialRef.name",
		"spec.clusterId",
		"spec.displayName",
		"spec.identity",
		"spec.identity.clusterFingerprint",
		"spec.identity.installationIdHash",
		"spec.identityRevision",
		"spec.metadata",
		"spec.metadata.attributes",
		"spec.metadata.attributes{}",
		"spec.metadata.schemaVersion",
		"spec.provider",
		"spec.routeHost",
		"spec.schemaVersion",
		"spec.secretRef",
		"spec.secretRef.name",
		"spec.visibility",
		"spec.visibility.groups",
		"spec.visibility.groups[]",
		"spec.visibility.mode",
		"spec.visibility.schemaVersion",
		"status",
		"status.conditions",
		"status.conditions[]",
		"status.conditions[].lastTransitionTime",
		"status.conditions[].message",
		"status.conditions[].reason",
		"status.conditions[].status",
		"status.conditions[].type",
		"status.lifecycleGeneration",
		"status.observedGeneration",
		"status.phase",
	},
}

// KubeAccessTokens is written by Scout (create, delete) and scout-kube-proxy
// (status, delete).
var KubeAccessTokens = Schema{
	Name:     "kubeaccesstokens.kubeaccess.vortilis.com",
	Revision: 2,
	Paths: []string{
		"spec",
		"spec.expiresAt",
		"spec.label",
		"spec.tokenHash",
		"spec.user",
		"status",
		"status.lastUsedAt",
		"status.lastUsedIP",
		"status.lastUsedUserAgent",
		"status.streamSeenAt",
	},
}

// KubeAccessGrants is written by Scout; scout-kube-proxy reads it.
var KubeAccessGrants = Schema{
	Name:     "kubeaccessgrants.kubeaccess.vortilis.com",
	Revision: 1,
	Paths: []string{
		"spec",
		"spec.user",
		"status",
		"status.disabled",
		"status.groups",
		"status.groups[]",
		"status.groupsHash",
		"status.lastActivityAt",
		"status.leaseExpiresAt",
		"status.renewedAt",
		"status.userGroupsGeneration",
		"status.userGroupsUID",
	},
}

// UserGroups is written by the admin's reconciler; Scout writes its status.
var UserGroups = Schema{
	Name:     "usergroups.identity.vortilis.com",
	Revision: 1,
	Paths: []string{
		"spec",
		"spec.confirmedAt",
		"spec.groups",
		"spec.groups[]",
		"spec.kubectlDisabled",
		"spec.user",
		"status",
		"status.appliedAt",
		"status.message",
		"status.observedGeneration",
		"status.state",
	},
}
