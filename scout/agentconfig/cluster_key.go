// cluster_key.go is the single definition of an agent cluster's key: "rc-"
// followed by the registration's id. The core knows no key format — it asks
// the remote provider which keys it owns — so the registry (which mints the
// keys), the remote provider, the catalog and kubectl access all read it here.
package agentconfig

import "strings"

// AgentClusterKeyPrefix starts every agent cluster key.
const AgentClusterKeyPrefix = "rc-"

// IsAgentClusterKey reports whether clusterID has the agent key shape: the
// prefix and a non-empty id. Case-sensitive, no I/O. It says nothing about
// membership, which is what lets the catalog answer for any rc-* key on any
// replica without revealing whether the agent exists; and a kubeconfig context
// of the same name is still a direct cluster (ClusterManager.IsRemoteCluster).
func IsAgentClusterKey(clusterID string) bool {
	return len(clusterID) > len(AgentClusterKeyPrefix) && strings.HasPrefix(clusterID, AgentClusterKeyPrefix)
}
