// entry_key_test.go covers IsAgentKey, the syntactic rc-<uuid> check shared by
// AgentEntry and the ClusterService rc-* answers. It delegates to
// agentconfig.IsAgentClusterKey, whose table lives next to the definition
// (agentconfig/cluster_key_test.go); here only that the catalog answers by it.
package catalog

import "testing"

func TestIsAgentKey(t *testing.T) {
	for key, want := range map[string]bool{
		"rc-3f2b9c1e-0000-4000-8000-000000000001": true,
		"rc-":          false,
		"prod-cluster": false,
	} {
		if got := IsAgentKey(key); got != want {
			t.Errorf("IsAgentKey(%q) = %v, want %v", key, got, want)
		}
	}
}
