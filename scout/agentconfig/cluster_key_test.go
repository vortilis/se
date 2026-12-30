// cluster_key_test.go pins the agent cluster key shape, the single definition
// the registry, the remote provider, the catalog and kubectl access share:
// the prefix and a non-empty rest, case-sensitive, no trimming — and that the
// frontend's copy (agentClusterWords.ts, which lets an agent key join the live
// list late) spells the same prefix and shape.
package agentconfig

import (
	"os"
	"strings"
	"testing"
)

// agentClusterWordsTS is the frontend's copy of the key shape. Relative, so the
// path resolves from the package's real directory also through the core's link
// to it (internal/enterprise, see CONTRIBUTING.md).
const agentClusterWordsTS = "../../frontend/features/agents/agentClusterWords.ts"

func TestAgentClusterKey_FrontendCopyMatches(t *testing.T) {
	content, err := os.ReadFile(agentClusterWordsTS)
	if err != nil {
		t.Fatal(err)
	}
	text := string(content)
	for _, want := range []string{
		"const AGENT_CLUSTER_KEY_PREFIX = '" + AgentClusterKeyPrefix + "'",
		"clusterId.length > AGENT_CLUSTER_KEY_PREFIX.length && clusterId.startsWith(AGENT_CLUSTER_KEY_PREFIX)",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("%s no longer says %q — keep it in step with IsAgentClusterKey", agentClusterWordsTS, want)
		}
	}
}

func TestIsAgentClusterKey(t *testing.T) {
	cases := map[string]bool{
		"rc-3f2b9c1e-0000-4000-8000-000000000001": true,
		"rc-x":         true,
		"rc--":         true,
		"rc-":          false,
		"rc":           false,
		"":             false,
		"kind-rc-1":    false,
		" rc-1":        false,
		"RC-1":         false,
		"Rc-1":         false,
		"prod-cluster": false,
	}
	for key, want := range cases {
		if got := IsAgentClusterKey(key); got != want {
			t.Errorf("IsAgentClusterKey(%q) = %v, want %v", key, got, want)
		}
	}
	if AgentClusterKeyPrefix+"x" != "rc-x" || !IsAgentClusterKey(AgentClusterKeyPrefix+"1") {
		t.Fatal("a key minted from the prefix must have the shape")
	}
}
