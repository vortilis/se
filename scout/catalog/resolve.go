// resolve.go builds the canonical (admin-complete) view from the direct and
// agent member sets: the naming rule and the key-collision rule.
//
// NAMING. An agent's published name is its display name. If that equals
// the context of ANY direct cluster it becomes "<display>-agent". If the
// candidate is still not unique — several agents share it, or a direct context
// already equals it — EVERY agent of that group becomes
// "<display>-agent-<first 8 hex of its uuid>". The result is a pure function of
// the two sets (maps, no iteration-order dependence), so a new leader computes
// the same names from the same snapshot.
//
// KEY COLLISION. A kubeconfig context literally equal to an agent key rc-<uuid>
// wins, as it does on the data plane (kubernetes/exec_resolve.go): the agent is
// hidden from the view and reported in `hidden` so the caller can log it.
package catalog

import (
	"sort"
	"strconv"
	"strings"

	pbv1 "vortilis.com/vorpilot/gen/go/scout/v1"
	"vortilis.com/vorpilot/internal/enterprise/agentconfig"
)

// agentSuffixHexLen is how many uuid hex digits disambiguate a name group.
const agentSuffixHexLen = 8

const agentNameSuffix = "-agent"

// resolveView computes the canonical view. Direct records are reused by
// pointer; agent records are freshly built.
func resolveView(direct map[string]*pbv1.Cluster, agents map[string]AgentRecord) (map[string]*pbv1.Cluster, map[string]struct{}) {
	view := make(map[string]*pbv1.Cluster, len(direct)+len(agents))
	for key, record := range direct {
		view[key] = record
	}
	hidden := map[string]struct{}{}
	candidates := make(map[string]string, len(agents))
	groupSize := map[string]int{}
	for key, agent := range agents {
		if _, collides := direct[key]; collides {
			hidden[key] = struct{}{}
			continue
		}
		candidate := agentDisplayName(agent)
		if _, taken := direct[candidate]; taken {
			candidate += agentNameSuffix
		}
		candidates[key] = candidate
		groupSize[candidate]++
	}
	// Resolve in key order so a generated suffix that equals another member's
	// natural name has a stable winner on every leader. Reserve direct contexts
	// first: they are public names as well as routing keys.
	used := make(map[string]struct{}, len(direct)+len(agents))
	for key := range direct {
		used[key] = struct{}{}
	}
	keys := make([]string, 0, len(candidates))
	for key := range candidates {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		candidate := candidates[key]
		name := candidate
		_, directHasCandidate := direct[candidate]
		if groupSize[candidate] > 1 || directHasCandidate {
			name = agentDisplayName(agents[key]) + agentNameSuffix + "-" + agentUUIDPrefix(key)
		}
		name = uniqueAgentName(name, agentDisplayName(agents[key]), key, used)
		used[name] = struct{}{}
		view[key] = agentProto(key, name, agents[key].Phase)
	}
	return view, hidden
}

// ResolveMembers is the canonical view for a caller that holds the two member
// sets without running a catalog: the kube-proxy role builds kubeconfigs from
// the hub's kubeconfig and the agent registry, and its names must be
// the ones the UI shows. Members come back sorted by key; an agent hidden by a
// key collision is left out, as from the view. Pure.
func ResolveMembers(direct []*pbv1.Cluster, agents []AgentRecord) []*pbv1.Cluster {
	directByKey := make(map[string]*pbv1.Cluster, len(direct))
	for _, cluster := range direct {
		if cluster.GetId() != "" {
			directByKey[cluster.GetId()] = cluster
		}
	}
	agentsByKey := make(map[string]AgentRecord, len(agents))
	for _, agent := range agents {
		agentsByKey[agent.ClusterID] = agent
	}
	view, _ := resolveView(directByKey, agentsByKey)
	members := make([]*pbv1.Cluster, 0, len(view))
	for _, member := range view {
		members = append(members, member)
	}
	sort.Slice(members, func(i, j int) bool { return members[i].GetId() < members[j].GetId() })
	return members
}

// uniqueAgentName handles collisions introduced by the suffix itself (or by
// another agent whose natural display name equals that suffix). The full ID
// fallback and, if necessary, a deterministic numeric tail guarantee a free
// name even when a direct context deliberately occupies the generated one.
func uniqueAgentName(proposed, displayName, key string, used map[string]struct{}) string {
	if _, taken := used[proposed]; !taken {
		return proposed
	}
	base := displayName + agentNameSuffix + "-" + strings.ToLower(strings.TrimPrefix(key, agentconfig.AgentClusterKeyPrefix))
	if _, taken := used[base]; !taken {
		return base
	}
	for index := 2; ; index++ {
		name := base + "-" + strconv.Itoa(index)
		if _, taken := used[name]; !taken {
			return name
		}
	}
}

// agentDisplayName falls back to the key for an empty display name so a
// member is never published nameless.
func agentDisplayName(agent AgentRecord) string {
	if agent.DisplayName == "" {
		return agent.ClusterID
	}
	return agent.DisplayName
}

// agentUUIDPrefix returns the first agentSuffixHexLen hex digits of the uuid in
// rc-<uuid> (dashes skipped, lower-cased). Shorter ids yield what they have.
func agentUUIDPrefix(key string) string {
	uuid := strings.ToLower(strings.TrimPrefix(key, agentconfig.AgentClusterKeyPrefix))
	var b strings.Builder
	for _, r := range uuid {
		if b.Len() == agentSuffixHexLen {
			break
		}
		if (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') {
			b.WriteRune(r)
		}
	}
	return b.String()
}
