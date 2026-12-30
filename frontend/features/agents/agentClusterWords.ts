/**
 * agentClusterWords.ts — how VorPilot Server speaks of its remote clusters, the
 * agent-connected ones, in the core's views (extensions/types.ts
 * RemoteClusters). The core projects their status neutrally; these are the
 * words it shows, and the agent key shape that tells a cluster that may join the
 * live list late (after a hub restart Scout serves the direct clusters first).
 */
import type { RemoteClusters } from '@/extensions/types'

/** Prefix of an agent cluster key (`agentconfig.AgentClusterKeyPrefix` on the server). */
const AGENT_CLUSTER_KEY_PREFIX = 'rc-'

/** The agent key shape, as `agentconfig.IsAgentClusterKey`: the prefix and a non-empty id. */
export function isAgentClusterKey(clusterId: string): boolean {
  return clusterId.length > AGENT_CLUSTER_KEY_PREFIX.length && clusterId.startsWith(AGENT_CLUSTER_KEY_PREFIX)
}

export const agentClusterWords: RemoteClusters = {
  connectedLabel: 'Agent-connected',
  reasonLabels: {
    CLUSTER_STATUS_REASON_TUNNEL_UNAVAILABLE: 'agent tunnel unavailable',
    CLUSTER_STATUS_REASON_GATEWAY_UNAVAILABLE: 'tunnel gateway unreachable',
    CLUSTER_STATUS_REASON_API_UNAVAILABLE: 'Kubernetes API unavailable',
    CLUSTER_STATUS_REASON_AUTH_REJECTED: 'agent credential rejected',
    CLUSTER_STATUS_REASON_RBAC_MISSING: 'agent cannot impersonate users',
    CLUSTER_STATUS_REASON_ACCESS_REVOKED: 'agent access revoked',
    CLUSTER_STATUS_REASON_ACCESS_UNAVAILABLE: 'agent access credential unavailable',
  },
  phaseHints: {
    pending: 'Registered; waiting for its agent tunnel to be verified. Click to open.',
    revoked: 'Agent access was revoked. An admin can recover it in Admins area → Cluster agents.',
    error: 'The agent registration is in an error state. See Admins area → Cluster agents.',
  },
  degradedHint: 'The hub keeps checking the cluster through its agent. Click to open.',
  replicasHint: 'The agent\'s tunnel is missing on some gateway replicas. Requests go '
    + 'through the others, and the agent reconnects by itself. Click to open.',
  replicasNote: (connected, expected) => `${connected}/${expected} gateway replicas`,
  mayJoinLate: isAgentClusterKey,
}
