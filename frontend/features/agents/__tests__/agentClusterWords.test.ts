/**
 * agentClusterWords.test.ts — the words VorPilot Server gives the core for its
 * agent-connected clusters, and that every reason the core labels
 * has an agent label. And the agent key shape decides
 * which unknown id may join the live list late.
 */
import { describe, it, expect } from 'vitest'
import { agentClusterWords, isAgentClusterKey } from '@/enterprise/features/agents/agentClusterWords'
import extension from '@/enterprise/index'
import { remoteClusterState, remoteClusterWords, remoteHealthReasonLabel } from '@/lib/remoteClusterStatus'
import { ClusterStatusReason as ProtoClusterStatusReason } from '@/gen/scout/v1/common_pb'
import type { ClusterStatusReason } from '@/services/adapters/types'
import { useExtension } from '@/test/extension'

describe('agentClusterWords', () => {
  it('is what the extension registers', () => {
    expect(extension.remoteClusters).toBe(agentClusterWords)
  })

  it('keeps the agent wording', () => {
    expect(agentClusterWords.connectedLabel).toBe('Agent-connected')
    expect(agentClusterWords.reasonLabels).toEqual({
      CLUSTER_STATUS_REASON_TUNNEL_UNAVAILABLE: 'agent tunnel unavailable',
      CLUSTER_STATUS_REASON_GATEWAY_UNAVAILABLE: 'tunnel gateway unreachable',
      CLUSTER_STATUS_REASON_API_UNAVAILABLE: 'Kubernetes API unavailable',
      CLUSTER_STATUS_REASON_AUTH_REJECTED: 'agent credential rejected',
      CLUSTER_STATUS_REASON_RBAC_MISSING: 'agent cannot impersonate users',
      CLUSTER_STATUS_REASON_ACCESS_REVOKED: 'agent access revoked',
      CLUSTER_STATUS_REASON_ACCESS_UNAVAILABLE: 'agent access credential unavailable',
    })
    expect(agentClusterWords.phaseHints).toEqual({
      pending: 'Registered; waiting for its agent tunnel to be verified. Click to open.',
      revoked: 'Agent access was revoked. An admin can recover it in Admins area → Cluster agents.',
      error: 'The agent registration is in an error state. See Admins area → Cluster agents.',
    })
    expect(agentClusterWords.degradedHint).toBe('The hub keeps checking the cluster through its agent. Click to open.')
    expect(agentClusterWords.replicasHint).toBe(
      'The agent\'s tunnel is missing on some gateway replicas. Requests go through the others, '
      + 'and the agent reconnects by itself. Click to open.')
    expect(agentClusterWords.replicasNote?.(2, 3)).toBe('2/3 gateway replicas')
  })

  // Every reason the core labels neutrally has an agent label too, so a reason
  // the core adds later is not shown in neutral words beside the agent ones.
  it('labels every reason the core labels', () => {
    const names = Object.keys(ProtoClusterStatusReason).filter((name) => Number.isNaN(Number(name)))
    let labeled = 0
    for (const name of names) {
      const reason = `CLUSTER_STATUS_REASON_${name}` as ClusterStatusReason
      const neutral = remoteHealthReasonLabel(reason) // no extension installed here
      if (neutral === undefined) continue
      labeled++
      expect(agentClusterWords.reasonLabels?.[reason], reason).toBeDefined()
    }
    expect(labeled).toBeGreaterThan(0)
  })

  it('lets only an agent key join late', () => {
    expect(isAgentClusterKey('rc-3f2b')).toBe(true)
    expect(isAgentClusterKey('rc-')).toBe(false)
    expect(isAgentClusterKey('prod')).toBe(false)
    expect(agentClusterWords.mayJoinLate?.('rc-x')).toBe(true)
  })

  describe('through the core', () => {
    useExtension({ remoteClusters: agentClusterWords })

    it('the core\'s projection speaks of agents', () => {
      expect(remoteClusterState({
        phase: 'CLUSTER_PHASE_ACTIVE', status: 'CLUSTER_STATUS_DEGRADED',
        reason: 'CLUSTER_STATUS_REASON_TUNNEL_UNAVAILABLE', tunnelReplicas: { expected: 3, connected: 0 },
      }).summary).toBe('Degraded · agent tunnel unavailable · 0/3 gateway replicas')
      expect(remoteClusterWords().connectedLabel).toBe('Agent-connected')
    })
  })
})
