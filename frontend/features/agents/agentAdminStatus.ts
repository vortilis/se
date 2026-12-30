/**
 * agentAdminStatus.ts — what only the /admin/agents details show of an agent:
 * the result of "Check now" and the agent's certificate. Both come
 * from the admin registration view, not the catalog (the core's
 * lib/remoteClusterStatus.ts is the list's projection every view shares; its
 * words are agentClusterWords.ts).
 */
import type { ClusterStatus } from '@/services/adapters/types'
import type { AgentRegistration } from '@/enterprise/services/adapters/types-agents'
import { remoteHealthOf, type RemoteTone as AgentTone } from '@/lib/remoteClusterStatus'

/**
 * Text of a "Check now" result (ProbeCluster). "passed" is only HEALTHY with no
 * detail: scout answers UNKNOWN with no text when no check ran at all (a leader
 * failover, health checks disabled, the epoch ended mid-wait).
 */
export function agentProbeText(result: { status: ClusterStatus; errorMessage?: string }): { text: string; tone: AgentTone } {
  const health = remoteHealthOf(result.status)
  if (result.errorMessage) {
    return { text: `${health.label} — ${result.errorMessage}`, tone: health.tone }
  }
  if (health.health === 'healthy') return { text: 'passed', tone: 'success' }
  if (health.health === 'unknown') return { text: 'no check ran — try again in a few seconds', tone: 'neutral' }
  return { text: health.label, tone: health.tone }
}

/**
 * The agent's certificate as the hub sees it. An agent that could
 * not reach the hub longer than its certificate lasts renews it on its own when
 * it gets through, until the hub's grace ends; after that only Recover helps.
 * `unknown` — no certificate (not enrolled yet, revoked) or a hub that does not
 * report it.
 */
export type AgentCertificateStatus = 'valid' | 'renewing' | 'recovery' | 'unknown'

export function agentCertificateState(
  registration: Pick<AgentRegistration, 'certificateExpiresAt' | 'certificateRenewableUntil'> | undefined,
  now: number,
): { status: AgentCertificateStatus; tone: AgentTone } {
  const expiresAt = registration?.certificateExpiresAt
  if (expiresAt === undefined) return { status: 'unknown', tone: 'neutral' }
  if (expiresAt > now) return { status: 'valid', tone: 'neutral' }
  const renewableUntil = registration?.certificateRenewableUntil
  if (renewableUntil !== undefined && renewableUntil > now) return { status: 'renewing', tone: 'warning' }
  return { status: 'recovery', tone: 'danger' }
}
