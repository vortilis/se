/**
 * agentAdminStatus.test.ts — what only the /admin/agents details show: the
 * "Check now" result and the agent's certificate.
 */
import { describe, it, expect } from 'vitest'
import { agentCertificateState, agentProbeText } from '@/enterprise/features/agents/agentAdminStatus'
import type { ClusterStatus } from '@/services/adapters/types'

describe('agentProbeText', () => {
  // "passed" only when the check ran and was healthy.
  it.each([
    { status: 'CLUSTER_STATUS_HEALTHY', message: undefined, text: 'passed', tone: 'success' },
    { status: 'CLUSTER_STATUS_UNKNOWN', message: undefined, text: 'no check ran — try again in a few seconds', tone: 'neutral' },
    { status: 'CLUSTER_STATUS_DEGRADED', message: undefined, text: 'Degraded', tone: 'warning' },
    { status: 'CLUSTER_STATUS_UNHEALTHY', message: 'dial timeout', text: 'Unhealthy — dial timeout', tone: 'danger' },
    { status: 'CLUSTER_STATUS_DEGRADED', message: 'no agent is connected', text: 'Degraded — no agent is connected', tone: 'warning' },
    { status: 'CLUSTER_STATUS_UNKNOWN', message: 'The hub did not answer. Try again in a moment.', text: 'Unknown — The hub did not answer. Try again in a moment.', tone: 'neutral' },
  ] as { status: ClusterStatus; message?: string; text: string; tone: string }[])(
    '$status with "$message" → $text',
    ({ status, message, text, tone }) => {
      expect(agentProbeText({ status, errorMessage: message })).toEqual({ text, tone })
    },
  )
})

describe('agentCertificateState', () => {
  // An agent that could not reach the hub renews an expired
  // certificate on its own until the hub's grace ends; then only Recover helps.
  const NOW = 1_000_000
  it.each([
    { name: 'no registration', registration: undefined, status: 'unknown', tone: 'neutral' },
    { name: 'no certificate', registration: {}, status: 'unknown', tone: 'neutral' },
    { name: 'valid', registration: { certificateExpiresAt: NOW + 1 }, status: 'valid', tone: 'neutral' },
    { name: 'expired, within the grace', registration: { certificateExpiresAt: NOW - 1, certificateRenewableUntil: NOW + 1 }, status: 'renewing', tone: 'warning' },
    { name: 'expired, grace ends now', registration: { certificateExpiresAt: NOW - 1, certificateRenewableUntil: NOW }, status: 'recovery', tone: 'danger' },
    { name: 'expired, grace off', registration: { certificateExpiresAt: NOW - 1 }, status: 'recovery', tone: 'danger' },
    { name: 'expires now', registration: { certificateExpiresAt: NOW, certificateRenewableUntil: NOW + 1 }, status: 'renewing', tone: 'warning' },
  ] as { name: string; registration?: { certificateExpiresAt?: number; certificateRenewableUntil?: number }; status: string; tone: string }[])(
    '$name → $status',
    ({ registration, status, tone }) => {
      expect(agentCertificateState(registration, NOW)).toEqual({ status, tone })
    },
  )
})
