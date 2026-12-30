/**
 * kubectlUsers.ts — the rows of the users table on Admins → kubectl access:
 * every user with tokens, and every user with a lease
 * renewal entry of their own (added by name before any token), with what a
 * UserGroups object applied. Pure, so the table's
 * grouping, lease and renewal labels are tested without mounting.
 */
import type { KubeLeaseRenewal, KubeToken, KubectlPolicy } from '@/enterprise/services/adapters/types-kube-access'
import { normalizeKubeUser } from '@/enterprise/stores/kubectlPolicyStore'

export interface KubectlUserRow {
  /** The name as the tokens carry it, else the entry's key. */
  user: string
  /** The entry key: trimmed, lower case. */
  key: string
  tokens: KubeToken[]
  lastUsedAt: number
  /** The end of the live lease, 0 when there is none. */
  leaseExpiresAt: number
  /** The user's own lease renewal, null when the default applies. */
  ownRenewal: KubeLeaseRenewal | null
  /** The renewal in effect. */
  renewal: KubeLeaseRenewal
  /** The groups come from a UserGroups object. */
  groupsFromObject: boolean
  /** The user's UserGroups object turned kubectl off. */
  disabled: boolean
}

/** The two renewal modes as the page names them. */
export const LEASE_RENEWAL_OPTIONS: { mode: KubeLeaseRenewal; label: string; hint: string }[] = [
  {
    mode: 'sign-in',
    label: 'Sign in again',
    hint: 'Only VorPilot or the renewal page renews the lease, with fresh groups from the identity provider.',
  },
  {
    mode: 'kubectl-use',
    label: 'Renew on kubectl use',
    hint: 'kubectl keeps a lease that has not ended going, with the groups it has. For trust within the company.',
  },
]

export function renewalLabel(mode: KubeLeaseRenewal): string {
  return mode === 'kubectl-use' ? 'On kubectl use' : 'Sign in'
}

/** One row per user, sorted by name; users with an entry and no tokens included. */
export function kubectlUserRows(tokens: KubeToken[], policy: KubectlPolicy | null): KubectlUserRow[] {
  const entries = policy?.leaseRenewalUsers ?? {}
  const fallback = policy?.leaseRenewalDefault ?? 'sign-in'
  const byKey = new Map<string, { user: string; tokens: KubeToken[] }>()
  for (const token of tokens) {
    const key = normalizeKubeUser(token.user)
    const row = byKey.get(key) ?? { user: token.user, tokens: [] }
    row.tokens.push(token)
    byKey.set(key, row)
  }
  for (const key of Object.keys(entries)) {
    if (!byKey.has(key)) byKey.set(key, { user: key, tokens: [] })
  }
  return [...byKey.entries()]
    .map(([key, { user, tokens: own }]) => {
      const ownRenewal = entries[key] ?? null
      return {
        user,
        key,
        tokens: own,
        lastUsedAt: Math.max(0, ...own.map(t => t.lastUsedAt)),
        leaseExpiresAt: Math.max(0, ...own.map(t => t.leaseExpiresAt)),
        ownRenewal,
        renewal: ownRenewal ?? fallback,
        groupsFromObject: own.some(t => t.groupsFromObject),
        disabled: own.some(t => t.kubectlDisabled),
      }
    })
    .sort((a, b) => a.user.localeCompare(b.user))
}

/** A short "how long ago" for the last use. */
export function lastUsedText(ms: number, now = Date.now()): string {
  if (!ms) return '—'
  const minutes = Math.max(0, Math.round((now - ms) / 60_000))
  if (minutes < 1) return 'Just now'
  if (minutes < 60) return `${minutes} min ago`
  const hours = Math.round(minutes / 60)
  if (hours < 24) return `${hours} h ago`
  const days = Math.round(hours / 24)
  return days === 1 ? '1 day ago' : `${days} days ago`
}
