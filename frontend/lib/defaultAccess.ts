/**
 * defaultAccess.ts — the hub-wide default access: what it
 * says in words, and what a change of it does to the clusters the hub has now.
 *
 * A change is shown as what people gain and lose, not as the setting that
 * moved: who sees a cluster, and who has kubectl on it, which is visibility
 * AND the kubectl rule. The two halves are set apart per cluster, so a change
 * of one alone moves kubectl on clusters whose other half is their own.
 *
 * An audience is a conjunction of group lists ("in one of these, and in one of
 * those"): none is everyone who signs in. Admins see every cluster, and have
 * kubectl on every cluster where it is not off.
 */
import { visibilityEntryLabel } from '@/enterprise/lib/clusterVisibility'
import { kubectlRowKey } from '@/enterprise/lib/kubectlPolicy'
import type { ClusterProvider } from '@/services/adapters/types-core'
import type {
  ClusterVisibilityDefault, ClusterVisibilityEntry, ClusterVisibilityPolicy,
} from '@/enterprise/services/adapters/types-visibility'
import type { KubectlClusterRow, KubectlRule } from '@/enterprise/services/adapters/types-kube-access'

type Audience =
  | { kind: 'nobody' }
  | { kind: 'admins' }
  | { kind: 'users'; inOneOf: string[][] }
  /** A mode newer than this client. */
  | { kind: 'unknown' }

/** Clusters of one connection that all move from one audience to another. */
export interface AccessChange {
  key: string
  provider: ClusterProvider
  from: string
  to: string
  /** Somebody loses access. */
  narrows: boolean
  /** Cluster labels, sorted. */
  clusters: string[]
}

export interface DefaultAccessChanges {
  visibility: AccessChange[]
  kubectl: AccessChange[]
}

const isAgent = (provider: ClusterProvider) => provider === 'CLUSTER_PROVIDER_REMOTE'

/** The built-in default (VorPilot Server visibility/policy.go DefaultPolicy). */
export function builtInVisibility(provider: ClusterProvider): ClusterVisibilityPolicy {
  return { mode: isAgent(provider) ? 'CLUSTER_VISIBILITY_MODE_ADMIN_ONLY' : 'CLUSTER_VISIBILITY_MODE_ALL_AUTHENTICATED', groups: [] }
}

export const BUILT_IN_VISIBILITY_TEXT = 'Agent clusters: admins only. Direct clusters: all signed-in users.'

function visibilityAudience(policy: ClusterVisibilityPolicy): Audience {
  switch (policy.mode) {
    case 'CLUSTER_VISIBILITY_MODE_ALL_AUTHENTICATED': return { kind: 'users', inOneOf: [] }
    case 'CLUSTER_VISIBILITY_MODE_GROUPS': return { kind: 'users', inOneOf: [normalized(policy.groups)] }
    case 'CLUSTER_VISIBILITY_MODE_ADMIN_ONLY': return { kind: 'admins' }
    default: return { kind: 'unknown' }
  }
}

/** Who has kubectl: those who see the cluster and whom the rule lets in. */
function kubectlAudience(visible: Audience, rule: KubectlRule): Audience {
  if (rule.mode === 'off') return { kind: 'nobody' }
  if (rule.mode === 'unknown' || visible.kind === 'unknown') return { kind: 'unknown' }
  if (rule.mode === 'admin-only' || visible.kind !== 'users') return { kind: 'admins' }
  if (rule.mode === 'all-authenticated') return visible
  const lists = [...visible.inOneOf, normalized(rule.groups)]
  // A list that holds another one whole asks for nothing more than that one.
  const needed = lists.filter((list, i) =>
    !lists.some((other, j) => j !== i && other.every(group => list.includes(group)) && (other.length < list.length || j < i)))
  return { kind: 'users', inOneOf: needed }
}

function normalized(groups: string[]): string[] {
  return [...new Set(groups)].sort()
}

function audienceText(audience: Audience): string {
  switch (audience.kind) {
    case 'nobody': return 'Nobody'
    case 'admins': return 'Admins only'
    case 'unknown': return 'Unknown'
    case 'users': {
      if (audience.inOneOf.length === 0) return 'All signed-in users'
      const [first, ...rest] = audience.inOneOf
      return `Groups: ${first.join(', ')}${rest.map(groups => ` (only those also in ${groups.join(' or ')})`).join('')}`
    }
  }
}

/** Whether everyone of `inner` is surely in `outer`. */
function contains(outer: Audience, inner: Audience): boolean {
  if (inner.kind === 'nobody') return true
  if (outer.kind === 'unknown' || inner.kind === 'unknown' || outer.kind === 'nobody') return false
  if (inner.kind === 'admins') return true
  if (outer.kind === 'admins') return false
  return outer.inOneOf.every(wide => inner.inOneOf.some(narrow => narrow.every(group => wide.includes(group))))
}

class Changes {
  private readonly byKey = new Map<string, AccessChange>()

  add(row: ClusterVisibilityEntry, from: Audience, to: Audience): void {
    const change = { from: audienceText(from), to: audienceText(to) }
    if (change.from === change.to) return
    const key = JSON.stringify([row.provider, change.from, change.to])
    const known = this.byKey.get(key)
      ?? { key, provider: row.provider, ...change, narrows: !contains(to, from), clusters: [] }
    known.clusters.push(visibilityEntryLabel(row))
    this.byKey.set(key, known)
  }

  /** Those that take access away first, then the largest. */
  list(): AccessChange[] {
    for (const change of this.byKey.values()) change.clusters.sort((a, b) => a.localeCompare(b))
    return [...this.byKey.values()].sort((a, b) =>
      Number(b.narrows) - Number(a.narrows) || b.clusters.length - a.clusters.length || a.key.localeCompare(b.key))
  }
}

/**
 * What a new default does to the clusters in `rows`. `policy` null is the
 * built-in one; `kubectlRule` undefined leaves the kubectl rules as they are.
 * Without `kubectlRows` (a hub without kubectl access) only visibility moves.
 * Orphans have no cluster, and a cluster kubectl cannot serve has no kubectl
 * to change.
 */
export function defaultAccessChanges(
  rows: ClusterVisibilityEntry[],
  kubectlRows: Map<string, KubectlClusterRow> | undefined,
  policy: ClusterVisibilityPolicy | null,
  kubectlRule: KubectlRule | undefined,
): DefaultAccessChanges {
  const visibility = new Changes()
  const kubectl = new Changes()
  for (const row of rows) {
    if (row.orphan) continue
    const own = row.explicit || row.invalid
    const before = visibilityAudience(row.policy)
    const after = own ? before : visibilityAudience(policy ?? builtInVisibility(row.provider))
    visibility.add(row, before, after)
    const rule = kubectlRows?.get(kubectlRowKey(row.provider, row.clusterId))
    if (!rule || rule.unsupported) continue
    kubectl.add(row, kubectlAudience(before, rule.rule), kubectlAudience(after, rule.explicit ? rule.rule : kubectlRule ?? rule.rule))
  }
  return { visibility: visibility.list(), kubectl: kubectl.list() }
}

/** The default as one line; for one connection when `provider` is given. */
export function defaultVisibilityText(value: ClusterVisibilityDefault | undefined, provider?: ClusterProvider): string {
  if (value?.invalid) return 'Admins only'
  if (value?.policy) return audienceText(visibilityAudience(value.policy))
  return provider ? audienceText(visibilityAudience(builtInVisibility(provider))) : BUILT_IN_VISIBILITY_TEXT
}

/** "41 agent clusters", "1 direct cluster". */
export function clusterCountText(change: AccessChange): string {
  const count = change.clusters.length
  return `${count} ${isAgent(change.provider) ? 'agent' : 'direct'} ${count === 1 ? 'cluster' : 'clusters'}`
}
