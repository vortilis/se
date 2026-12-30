/**
 * defaultAccess.test.ts — what a new hub-wide default does to the clusters
 * connected now: only clusters without a rule of their own
 * move, kubectl moves with either half, and a loss of access is told from a
 * gain.
 */
import { describe, it, expect } from 'vitest'
import { clusterCountText, defaultAccessChanges, defaultVisibilityText, type AccessChange } from '../defaultAccess'
import { kubectlDefaultsText, kubectlRowKey } from '../kubectlPolicy'
import type { ClusterVisibilityEntry, ClusterVisibilityPolicy } from '@/enterprise/services/adapters/types-visibility'
import type { KubectlClusterRow, KubectlPolicy, KubectlRule } from '@/enterprise/services/adapters/types-kube-access'

const everyone: ClusterVisibilityPolicy = { mode: 'CLUSTER_VISIBILITY_MODE_ALL_AUTHENTICATED', groups: [] }
const admins: ClusterVisibilityPolicy = { mode: 'CLUSTER_VISIBILITY_MODE_ADMIN_ONLY', groups: [] }
const inGroups = (...groups: string[]): ClusterVisibilityPolicy => ({ mode: 'CLUSTER_VISIBILITY_MODE_GROUPS', groups })
const rule = (mode: KubectlRule['mode'], ...groups: string[]): KubectlRule => ({ mode, groups })

function agent(id: string, over: Partial<ClusterVisibilityEntry> = {}): ClusterVisibilityEntry {
  return {
    clusterId: id, displayName: id, provider: 'CLUSTER_PROVIDER_REMOTE', policy: admins,
    explicit: false, orphan: false, invalid: false, ...over,
  }
}
const direct = (id: string, over: Partial<ClusterVisibilityEntry> = {}) =>
  agent(id, { provider: 'CLUSTER_PROVIDER_DIRECT', policy: everyone, ...over })

function kubectlRows(rows: ClusterVisibilityEntry[], value: KubectlRule, over: Record<string, Partial<KubectlClusterRow>> = {}) {
  return new Map(rows.map(row => [kubectlRowKey(row.provider, row.clusterId), {
    clusterId: row.clusterId, displayName: row.displayName, provider: row.provider, rule: value,
    explicit: false, unsupported: false, unsupportedReason: '', ...over[row.clusterId],
  }]))
}
const lines = (changes: AccessChange[]) =>
  changes.map(c => `${c.narrows ? '-' : '+'} ${clusterCountText(c)}: ${c.from} → ${c.to} (${c.clusters.join(', ')})`)

describe('defaultAccessChanges', () => {
  it('moves only clusters without a policy of their own, losses first', () => {
    const rows = [
      agent('b'), agent('a'), agent('own', { explicit: true, policy: inGroups('ops') }), agent('broken', { invalid: true }),
      agent('gone', { orphan: true }), direct('k3d'),
    ]
    const { visibility, kubectl } = defaultAccessChanges(rows, undefined, inGroups('dev'), undefined)
    expect(lines(visibility)).toEqual([
      '- 1 direct cluster: All signed-in users → Groups: dev (k3d)',
      '+ 2 agent clusters: Admins only → Groups: dev (a, b)',
    ])
    expect(kubectl).toEqual([])
  })

  it('goes back to the built-in default per connection', () => {
    const rows = [agent('a', { policy: inGroups('dev') }), direct('k3d', { policy: inGroups('dev') })]
    expect(lines(defaultAccessChanges(rows, undefined, null, undefined).visibility)).toEqual([
      '- 1 agent cluster: Groups: dev → Admins only (a)',
      '+ 1 direct cluster: Groups: dev → All signed-in users (k3d)',
    ])
  })

  it('compares groups as sets, and finds both a loss and none', () => {
    const rows = [agent('a', { policy: inGroups('ops', 'dev') })]
    expect(defaultAccessChanges(rows, undefined, inGroups('dev', 'ops'), undefined).visibility).toEqual([])
    expect(defaultAccessChanges(rows, undefined, inGroups('dev', 'ops', 'qa'), undefined).visibility[0].narrows).toBe(false)
    expect(defaultAccessChanges(rows, undefined, inGroups('dev', 'qa'), undefined).visibility[0].narrows).toBe(true)
  })

  it('opens kubectl with visibility alone where the rule lets everyone who sees the cluster in', () => {
    const rows = [agent('a'), agent('strict'), agent('eks')]
    const map = kubectlRows(rows, rule('all-authenticated'), {
      strict: { rule: rule('admin-only'), explicit: true }, eks: { unsupported: true },
    })
    expect(lines(defaultAccessChanges(rows, map, inGroups('dev'), undefined).kubectl))
      .toEqual(['+ 1 agent cluster: Admins only → Groups: dev (a)'])
  })

  it('moves kubectl on a cluster whose visibility is its own', () => {
    const rows = [agent('own', { explicit: true, policy: inGroups('ops') }), agent('hidden', { explicit: true })]
    const map = kubectlRows(rows, rule('admin-only'))
    const { visibility, kubectl } = defaultAccessChanges(rows, map, inGroups('dev'), rule('all-authenticated'))
    expect(visibility).toEqual([])
    expect(lines(kubectl)).toEqual(['+ 1 agent cluster: Admins only → Groups: ops (own)'])
  })

  it('says when kubectl needs a group of each half', () => {
    const rows = [agent('a')]
    const map = kubectlRows(rows, rule('admin-only'))
    const change = defaultAccessChanges(rows, map, inGroups('dev'), rule('groups', 'ops')).kubectl
    expect(lines(change)).toEqual(['+ 1 agent cluster: Admins only → Groups: dev (only those also in ops) (a)'])
    // A wider list asks for nothing more: nobody's access changes, nothing is said.
    const wider = [agent('a', { policy: inGroups('dev') })]
    expect(defaultAccessChanges(wider, kubectlRows(wider, rule('all-authenticated')), inGroups('dev'), rule('groups', 'ops', 'dev')).kubectl)
      .toEqual([])
    const seen = [agent('a', { policy: inGroups('dev') })]
    expect(defaultAccessChanges(seen, kubectlRows(seen, rule('all-authenticated')), inGroups('dev'), rule('groups', 'ops')).kubectl[0].narrows)
      .toBe(true)
  })

  it('off takes kubectl from admins too', () => {
    const rows = [agent('a')]
    expect(lines(defaultAccessChanges(rows, kubectlRows(rows, rule('admin-only')), null, rule('off')).kubectl))
      .toEqual(['- 1 agent cluster: Admins only → Nobody (a)'])
  })
})

describe('texts', () => {
  it('says what the default is, hub-wide and for one cluster', () => {
    const set = { policy: inGroups('dev', 'ops'), invalid: false }
    expect(defaultVisibilityText(set)).toBe('Groups: dev, ops')
    expect(defaultVisibilityText({ policy: null, invalid: true })).toBe('Admins only')
    expect(defaultVisibilityText({ policy: null, invalid: false })).toContain('Agent clusters: admins only')
    expect(defaultVisibilityText(undefined, 'CLUSTER_PROVIDER_REMOTE')).toBe('Admins only')
    expect(defaultVisibilityText(undefined, 'CLUSTER_PROVIDER_DIRECT')).toBe('All signed-in users')
  })

  it('names the connections only while the two kubectl defaults differ', () => {
    const policy = (d: KubectlRule, a: KubectlRule) => ({ directDefault: d, agentDefault: a }) as KubectlPolicy
    expect(kubectlDefaultsText(policy(rule('off'), rule('off')), { direct: true, agent: true })).toBe('Off')
    expect(kubectlDefaultsText(policy(rule('groups', 'ops'), rule('admin-only')), { direct: true, agent: true }))
      .toBe('Groups: ops for direct clusters, Admins only for agent clusters')
  })
})
