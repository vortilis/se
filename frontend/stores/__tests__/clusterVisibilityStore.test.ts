/**
 * clusterVisibilityStore.test.ts — /admin/visibility state: availability to
 * an OIDC admin with agents or without, compare-and-swap writes with the last revision,
 * a full re-read after every write (Aborted included), client-side validation
 * before any call, one write at a time and late reads dropped after reset();
 * bulk writes: the re-read wins over a read started meanwhile, the clusters
 * that changed after a conflict, Scout's 1000-cluster limit.
 */
import { describe, it, expect, beforeEach, vi } from 'vitest'
import { setActivePinia, createPinia } from 'pinia'
import { ConnectError, Code } from '@connectrpc/connect'
import type { ClusterVisibilityEntry, ClusterVisibilityView } from '@/enterprise/services/adapters/types-visibility'

const visibilityApi: Record<string, ReturnType<typeof vi.fn>> = {
  get: vi.fn(), set: vi.fn(), reset: vi.fn(), setMany: vi.fn(), resetMany: vi.fn(),
}
const mockClient: Record<string, unknown> = {
  listClusters: vi.fn(),
  watchClusters: vi.fn(() => () => {}),
  onConnectionChange: vi.fn(() => () => {}),
  getConnectionState: vi.fn(() => ({ status: 'connected' })),
  visibility: visibilityApi,
}
vi.mock('@/services/scoutClient', () => ({
  isWailsMode: false,
  useScoutClient: () => mockClient,
}))
vi.mock('@/stores/subscriptionDebugStore', () => ({
  useSubscriptionDebugStore: () => ({ reportEvent: vi.fn(), reportSubscribe: vi.fn(), confirmUnsubscribe: vi.fn() }),
}))
vi.mock('@/composables/usePlatform', () => ({ isDesktopMode: () => false }))
const config = vi.hoisted(() => ({ values: {} as Record<string, string> }))
vi.mock('@/services/runtimeConfig', () => ({
  runtimeConfig: { get: (key: string) => config.values[key], isInitialized: () => true },
}))
vi.mock('@/enterprise/edition', () => ({
  useServerEdition: () => ({ oidcManaged: { value: true }, deployment: { value: 'server' } }),
  serverEditionFacts: () => ({ oidcManaged: true, deployment: 'server' }),
}))

import { useSessionStore } from '@/enterprise/stores/sessionStore'
import { useClusterVisibilityStore } from '@/enterprise/stores/clusterVisibilityStore'
import { seIdentity } from '@/enterprise/identity'
import { useExtension } from '@/test/extension'

// The session reaches the core's useHubAdmin through VorPilot Server's identity source.
useExtension({ identity: seIdentity })
import { VISIBILITY_CONFLICT_TEXT } from '@/enterprise/lib/clusterVisibility'

function row(clusterId: string, mode: ClusterVisibilityEntry['policy']['mode'] = 'CLUSTER_VISIBILITY_MODE_ALL_AUTHENTICATED'): ClusterVisibilityEntry {
  return {
    clusterId, displayName: clusterId, provider: 'CLUSTER_PROVIDER_DIRECT',
    policy: { mode, groups: [] }, explicit: false, orphan: false, invalid: false,
  }
}
const view = (revision: string, ...clusters: ClusterVisibilityEntry[]): ClusterVisibilityView => ({ revision, clusters })

describe('clusterVisibilityStore', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.clearAllMocks()
    mockClient.visibility = visibilityApi
    config.values = { SCOUT_AGENT_ENROLLMENT_ENABLED: 'true' }
    useSessionStore().isAdmin = true
    useSessionStore().serverSessionKnown = true
  })

  it('is available only to an admin with a visibility block', () => {
    const store = useClusterVisibilityStore()
    expect(store.available).toBe(true)
    useSessionStore().isAdmin = false
    expect(store.available).toBe(false)
    useSessionStore().isAdmin = true
    mockClient.visibility = undefined
    setActivePinia(createPinia())
    useSessionStore().isAdmin = true
    useSessionStore().serverSessionKnown = true
    expect(useClusterVisibilityStore().available).toBe(false)
  })

  it('is available without agents: the policy governs kubeconfig clusters too', () => {
    config.values = {}
    expect(useClusterVisibilityStore().available).toBe(true)
  })

  it('loads rows and the revision', async () => {
    visibilityApi.get.mockResolvedValue(view('7', row('a'), row('b')))
    const store = useClusterVisibilityStore()
    await store.load()
    expect(store.rows.map(r => r.clusterId)).toEqual(['a', 'b'])
    expect(store.revision).toBe('7')
    expect(store.loaded).toBe(true)
    expect(store.loadError).toBeNull()
  })

  it('keeps the last view and reports a failed read', async () => {
    visibilityApi.get.mockResolvedValueOnce(view('7', row('a')))
    const store = useClusterVisibilityStore()
    await store.load()
    visibilityApi.get.mockRejectedValueOnce(new ConnectError('not loaded', Code.Unavailable))
    await store.load()
    expect(store.rows).toHaveLength(1)
    expect(store.loadError).toMatch(/cannot answer right now: not loaded/)
  })

  it('writes with the last revision and re-reads the whole view', async () => {
    visibilityApi.get
      .mockResolvedValueOnce(view('7', row('a')))
      .mockResolvedValueOnce(view('8', row('a', 'CLUSTER_VISIBILITY_MODE_ADMIN_ONLY')))
    visibilityApi.set.mockResolvedValue('8')
    const store = useClusterVisibilityStore()
    await store.load()

    const result = await store.setPolicy('a', { mode: 'CLUSTER_VISIBILITY_MODE_ADMIN_ONLY', groups: [] })

    expect(result).toEqual({ ok: true })
    expect(visibilityApi.set).toHaveBeenCalledWith('a', { mode: 'CLUSTER_VISIBILITY_MODE_ADMIN_ONLY', groups: [] }, '7')
    expect(visibilityApi.get).toHaveBeenCalledTimes(2)
    expect(store.revision).toBe('8')
    expect(store.rows[0].policy.mode).toBe('CLUSTER_VISIBILITY_MODE_ADMIN_ONLY')
  })

  it('re-reads on a conflict and reports it', async () => {
    visibilityApi.get.mockResolvedValueOnce(view('7', row('a'))).mockResolvedValueOnce(view('9', row('a')))
    visibilityApi.reset.mockRejectedValue(new ConnectError('revision moved', Code.Aborted))
    const store = useClusterVisibilityStore()
    await store.load()

    const result = await store.resetToDefault('a')

    expect(result).toEqual({ ok: false, conflict: true, error: VISIBILITY_CONFLICT_TEXT })
    expect(visibilityApi.reset).toHaveBeenCalledWith('a', '7', false)
    expect(store.revision).toBe('9')
  })

  it('reports other failures with their text and re-reads', async () => {
    visibilityApi.get.mockResolvedValue(view('7', row('a')))
    visibilityApi.set.mockRejectedValue(new ConnectError('cluster "a" is not in the cluster catalog', Code.NotFound))
    const store = useClusterVisibilityStore()
    await store.load()
    const result = await store.setPolicy('a', { mode: 'CLUSTER_VISIBILITY_MODE_ADMIN_ONLY', groups: [] })
    expect(result).toEqual({ ok: false, conflict: false, error: 'The cluster is no longer in the catalog.' })
    expect(visibilityApi.get).toHaveBeenCalledTimes(2)
  })

  it('validates before calling Scout', async () => {
    const store = useClusterVisibilityStore()
    const result = await store.setPolicy('a', { mode: 'CLUSTER_VISIBILITY_MODE_GROUPS', groups: [] })
    expect(result.ok).toBe(false)
    expect(result.error).toMatch(/at least one group/)
    expect(visibilityApi.set).not.toHaveBeenCalled()
  })

  it('runs one write at a time', async () => {
    let release!: (revision: string) => void
    visibilityApi.set.mockReturnValue(new Promise<string>(resolve => { release = resolve }))
    visibilityApi.get.mockResolvedValue(view('8', row('a')))
    const store = useClusterVisibilityStore()
    const first = store.setPolicy('a', { mode: 'CLUSTER_VISIBILITY_MODE_ADMIN_ONLY', groups: [] })
    const second = await store.resetToDefault('a')
    expect(second.ok).toBe(false)
    expect(second.error).toMatch(/still being saved/)
    release('8')
    expect((await first).ok).toBe(true)
    expect(store.saving).toBe(false)
  })

  it('drops a read that lands after reset()', async () => {
    let answer!: (v: ClusterVisibilityView) => void
    visibilityApi.get.mockReturnValue(new Promise<ClusterVisibilityView>(resolve => { answer = resolve }))
    const store = useClusterVisibilityStore()
    const pending = store.load()
    store.reset()
    answer(view('7', row('a')))
    await pending
    expect(store.rows).toEqual([])
    expect(store.loaded).toBe(false)
  })

  // A catalog-driven read that starts during a write must not
  // keep the write's own re-read from happening.
  it('re-reads after a write even when another read started meanwhile', async () => {
    let releaseWrite!: (revision: string) => void
    let answerStale!: (v: ClusterVisibilityView) => void
    visibilityApi.setMany = vi.fn(() => new Promise<string>(resolve => { releaseWrite = resolve }))
    visibilityApi.get
      .mockResolvedValueOnce(view('7', row('a')))
      .mockReturnValueOnce(new Promise<ClusterVisibilityView>(resolve => { answerStale = resolve }))
      .mockResolvedValueOnce(view('8', row('a', 'CLUSTER_VISIBILITY_MODE_ADMIN_ONLY')))
    const store = useClusterVisibilityStore()
    await store.load()
    const writing = store.setPolicyMany(['a'], { mode: 'CLUSTER_VISIBILITY_MODE_ADMIN_ONLY', groups: [] })
    const staleRead = store.load()
    releaseWrite('8')
    expect((await writing).ok).toBe(true)
    answerStale(view('7', row('a')))
    await staleRead
    expect(store.revision).toBe('8')
    expect(store.rows[0].policy.mode).toBe('CLUSTER_VISIBILITY_MODE_ADMIN_ONLY')
  })

  // With the new revision over the old rows, the next change,
  // decided on what the page shows, would silently undo this one.
  it('keeps the old revision when the re-read after a write fails', async () => {
    visibilityApi.get.mockResolvedValueOnce(view('1', row('k3d')))
    const store = useClusterVisibilityStore()
    await store.load()
    visibilityApi.set.mockResolvedValue('2')
    visibilityApi.get.mockRejectedValue(new ConnectError('no leader', Code.Unavailable))
    expect((await store.setPolicy('k3d', { mode: 'CLUSTER_VISIBILITY_MODE_ADMIN_ONLY', groups: [] })).ok).toBe(true)
    expect(store.revision).toBe('1')
    expect(store.loadError).toContain('no leader')
  })

  it('says which clusters the admin saw as gone: an orphan next to its member is not one', async () => {
    const orphan = (id: string) => ({ ...row(id), orphan: true })
    visibilityApi.get.mockResolvedValue(view('1', row('k3d'), row('rc-1'), orphan('rc-1'), orphan('away')))
    visibilityApi.reset.mockResolvedValue('2')
    visibilityApi.resetMany.mockResolvedValue('2')
    const store = useClusterVisibilityStore()
    await store.load()
    await store.resetToDefault('away')
    expect(visibilityApi.reset).toHaveBeenLastCalledWith('away', '1', true)
    await store.resetToDefault('rc-1')
    expect(visibilityApi.reset).toHaveBeenLastCalledWith('rc-1', '1', false)
    await store.resetManyToDefault(['k3d', 'rc-1', 'away'])
    expect(visibilityApi.resetMany).toHaveBeenLastCalledWith(['k3d', 'rc-1', 'away'], '1', ['away'])
  })

  it('refuses a default Scout would refuse, without calling it', async () => {
    const setDefault = vi.fn()
    mockClient.visibility = { ...visibilityApi, setDefault }
    const store = useClusterVisibilityStore()
    expect((await store.setDefault({ mode: 'CLUSTER_VISIBILITY_MODE_GROUPS', groups: [] }, undefined, '1')).error).toMatch(/at least one group/)
    expect((await store.setDefault(null, { mode: 'groups', groups: [] }, '1')).error).toMatch(/at least one group/)
    expect(setDefault).not.toHaveBeenCalled()
  })

  it('names each changed cluster once after a bulk conflict, a member turned orphan included', async () => {
    visibilityApi.resetMany = vi.fn().mockRejectedValue(new ConnectError('revision moved', Code.Aborted))
    visibilityApi.get
      .mockResolvedValueOnce(view('7', { ...row('a'), displayName: 'alpha', provider: 'CLUSTER_PROVIDER_REMOTE' }, row('b'), row('c')))
      .mockResolvedValueOnce(view('9', { ...row('a'), displayName: '', provider: 'CLUSTER_PROVIDER_REMOTE', orphan: true }, row('b'),
        row('c', 'CLUSTER_VISIBILITY_MODE_ADMIN_ONLY')))
    const store = useClusterVisibilityStore()
    await store.load()
    const result = await store.resetManyToDefault(['a', 'b', 'c'])
    expect(result.conflict).toBe(true)
    expect(result.changed).toEqual(['alpha', 'c'])
  })

  it('refuses a bulk change above Scout\'s limit without calling it', async () => {
    visibilityApi.setMany = vi.fn()
    const store = useClusterVisibilityStore()
    const ids = Array.from({ length: 1001 }, (_, i) => `c-${i}`)
    const result = await store.setPolicyMany(ids, { mode: 'CLUSTER_VISIBILITY_MODE_ADMIN_ONLY', groups: [] })
    expect(result.error).toMatch(/At most 1000/)
    expect(visibilityApi.setMany).not.toHaveBeenCalled()
  })

  it('does nothing without a visibility block', async () => {
    mockClient.visibility = undefined
    const store = useClusterVisibilityStore()
    await store.load()
    expect(store.loaded).toBe(false)
    expect((await store.resetToDefault('a')).ok).toBe(false)
  })
})
