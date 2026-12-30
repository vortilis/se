/**
 * agentsStore.test.ts — /admin/agents state: availability, lastCheck only for
 * catalog clusters (a ListClusters answer never adds one), pruning of
 * per-cluster maps, token ordering, the reference-counted freshness timer,
 * late answers dropped after reset() and the English error texts.
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { nextTick } from 'vue'
import { setActivePinia, createPinia } from 'pinia'
import { ConnectError, Code } from '@connectrpc/connect'
import type { ClusterInfo } from '@/services/adapters/types'

const agentsApi = {
  getInstallParameters: vi.fn(),
  listEnrollmentTokens: vi.fn(),
  createEnrollmentToken: vi.fn(),
  createRecoveryToken: vi.fn(),
  revokeEnrollmentToken: vi.fn(),
  revokeAgentAccess: vi.fn(),
  getRegistration: vi.fn(),
  probeCluster: vi.fn(),
}
const mockClient = {
  listClusters: vi.fn(),
  watchClusters: vi.fn(() => () => {}),
  probeCluster: vi.fn(),
  onConnectionChange: vi.fn(() => () => {}),
  getConnectionState: vi.fn(() => ({ status: 'connected' })),
  agents: agentsApi,
}
vi.mock('@/services/scoutClient', () => ({
  isWailsMode: false,
  useScoutClient: () => mockClient,
}))
vi.mock('@/stores/subscriptionDebugStore', () => ({
  useSubscriptionDebugStore: () => ({ reportEvent: vi.fn(), reportSubscribe: vi.fn(), confirmUnsubscribe: vi.fn() }),
}))
const platform = vi.hoisted(() => ({ desktop: false }))
vi.mock('@/composables/usePlatform', () => ({ isDesktopMode: () => platform.desktop }))
const config = vi.hoisted(() => ({ values: {} as Record<string, string> }))
vi.mock('@/services/runtimeConfig', () => ({
  runtimeConfig: { get: (key: string) => config.values[key], isInitialized: () => true },
}))
// A VorPilot Server deployment: scout runs its OIDC session subsystem.
vi.mock('@/enterprise/edition', () => ({
  useServerEdition: () => ({ oidcManaged: { value: true }, deployment: { value: 'server' } }),
  serverEditionFacts: () => ({ oidcManaged: true, deployment: 'server' }),
}))

import { useClustersStore } from '@/stores/clustersStore'
import { useSessionStore } from '@/enterprise/stores/sessionStore'
import { agentErrorText, useAgentsStore } from '@/enterprise/stores/agentsStore'
import { seIdentity } from '@/enterprise/identity'
import { useExtension } from '@/test/extension'

// The session reaches the core's useHubAdmin through VorPilot Server's identity source.
useExtension({ identity: seIdentity })

function agent(context: string, lastCheck?: number): ClusterInfo {
  return {
    name: context, server: '', context, id: context, provider: 'CLUSTER_PROVIDER_REMOTE',
    phase: 'CLUSTER_PHASE_ACTIVE', status: 'CLUSTER_STATUS_HEALTHY', lastCheck,
  }
}

describe('agentsStore', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.clearAllMocks()
    platform.desktop = false
    config.values = { SCOUT_AGENT_ENROLLMENT_ENABLED: 'true' }
    useSessionStore().isAdmin = true
    useSessionStore().serverSessionKnown = true
  })
  afterEach(() => vi.useRealTimers())

  it('is available only to a cloud admin with agents enabled', () => {
    const store = useAgentsStore()
    expect(store.available).toBe(true)
    useSessionStore().isAdmin = false
    expect(store.available).toBe(false)
    useSessionStore().isAdmin = true
    config.values = {}
    setActivePinia(createPinia())
    useSessionStore().isAdmin = true
    useSessionStore().serverSessionKnown = true
    expect(useAgentsStore().available).toBe(false)
  })

  it('keeps lastCheck only for agent clusters already in the catalog', async () => {
    useClustersStore().clusters = [agent('rc-a')]
    mockClient.listClusters.mockResolvedValue([
      agent('rc-a', 1000),
      agent('rc-phantom', 2000),
      { ...agent('direct', 3000), provider: 'CLUSTER_PROVIDER_DIRECT' },
    ])
    const store = useAgentsStore()
    await store.refreshLastChecks()
    expect([...store.lastChecks.entries()]).toEqual([['rc-a', 1000]])
    expect(useClustersStore().clusters.map(c => c.context)).toEqual(['rc-a'])
  })

  it('prunes per-cluster state when a cluster leaves the catalog', async () => {
    const clusters = useClustersStore()
    clusters.clusters = [agent('rc-a'), agent('rc-b')]
    agentsApi.getRegistration.mockImplementation(async (id: string) => ({
      clusterId: id, displayName: id, phase: 'CLUSTER_PHASE_ACTIVE', routeHost: `${id}.vorp-agent.svc.cluster.local`,
    }))
    const store = useAgentsStore()
    await store.loadRegistration('rc-a')
    await store.loadRegistration('rc-b')
    expect(store.registrations.size).toBe(2)

    clusters.clusters = [agent('rc-a')]
    await nextTick()
    expect([...store.registrations.keys()]).toEqual(['rc-a'])
  })

  it('does not keep a registration for a cluster missing from the catalog', async () => {
    agentsApi.getRegistration.mockResolvedValue({ clusterId: 'rc-x', displayName: 'x', phase: 'CLUSTER_PHASE_PENDING', routeHost: 'h' })
    const store = useAgentsStore()
    expect(await store.loadRegistration('rc-x')).toBeUndefined()
    expect(store.registrations.size).toBe(0)
  })

  it('lists tokens newest first and records an error text', async () => {
    agentsApi.listEnrollmentTokens.mockResolvedValueOnce([
      { tokenId: 'old', createdAt: 1 }, { tokenId: 'new', createdAt: 2 },
    ])
    const store = useAgentsStore()
    await store.loadTokens()
    expect(store.tokens.map(t => t.tokenId)).toEqual(['new', 'old'])

    agentsApi.listEnrollmentTokens.mockRejectedValueOnce(new ConnectError('admin access required', Code.PermissionDenied))
    await store.loadTokens()
    expect(store.tokensError).toBe('Admin access is required.')
  })

  it('records a failing check without throwing and refreshes freshness', async () => {
    useClustersStore().clusters = [agent('rc-a')]
    agentsApi.probeCluster.mockResolvedValue({ status: 'CLUSTER_STATUS_UNHEALTHY', errorMessage: 'dial timeout' })
    mockClient.listClusters.mockResolvedValue([agent('rc-a', 5000)])
    const store = useAgentsStore()
    await store.checkNow('rc-a')
    expect(store.probeResults.get('rc-a')).toMatchObject({ status: 'CLUSTER_STATUS_UNHEALTHY', errorMessage: 'dial timeout' })
    expect(store.probing.has('rc-a')).toBe(false)
    await vi.waitFor(() => expect(store.lastChecks.get('rc-a')).toBe(5000))
  })

  it('runs one freshness timer for nested users and clears state when the last one stops', async () => {
    vi.useFakeTimers()
    useClustersStore().clusters = [agent('rc-a')]
    mockClient.listClusters.mockResolvedValue([agent('rc-a', 1)])
    const store = useAgentsStore()
    store.startFreshness()
    store.startFreshness()
    expect(mockClient.listClusters).toHaveBeenCalledTimes(1)
    await vi.advanceTimersByTimeAsync(30_000)
    expect(mockClient.listClusters).toHaveBeenCalledTimes(2)
    store.stopFreshness()
    await vi.advanceTimersByTimeAsync(30_000)
    expect(mockClient.listClusters).toHaveBeenCalledTimes(3)
    store.stopFreshness()
    expect(store.lastChecks.size).toBe(0)
    await vi.advanceTimersByTimeAsync(60_000)
    expect(mockClient.listClusters).toHaveBeenCalledTimes(3)
  })

  it('re-reads the token inventory when a cluster registers while the page is open', async () => {
    // Without the refresh the token that registered a cluster would show 0 / 1 until Reload.
    mockClient.listClusters.mockResolvedValue([])
    agentsApi.listEnrollmentTokens.mockResolvedValue([])
    const clusters = useClustersStore()
    clusters.clusters = [agent('rc-a')]
    const store = useAgentsStore()
    await nextTick()
    expect(agentsApi.listEnrollmentTokens).not.toHaveBeenCalled()

    store.startFreshness()
    clusters.clusters = [agent('rc-a'), agent('rc-new')]
    await nextTick()
    expect(agentsApi.listEnrollmentTokens).toHaveBeenCalledTimes(1)

    clusters.clusters = [agent('rc-new')]
    await nextTick()
    expect(agentsApi.listEnrollmentTokens).toHaveBeenCalledTimes(1)
    store.stopFreshness()

    clusters.clusters = [agent('rc-new'), agent('rc-later')]
    await nextTick()
    expect(agentsApi.listEnrollmentTokens).toHaveBeenCalledTimes(1)
  })

  it('drops answers that land after the page let its state go', async () => {
    // A slow read must not refill state after reset().
    useClustersStore().clusters = [agent('rc-a')]
    let releaseTokens: (value: unknown) => void = () => {}
    agentsApi.listEnrollmentTokens.mockReturnValueOnce(new Promise(resolve => { releaseTokens = resolve }))
    let releaseRegistration: (value: unknown) => void = () => {}
    agentsApi.getRegistration.mockReturnValueOnce(new Promise(resolve => { releaseRegistration = resolve }))
    let releaseProbe: (value: unknown) => void = () => {}
    agentsApi.probeCluster.mockReturnValueOnce(new Promise(resolve => { releaseProbe = resolve }))
    let releaseList: (value: unknown) => void = () => {}
    mockClient.listClusters.mockReturnValueOnce(new Promise(resolve => { releaseList = resolve }))
    const store = useAgentsStore()

    const pending = [store.loadTokens(), store.loadRegistration('rc-a'), store.checkNow('rc-a'), store.refreshLastChecks()]
    store.reset()
    releaseTokens([{ tokenId: 'late', createdAt: 1 }])
    releaseRegistration({ clusterId: 'rc-a', displayName: 'a', phase: 'CLUSTER_PHASE_ACTIVE', routeHost: 'h' })
    releaseProbe({ status: 'CLUSTER_STATUS_HEALTHY' })
    releaseList([agent('rc-a', 7000)])
    await Promise.all(pending)

    expect(store.tokens).toEqual([])
    expect(store.registrations.size).toBe(0)
    expect(store.probeResults.size).toBe(0)
    expect(store.lastChecks.size).toBe(0)
  })

  it('maps gRPC codes to English texts', () => {
    expect(agentErrorText(new ConnectError('x', Code.Unimplemented))).toBe('Agents are not enabled on this hub.')
    expect(agentErrorText(new ConnectError('x', Code.NotFound))).toBe('The agent registration no longer exists.')
    expect(agentErrorText(new ConnectError('ttl_seconds exceeds the configured maximum', Code.InvalidArgument)))
      .toBe('ttl_seconds exceeds the configured maximum')
    expect(agentErrorText(new Error('boom'))).toBe('boom')
  })
})
