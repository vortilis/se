/**
 * agentsPageParts.test.ts — the rest of /admin/agents: the
 * token inventory (expired, exhausted, recovery target, two-click revoke), the
 * agent clusters table (order, phase and health columns, ERROR tone, empty
 * state, expanding a row), a cluster's details (the agent certificate and
 * Recover for an expired one; the agent upgrade mark with its command; the
 * hub's rename and back to the agent's name) and the page itself (loading line
 * while resolving, the refusal text, starting and stopping its reads with
 * availability).
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { ref } from 'vue'
import { mount, flushPromises, enableAutoUnmount } from '@vue/test-utils'
import { setActivePinia, createPinia } from 'pinia'
import { createRouter, createMemoryHistory } from 'vue-router'
import type { ClusterInfo } from '@/services/adapters/types'
import type { AgentInstallParameters, EnrollmentTokenInfo } from '@/enterprise/services/adapters/types-agents'

const params: AgentInstallParameters = {
  ready: true, unavailableReason: '',
  controlAddress: 'agents.example.com:443', controlServerName: 'agents.example.com',
  tunnelAddress: 'tunnel.example.com:443', tunnelServerName: 'tunnel.example.com',
  caBundlePem: '-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\n',
  namespace: 'vorp-agent', chartRef: 'vorpilot-agent',
  imageRepository: 'example/scout', imageTag: '1.2.3', imageDigest: '',
  tokenDefaultTtlSeconds: 86400, tokenMaxTtlSeconds: 2592000, tokenDefaultInstallations: 100, tokenMaxInstallations: 4096,
  groupPrefix: 'vorpilot:', adminGroups: ['cluster-admins'], viewerGroups: ['readonly'], imagePullSecrets: [],
  enrollmentRequestsEnabled: true, registryNamespace: 'hub-registry',
}

const agentsApi = {
  getInstallParameters: vi.fn(async () => params),
  listEnrollmentTokens: vi.fn(async (): Promise<EnrollmentTokenInfo[]> => []),
  createEnrollmentToken: vi.fn(),
  createRecoveryToken: vi.fn(),
  revokeEnrollmentToken: vi.fn(async () => {}),
  revokeAgentAccess: vi.fn(async () => {}),
  removeRegistration: vi.fn(async () => {}),
  setDisplayName: vi.fn(),
  getRegistration: vi.fn(async (clusterId: string) => ({
    clusterId, displayName: clusterId, phase: 'CLUSTER_PHASE_ACTIVE', routeHost: `r-${clusterId}.vorp-agent.svc.cluster.local`,
  })),
  probeCluster: vi.fn(async () => ({ status: 'CLUSTER_STATUS_HEALTHY' })),
}
const client = {
  listClusters: vi.fn(async () => []),
  watchClusters: vi.fn(() => () => {}),
  onConnectionChange: vi.fn(() => () => {}),
  getConnectionState: vi.fn(() => ({ status: 'connected' })),
  agents: agentsApi,
}
vi.mock('@/services/scoutClient', () => ({ isWailsMode: false, useScoutClient: () => client }))
vi.mock('@/stores/subscriptionDebugStore', () => ({
  useSubscriptionDebugStore: () => ({ reportEvent: vi.fn(), reportSubscribe: vi.fn(), confirmUnsubscribe: vi.fn() }),
}))
vi.mock('@/composables/keyboard/useDialogKeyboard', () => ({ useDialogKeyboard: () => ({ dialogRef: ref(null) }) }))
const { offered, resolving } = vi.hoisted(() => {
  // eslint-disable-next-line @typescript-eslint/no-require-imports
  const vue = require('vue')
  return { offered: vue.ref(true), resolving: vue.ref(false) }
})
vi.mock('@/enterprise/composables/useAgentOnboarding', () => ({ useAgentOnboarding: () => ({ offered, resolving }) }))

import { useClustersStore } from '@/stores/clustersStore'
import { useAgentsStore } from '@/enterprise/stores/agentsStore'
import EnrollmentTokensPanel from '../components/EnrollmentTokensPanel.vue'
import AgentClustersTable from '../components/AgentClustersTable.vue'
import AgentClusterDetails from '../components/AgentClusterDetails.vue'
import AgentsPage from '../AgentsPage.vue'

const slot = { template: '<div><slot /></div>' }
const stubs = { Dialog: slot, DialogContent: slot, DialogHeader: slot, DialogTitle: slot, DialogFooter: slot }
const HOUR = 3_600_000

// A page left mounted would react to the next test's `offered` and start reads.
enableAutoUnmount(afterEach)

function agent(context: string, name: string, phase: ClusterInfo['phase'], status: ClusterInfo['status'] = 'CLUSTER_STATUS_UNKNOWN'): ClusterInfo {
  return { name, server: '', context, id: context, provider: 'CLUSTER_PROVIDER_REMOTE', phase, status }
}

function token(id: string, overrides: Partial<EnrollmentTokenInfo> = {}): EnrollmentTokenInfo {
  return {
    tokenId: id, recovery: false, createdBy: 'admin@example.com', createdAt: Date.now() - HOUR,
    expiresAt: Date.now() + HOUR, maxInstallations: 2, usedInstallations: 0, ...overrides,
  }
}

describe('EnrollmentTokensPanel', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.clearAllMocks()
  })

  it('marks expired and exhausted tokens and names a recovery target', () => {
    useClustersStore().clusters = [agent('rc-1', 'prod-eu', 'CLUSTER_PHASE_REVOKED')]
    useAgentsStore().tokens = [
      token('aaaaaaaaaaaaaaaaaaaaaaaaaa', { expiresAt: Date.now() - HOUR }),
      token('bbbbbbbbbbbbbbbbbbbbbbbbbb', { usedInstallations: 2 }),
      token('cccccccccccccccccccccccccc', { recovery: true, recoveryClusterId: 'rc-1', maxInstallations: 1 }),
    ]
    const wrapper = mount(EnrollmentTokensPanel)
    const expired = wrapper.find('[data-testid="token-row-aaaaaaaaaaaaaaaaaaaaaaaaaa"]')
    expect(expired.text()).toContain('Expired')
    expect(expired.classes()).toContain('opacity-60')
    expect(wrapper.find('[data-testid="token-row-bbbbbbbbbbbbbbbbbbbbbbbbbb"]').text()).toContain('2 / 2')
    expect(wrapper.find('[data-testid="token-row-cccccccccccccccccccccccccc"]').text()).toContain('Recovery · prod-eu')
    expect(wrapper.text()).not.toContain('aaaaaaaaaaaaaaaaaaaaaaaaaa')
  })

  it('revokes only on the second click', async () => {
    useAgentsStore().tokens = [token('dddddddddddddddddddddddddd')]
    const wrapper = mount(EnrollmentTokensPanel)
    const button = () => wrapper.find('[data-testid="token-row-dddddddddddddddddddddddddd"] button')
    await button().trigger('click')
    expect(agentsApi.revokeEnrollmentToken).not.toHaveBeenCalled()
    expect(button().text()).toContain('Revoke')
    await button().trigger('click')
    await flushPromises()
    expect(agentsApi.revokeEnrollmentToken).toHaveBeenCalledWith('dddddddddddddddddddddddddd')
  })
})

describe('AgentClustersTable', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.clearAllMocks()
  })

  it('explains an empty catalog', () => {
    expect(mount(AgentClustersTable).text()).toContain('No agent-connected clusters yet')
  })

  it('sorts by name, shows phase and health apart, keeps ERROR in the danger tone, and expands a row', async () => {
    useClustersStore().clusters = [
      agent('rc-z', 'zeta', 'CLUSTER_PHASE_ACTIVE', 'CLUSTER_STATUS_HEALTHY'),
      agent('rc-a', 'alpha', 'CLUSTER_PHASE_ERROR'),
      { ...agent('direct', 'direct', undefined), provider: 'CLUSTER_PROVIDER_DIRECT' },
    ]
    const wrapper = mount(AgentClustersTable)
    const rows = wrapper.findAll('[data-testid^="agent-row-"]')
    expect(rows.map(r => r.attributes('data-testid'))).toEqual(['agent-row-rc-a', 'agent-row-rc-z'])
    const cells = (row: number) => rows[row].findAll('td')
    expect(cells(0)[2].text()).toBe('Error')
    expect(cells(0)[2].classes()).toContain('text-destructive')
    expect(cells(1)[2].text()).toBe('Active')
    expect(cells(1)[3].text()).toBe('Healthy')

    await rows[1].trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-testid="agent-cluster-details"]').exists()).toBe(true)
  })
})

describe('AgentClusterDetails — agent certificate', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.clearAllMocks()
  })

  async function mountDetails(certificate: { certificateExpiresAt?: number; certificateRenewableUntil?: number }) {
    agentsApi.getRegistration.mockImplementation(async (clusterId: string) => ({
      clusterId, displayName: clusterId, phase: 'CLUSTER_PHASE_ACTIVE', routeHost: `r-${clusterId}.vorp-agent.svc.cluster.local`,
      ...certificate,
    }))
    const cluster = agent('rc-1', 'prod-eu', 'CLUSTER_PHASE_ACTIVE', 'CLUSTER_STATUS_UNHEALTHY')
    useClustersStore().clusters = [cluster]
    await useAgentsStore().loadInstallParameters()
    const wrapper = mount(AgentClusterDetails, { props: { cluster } })
    await flushPromises()
    return wrapper
  }

  it('shows a valid certificate and offers no Recover on an Active cluster', async () => {
    const wrapper = await mountDetails({ certificateExpiresAt: Date.now() + 24 * HOUR })
    expect(wrapper.find('[data-testid="agent-certificate"]').text()).toContain('Valid until')
    expect(wrapper.find('[data-testid="agent-recover"]').exists()).toBe(false)
  })

  it('says an expired agent renews on its own within the grace, and still offers Recover', async () => {
    const wrapper = await mountDetails({ certificateExpiresAt: Date.now() - HOUR, certificateRenewableUntil: Date.now() + 24 * HOUR })
    const line = wrapper.find('[data-testid="agent-certificate"]')
    expect(line.text()).toContain('renews it on its own')
    expect(line.classes()).toContain('text-status-warning')
    expect(wrapper.find('[data-testid="agent-recover"]').exists()).toBe(true)
  })

  it('asks to recover once the grace ended', async () => {
    const wrapper = await mountDetails({ certificateExpiresAt: Date.now() - 2 * HOUR, certificateRenewableUntil: Date.now() - HOUR })
    const line = wrapper.find('[data-testid="agent-certificate"]')
    expect(line.text()).toContain('recover it')
    expect(line.classes()).toContain('text-destructive')
    expect(wrapper.find('[data-testid="agent-recover"]').exists()).toBe(true)
  })

  it('shows nothing about the certificate when the hub does not report it', async () => {
    const wrapper = await mountDetails({})
    expect(wrapper.find('[data-testid="agent-certificate"]').exists()).toBe(false)
    expect(wrapper.find('[data-testid="agent-recover"]').exists()).toBe(false)
  })

  function recoveryToken() {
    agentsApi.createRecoveryToken.mockResolvedValue({
      tokenId: 'recovery', token: 'v1.recovery.secret', expiresAt: Date.now() + HOUR,
      maxInstallations: 1, recovery: true, recoveryClusterId: 'rc-1',
    })
  }
  const progress = (wrapper: Awaited<ReturnType<typeof mountDetails>>) =>
    wrapper.find('[data-testid="agent-recovery-progress"]').text()

  it('follows a Recover started on an Active cluster through Pending back to Active', async () => {
    recoveryToken()
    const wrapper = await mountDetails({ certificateExpiresAt: Date.now() - 2 * HOUR })
    await wrapper.find('[data-testid="agent-recover"]').trigger('click')
    await flushPromises()
    expect(progress(wrapper)).toContain('renew its certificate or re-enroll')
    await wrapper.setProps({ cluster: agent('rc-1', 'prod-eu', 'CLUSTER_PHASE_PENDING') })
    expect(progress(wrapper)).toContain('Re-enrolled')
    await wrapper.setProps({ cluster: agent('rc-1', 'prod-eu', 'CLUSTER_PHASE_ACTIVE') })
    expect(progress(wrapper)).toContain('Waiting for the first health check')
  })

  it('does not call a Recover started on a Pending cluster re-enrolled before the phase moves', async () => {
    recoveryToken()
    agentsApi.getRegistration.mockImplementation(async (clusterId: string) => ({
      clusterId, displayName: clusterId, phase: 'CLUSTER_PHASE_PENDING', routeHost: 'r', certificateExpiresAt: Date.now() - HOUR,
    }))
    const cluster = agent('rc-1', 'prod-eu', 'CLUSTER_PHASE_PENDING')
    useClustersStore().clusters = [cluster]
    await useAgentsStore().loadInstallParameters()
    const wrapper = mount(AgentClusterDetails, { props: { cluster } })
    await flushPromises()
    await wrapper.find('[data-testid="agent-recover"]').trigger('click')
    await flushPromises()
    expect(progress(wrapper)).toContain('renew its certificate or re-enroll')
  })

  // An ordinary renewal changes neither phase nor health, so the open
  // panel reads the registration again once the shown expiry passes.
  it('reads the registration again when the shown certificate expires', async () => {
    vi.useFakeTimers()
    try {
      const first = Date.now() + 2_000
      agentsApi.getRegistration
        .mockImplementationOnce(async (clusterId: string) => ({
          clusterId, displayName: clusterId, phase: 'CLUSTER_PHASE_ACTIVE', routeHost: 'r', certificateExpiresAt: first,
        }))
        .mockImplementation(async (clusterId: string) => ({
          clusterId, displayName: clusterId, phase: 'CLUSTER_PHASE_ACTIVE', routeHost: 'r', certificateExpiresAt: first + 14 * 24 * HOUR,
        }))
      const cluster = agent('rc-1', 'prod-eu', 'CLUSTER_PHASE_ACTIVE', 'CLUSTER_STATUS_HEALTHY')
      useClustersStore().clusters = [cluster]
      const wrapper = mount(AgentClusterDetails, { props: { cluster } })
      await flushPromises()
      expect(agentsApi.getRegistration).toHaveBeenCalledTimes(1)
      await vi.advanceTimersByTimeAsync(6_000)
      await flushPromises()
      expect(agentsApi.getRegistration).toHaveBeenCalledTimes(2)
      expect(wrapper.find('[data-testid="agent-certificate"]').text()).toContain('Valid until')
      expect(wrapper.find('[data-testid="agent-recover"]').exists()).toBe(false)
    } finally {
      vi.useRealTimers()
    }
  })
})

describe('AgentClusterDetails — agent upgrade required', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.clearAllMocks()
  })

  async function mountDetails(agentUpgradeRequired: boolean) {
    agentsApi.getRegistration.mockImplementation(async (clusterId: string) => ({
      clusterId, displayName: clusterId, phase: 'CLUSTER_PHASE_ACTIVE', routeHost: 'r', agentUpgradeRequired,
    }))
    const cluster = agent('rc-1', 'prod-eu', 'CLUSTER_PHASE_ACTIVE', 'CLUSTER_STATUS_UNHEALTHY')
    useClustersStore().clusters = [cluster]
    await useAgentsStore().loadInstallParameters()
    const wrapper = mount(AgentClusterDetails, { props: { cluster } })
    await flushPromises()
    return wrapper
  }

  it("says the agent must be upgraded and shows the upgrade to the hub's version", async () => {
    const wrapper = await mountDetails(true)
    expect(wrapper.find('[data-testid="agent-upgrade-required"]').text()).toContain('Upgrade required')
    const command = wrapper.find('[data-testid="agent-upgrade-command"]').text()
    expect(command).toContain('--reset-then-reuse-values')
    expect(command).toContain('--set-string image.tag=1.2.3')
    expect(command).not.toContain('enrollment.token')
  })

  it('shows the mark without a command while the install parameters are not ready', async () => {
    agentsApi.getInstallParameters.mockResolvedValueOnce({ ...params, ready: false, unavailableReason: 'no ingress' })
    const wrapper = await mountDetails(true)
    expect(wrapper.find('[data-testid="agent-upgrade-required"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="agent-upgrade-command"]').exists()).toBe(false)
  })

  it('shows nothing for an agent on the current version', async () => {
    const wrapper = await mountDetails(false)
    expect(wrapper.find('[data-testid="agent-upgrade-required"]').exists()).toBe(false)
    expect(wrapper.find('[data-testid="agent-upgrade-command"]').exists()).toBe(false)
  })
})

describe('AgentClusterDetails — rename on the hub', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.clearAllMocks()
  })

  const stored = (displayName: string, overridden: boolean) => ({
    clusterId: 'rc-1', displayName, agentDisplayName: 'spoke', displayNameOverridden: overridden,
    phase: 'CLUSTER_PHASE_ACTIVE', routeHost: 'r',
  })

  async function mountDetails(overridden: boolean) {
    agentsApi.getRegistration.mockImplementation(async () => stored(overridden ? 'prod-east' : 'spoke', overridden))
    const cluster = agent('rc-1', overridden ? 'prod-east' : 'spoke', 'CLUSTER_PHASE_ACTIVE', 'CLUSTER_STATUS_HEALTHY')
    useClustersStore().clusters = [cluster]
    const wrapper = mount(AgentClusterDetails, { props: { cluster } })
    await flushPromises()
    return wrapper
  }

  it("names the agent's own name as the source and saves a trimmed rename", async () => {
    agentsApi.setDisplayName.mockResolvedValue(stored('prod-east', true))
    const wrapper = await mountDetails(false)
    expect(wrapper.find('[data-testid="agent-cluster-name-source"]').text()).toContain('agent.displayName')
    expect(wrapper.find('[data-testid="agent-cluster-name-reset"]').exists()).toBe(false)

    await wrapper.find('[data-testid="agent-cluster-rename"]').trigger('click')
    const input = wrapper.find('[data-testid="agent-cluster-name-input"]')
    await input.setValue('  prod-east ')
    await wrapper.find('form').trigger('submit')
    await flushPromises()
    expect(agentsApi.setDisplayName).toHaveBeenCalledWith('rc-1', 'prod-east')
    expect(wrapper.find('[data-testid="agent-cluster-name"]').text()).toContain('prod-east')
    expect(wrapper.find('[data-testid="agent-cluster-name-source"]').text()).toContain('The agent calls it spoke')
  })

  it('refuses an empty or unchanged name without a call', async () => {
    const wrapper = await mountDetails(false)
    await wrapper.find('[data-testid="agent-cluster-rename"]').trigger('click')
    await wrapper.find('form').trigger('submit')
    await wrapper.find('[data-testid="agent-cluster-name-input"]').setValue('   ')
    await wrapper.find('form').trigger('submit')
    await flushPromises()
    expect(wrapper.text()).toContain('Enter a name for the cluster.')
    expect(agentsApi.setDisplayName).not.toHaveBeenCalled()
  })

  it("goes back to the agent's name with an empty rename", async () => {
    agentsApi.setDisplayName.mockResolvedValue(stored('spoke', false))
    const wrapper = await mountDetails(true)
    expect(wrapper.find('[data-testid="agent-cluster-name-source"]').text()).toContain('Renamed on the hub')
    await wrapper.find('[data-testid="agent-cluster-name-reset"]').trigger('click')
    await flushPromises()
    expect(agentsApi.setDisplayName).toHaveBeenCalledWith('rc-1', '')
    expect(wrapper.find('[data-testid="agent-cluster-name-reset"]').exists()).toBe(false)
  })

  it('offers Rename only once the registration is read, and re-reads it on a new catalog name', async () => {
    let answer!: (r: ReturnType<typeof stored>) => void
    agentsApi.getRegistration.mockImplementationOnce(() => new Promise(resolve => { answer = resolve }))
    const cluster = agent('rc-1', 'spoke', 'CLUSTER_PHASE_ACTIVE', 'CLUSTER_STATUS_HEALTHY')
    useClustersStore().clusters = [cluster]
    const wrapper = mount(AgentClusterDetails, { props: { cluster } })
    await flushPromises()
    expect(wrapper.get('[data-testid="agent-cluster-rename"]').attributes('disabled')).toBeDefined()
    answer(stored('spoke', false))
    await flushPromises()
    expect(wrapper.get('[data-testid="agent-cluster-rename"]').attributes('disabled')).toBeUndefined()

    // The agent renamed through helm: the catalog brings the new name.
    agentsApi.getRegistration.mockImplementation(async () => ({ ...stored('spoke-2', false), agentDisplayName: 'spoke-2' }))
    const renamed = { ...cluster, name: 'spoke-2' }
    useClustersStore().clusters = [renamed]
    await wrapper.setProps({ cluster: renamed })
    await flushPromises()
    expect(agentsApi.getRegistration).toHaveBeenCalledTimes(2)
    expect(wrapper.get('[data-testid="agent-cluster-name"]').text()).toContain('spoke-2')
  })

  it('shows a refused rename and stays in the editor', async () => {
    agentsApi.setDisplayName.mockRejectedValue(new Error('display_name must not contain control characters'))
    const wrapper = await mountDetails(false)
    await wrapper.find('[data-testid="agent-cluster-rename"]').trigger('click')
    await wrapper.find('[data-testid="agent-cluster-name-input"]').setValue('prod')
    await wrapper.find('form').trigger('submit')
    await flushPromises()
    expect(wrapper.text()).toContain('must not contain control characters')
    expect(wrapper.find('[data-testid="agent-cluster-name-input"]').exists()).toBe(true)
  })
})

describe('AgentsPage', () => {
  async function mountPage() {
    const router = createRouter({ history: createMemoryHistory(), routes: [{ path: '/', component: { template: '<div />' } }] })
    await router.push('/')
    await router.isReady()
    const wrapper = mount(AgentsPage, { global: { plugins: [router], stubs } })
    await flushPromises()
    return wrapper
  }

  beforeEach(() => {
    setActivePinia(createPinia())
    vi.clearAllMocks()
    offered.value = true
    resolving.value = false
  })

  it('shows a loading line while the session or config is resolving', async () => {
    offered.value = false
    resolving.value = true
    const wrapper = await mountPage()
    expect(wrapper.find('[data-testid="agents-page-loading"]').exists()).toBe(true)
    expect(wrapper.text()).not.toContain('managed by administrators')
    expect(agentsApi.listEnrollmentTokens).not.toHaveBeenCalled()
  })

  it('explains the refusal once resolved', async () => {
    offered.value = false
    const wrapper = await mountPage()
    expect(wrapper.text()).toContain("managed by the hub's administrators")
    expect(agentsApi.getInstallParameters).not.toHaveBeenCalled()
  })

  it('shows how a pipeline connects clusters, collapsed below the tokens, with this hub filled in', async () => {
    const page = await mountPage()
    const card = page.find('[data-testid="ci-enrollment"]')
    expect(page.text().indexOf('Enrollment tokens')).toBeLessThan(page.text().indexOf('Connect clusters from CI'))
    expect(card.find('[data-testid="ci-enrollment-state"]').text()).toBe('On')
    expect(card.findAll('[data-testid="snippet-text"]')).toHaveLength(0)
    await card.find('button').trigger('click')
    const [request, install] = card.findAll('[data-testid="snippet-text"]').map(block => block.text())
    expect(request).toContain('namespace: hub-registry')
    expect(install).toContain('--set-string gateway.host=agents.example.com')
    expect(install).toContain('rbacBootstrap.enabled=false')
    expect(card.text()).toContain('up to 720h and register up to 4096 clusters')
    expect(card.text()).toContain('Nobody gets access to this cluster through VorPilot')
  })

  it('says how to turn it on where it is off, and waits for a hub that cannot connect clusters yet', async () => {
    agentsApi.getInstallParameters.mockResolvedValueOnce({ ...params, enrollmentRequestsEnabled: false })
    const off = (await mountPage()).find('[data-testid="ci-enrollment"]')
    expect(off.find('[data-testid="ci-enrollment-state"]').text()).toBe('Off')
    await off.find('button').trigger('click')
    expect(off.findAll('[data-testid="snippet-text"]').map(block => block.text())).toEqual([expect.stringContaining('requests:')])

    setActivePinia(createPinia())
    agentsApi.getInstallParameters.mockResolvedValueOnce({ ...params, ready: false, unavailableReason: 'no ingress' })
    const waiting = (await mountPage()).find('[data-testid="ci-enrollment"]')
    await waiting.find('button').trigger('click')
    expect(waiting.findAll('[data-testid="snippet-text"]')).toHaveLength(0)
    expect(waiting.text()).toContain('once new clusters can be connected')
  })

  it('starts its reads when available and stops them when availability goes', async () => {
    vi.useFakeTimers() // before the page makes its own
    try {
      const wrapper = await mountPage()
      expect(agentsApi.getInstallParameters).toHaveBeenCalledTimes(1)
      expect(agentsApi.listEnrollmentTokens).toHaveBeenCalledTimes(1)
      const first = client.listClusters.mock.calls.length
      expect(first).toBeGreaterThan(0)
      await vi.advanceTimersByTimeAsync(30_000)
      expect(client.listClusters).toHaveBeenCalledTimes(first + 1)

      offered.value = false
      await wrapper.vm.$nextTick()
      await vi.advanceTimersByTimeAsync(60_000)
      expect(client.listClusters).toHaveBeenCalledTimes(first + 1)
    } finally {
      vi.useRealTimers()
    }
  })
})
