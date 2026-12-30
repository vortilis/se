/**
 * agentOnboarding.test.ts — the /admin/agents components: the "Connect a
 * cluster" path (token → one install → registered PENDING → ACTIVE → READY),
 * the one-time secret that is dropped on close (also when it arrives late),
 * and the per-cluster controls (two-click revoke and remove, recovery token +
 * command only when the hub can build it, the "Check now" result text).
 */
import { describe, it, expect, beforeEach, vi } from 'vitest'
import { ref } from 'vue'
import { mount, flushPromises } from '@vue/test-utils'
import { setActivePinia, createPinia } from 'pinia'
import { ConnectError, Code } from '@connectrpc/connect'
import type { ClusterInfo } from '@/services/adapters/types'
import type { AgentInstallParameters } from '@/enterprise/services/adapters/types-agents'

const params: AgentInstallParameters = {
  ready: true, unavailableReason: '',
  controlAddress: 'agents.example.com:443', controlServerName: 'agents.example.com',
  tunnelAddress: 'tunnel.example.com:443', tunnelServerName: 'tunnel.example.com',
  caBundlePem: '-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\n',
  namespace: 'vorp-agent', chartRef: 'vorpilot-agent',
  imageRepository: 'example/scout', imageTag: '1.2.3', imageDigest: '',
  tokenDefaultTtlSeconds: 86400, tokenMaxTtlSeconds: 2592000, tokenDefaultInstallations: 100, tokenMaxInstallations: 4096,
  groupPrefix: 'vorpilot:', adminGroups: ['cluster-admins'], viewerGroups: ['readonly'], imagePullSecrets: [],
  enrollmentRequestsEnabled: false, registryNamespace: 'vorp-agent-registry',
}
const SECRET = 'v1.aaaaaaaaaaaaaaaaaaaaaaaaaa.c2VjcmV0LXNlY3JldC1zZWNyZXQtc2VjcmV0LXM'

const agentsApi = {
  getInstallParameters: vi.fn(async () => params),
  listEnrollmentTokens: vi.fn(async () => []),
  createEnrollmentToken: vi.fn(async () => ({ tokenId: 'tid', token: SECRET, expiresAt: Date.now() + 3_600_000, maxInstallations: 2, recovery: false })),
  createRecoveryToken: vi.fn(async (clusterId: string) => ({
    tokenId: 'rid', token: SECRET, expiresAt: Date.now() + 3_600_000, maxInstallations: 1, recovery: true, recoveryClusterId: clusterId,
  })),
  revokeEnrollmentToken: vi.fn(),
  revokeAgentAccess: vi.fn(async () => {}),
  removeRegistration: vi.fn(async () => {}),
  setDisplayName: vi.fn(),
  getRegistration: vi.fn(async (clusterId: string) => ({
    clusterId, displayName: clusterId, phase: 'CLUSTER_PHASE_PENDING', routeHost: `r-${clusterId}.vorp-agent.svc.cluster.local`,
  })),
  probeCluster: vi.fn(async () => ({ status: 'CLUSTER_STATUS_HEALTHY' })),
}
vi.mock('@/services/scoutClient', () => ({
  isWailsMode: false,
  useScoutClient: () => ({
    listClusters: vi.fn(async () => []),
    watchClusters: vi.fn(() => () => {}),
    onConnectionChange: vi.fn(() => () => {}),
    getConnectionState: vi.fn(() => ({ status: 'connected' })),
    agents: agentsApi,
  }),
}))
vi.mock('@/stores/subscriptionDebugStore', () => ({
  useSubscriptionDebugStore: () => ({ reportEvent: vi.fn(), reportSubscribe: vi.fn(), confirmUnsubscribe: vi.fn() }),
}))
vi.mock('@/composables/keyboard/useDialogKeyboard', () => ({ useDialogKeyboard: () => ({ dialogRef: ref(null) }) }))

const clipboard = vi.hoisted(() => ({ ok: true }))
vi.mock('@/utils/clipboard', () => ({ copyToClipboard: vi.fn(async () => clipboard.ok) }))

import { useClustersStore } from '@/stores/clustersStore'
import { useAgentsStore } from '@/enterprise/stores/agentsStore'
import { copyToClipboard } from '@/utils/clipboard'
import ConnectClusterDialog from '../components/ConnectClusterDialog.vue'
import AgentClusterDetails from '../components/AgentClusterDetails.vue'
import SnippetBlock from '../components/SnippetBlock.vue'

const slot = { template: '<div><slot /></div>' }
const stubs = { Dialog: slot, DialogContent: slot, DialogHeader: slot, DialogTitle: slot, DialogFooter: slot }

function agent(context: string, phase: ClusterInfo['phase'], status: ClusterInfo['status'] = 'CLUSTER_STATUS_UNKNOWN'): ClusterInfo {
  return { name: context, server: '', context, id: context, provider: 'CLUSTER_PROVIDER_REMOTE', phase, status }
}

function buttonByText(wrapper: ReturnType<typeof mount>, text: string) {
  const button = wrapper.findAll('button').find(b => b.text().includes(text))
  if (!button) throw new Error(`no button "${text}"`)
  return button
}

describe('ConnectClusterDialog', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.clearAllMocks()
  })

  it('walks token → one install → Pending → Active → READY and drops the secret on close', async () => {
    const clusters = useClustersStore()
    clusters.clusters = [agent('rc-old', 'CLUSTER_PHASE_ACTIVE', 'CLUSTER_STATUS_HEALTHY')]
    const wrapper = mount(ConnectClusterDialog, { props: { open: false }, global: { stubs } })
    await wrapper.setProps({ open: true })
    await flushPromises()

    await wrapper.find('#agent-display-name').setValue('prod-eu-1')
    await wrapper.find('#agent-token-installs').setValue(2)
    await buttonByText(wrapper, 'Create token').trigger('click')
    await flushPromises()

    expect(agentsApi.createEnrollmentToken).toHaveBeenCalledWith({ ttlSeconds: 86400, maxInstallations: 2 })
    // One command, every value inline; the token is masked until Show.
    expect(wrapper.text()).toContain('helm install vorp-agent vorpilot-agent --namespace vorp-agent')
    expect(wrapper.text()).toContain('agent.displayName=prod-eu-1')
    expect(wrapper.text()).toContain('enrollment.token=v1.••')
    // The hub's groups are bound only when the admin asks for it,
    // and a line says who gets in either way.
    expect(wrapper.text()).toContain('rbacBootstrap.enabled=false')
    expect(wrapper.text()).not.toContain('rbacBootstrap.impersonatedGroups')
    expect(wrapper.text()).toContain('Nobody gets access to this cluster through VorPilot')
    await wrapper.find('#agent-bind-groups').trigger('click')
    await flushPromises()
    expect(wrapper.text()).toContain('rbacBootstrap.enabled=true')
    expect(wrapper.text()).toContain('rbacBootstrap.impersonatedGroups.groupPrefix=vorpilot:')
    // Copy takes the full text, not the shown one.
    expect(wrapper.findComponent({ name: 'SnippetBlock' }).props('text')).toContain('rbacBootstrap.enabled=true')
    expect(wrapper.text()).toContain('Access on this cluster: cluster-admins get cluster-admin; readonly get view')
    expect(wrapper.text()).not.toContain('--set-file')
    expect(wrapper.text()).not.toContain(SECRET) // masked until revealed
    expect(wrapper.text()).toContain('Waiting for the agent to register')
    expect(wrapper.text()).not.toContain('rc-old')

    // No second Helm step: the agent creates its route itself.
    expect(wrapper.text()).not.toContain('routing.routeHost')
    expect(wrapper.text()).toContain('Nothing else to run')

    clusters.clusters = [...clusters.clusters, agent('rc-new', 'CLUSTER_PHASE_PENDING')]
    await flushPromises()
    expect(wrapper.text()).toContain('rc-new')
    expect(wrapper.text()).toContain('Pending')

    clusters.clusters = [clusters.clusters[0], agent('rc-new', 'CLUSTER_PHASE_ACTIVE', 'CLUSTER_STATUS_HEALTHY')]
    await flushPromises()
    expect(wrapper.text()).toContain('Ready')
    expect(wrapper.text()).not.toContain('routing.routeHost')

    await wrapper.setProps({ open: false })
    await wrapper.setProps({ open: true })
    await flushPromises()
    expect(wrapper.text()).not.toContain('shown once')
    expect(wrapper.text()).toContain('Create token')
  })

  it('flags an emptied name once the token exists instead of rendering an empty one', async () => {
    const wrapper = mount(ConnectClusterDialog, { props: { open: false }, global: { stubs } })
    await wrapper.setProps({ open: true })
    await flushPromises()
    await wrapper.find('#agent-display-name').setValue('prod-eu-1')
    await buttonByText(wrapper, 'Create token').trigger('click')
    await flushPromises()

    await wrapper.find('#agent-command-name').setValue('')
    expect(wrapper.text()).toContain('Enter a name for the cluster.')
    expect(wrapper.text()).not.toContain('agent.displayName=')
  })

  it('discards a token whose creation finishes after the dialog closed', async () => {
    let release: (value: unknown) => void = () => {}
    agentsApi.createEnrollmentToken.mockReturnValueOnce(new Promise(resolve => { release = resolve }) as never)
    const wrapper = mount(ConnectClusterDialog, { props: { open: false }, global: { stubs } })
    await wrapper.setProps({ open: true })
    await flushPromises()
    await wrapper.find('#agent-display-name').setValue('prod-eu-1')
    await buttonByText(wrapper, 'Create token').trigger('click')

    await wrapper.setProps({ open: false })
    release({ tokenId: 'late', token: SECRET, expiresAt: Date.now() + 3_600_000, maxInstallations: 1, recovery: false })
    await flushPromises()
    await wrapper.setProps({ open: true })
    await flushPromises()
    expect(wrapper.text()).not.toContain('shown once')
    expect(wrapper.text()).toContain('Create token')
  })

  it('re-reads the install parameters on every opening: a hub upgrade changes the image', async () => {
    const wrapper = mount(ConnectClusterDialog, { props: { open: false }, global: { stubs } })
    await wrapper.setProps({ open: true })
    await flushPromises()
    await wrapper.setProps({ open: false })

    agentsApi.getInstallParameters.mockResolvedValueOnce({ ...params, imageTag: 'after-upgrade' })
    await wrapper.setProps({ open: true })
    await flushPromises()
    expect(agentsApi.getInstallParameters).toHaveBeenCalledTimes(2)
    await wrapper.find('#agent-display-name').setValue('prod-eu-1')
    await buttonByText(wrapper, 'Create token').trigger('click')
    await flushPromises()
    expect(wrapper.text()).toContain('image.tag=after-upgrade')
  })

  it('offers Retry, never "Create token", when this opening could not read the parameters', async () => {
    // The page has a good cached copy; this opening's read fails.
    await useAgentsStore().loadInstallParameters()
    agentsApi.getInstallParameters.mockRejectedValueOnce(new ConnectError('no healthy upstream', Code.Unavailable))
    const wrapper = mount(ConnectClusterDialog, { props: { open: false }, global: { stubs } })
    await wrapper.setProps({ open: true })
    await flushPromises()

    expect(wrapper.text()).toContain('The hub did not answer. Try again in a moment.')
    expect(wrapper.findAll('button').some(b => b.text().includes('Create token'))).toBe(false)
    expect(agentsApi.createEnrollmentToken).not.toHaveBeenCalled()

    await buttonByText(wrapper, 'Retry').trigger('click')
    await flushPromises()
    expect(wrapper.find('#agent-display-name').exists()).toBe(true)
    expect(wrapper.findAll('button').some(b => b.text().includes('Create token'))).toBe(true)
  })

  it('keeps showing a created token when a later read of the parameters fails', async () => {
    const wrapper = mount(ConnectClusterDialog, { props: { open: false }, global: { stubs } })
    await wrapper.setProps({ open: true })
    await flushPromises()
    await wrapper.find('#agent-display-name').setValue('prod-eu-1')
    await buttonByText(wrapper, 'Create token').trigger('click')
    await flushPromises()

    agentsApi.getInstallParameters.mockRejectedValueOnce(new ConnectError('no healthy upstream', Code.Unavailable))
    await useAgentsStore().loadInstallParameters()
    await flushPromises()
    expect(wrapper.text()).toContain('shown once')
    expect(wrapper.text()).toContain('helm install vorp-agent')
  })

  it('explains a hub that cannot build the command', async () => {
    agentsApi.getInstallParameters.mockResolvedValueOnce({ ...params, ready: false, unavailableReason: 'agent ingress is not configured on this hub' })
    const wrapper = mount(ConnectClusterDialog, { props: { open: false }, global: { stubs } })
    await wrapper.setProps({ open: true })
    await flushPromises()
    expect(wrapper.text()).toContain('agent ingress is not configured on this hub')
    expect(wrapper.findAll('button').some(b => b.text().includes('Create token'))).toBe(false)
  })
})

describe('SnippetBlock', () => {
  it('keeps a secret masked after a copy and reveals it when the clipboard is blocked', async () => {
    const wrapper = mount(SnippetBlock, { props: { text: SECRET, label: 'vorp-agent-token', secret: true } })
    expect(wrapper.text()).toContain('shown once')
    expect(wrapper.findAll('button').some(b => b.text().includes('Download'))).toBe(false)
    clipboard.ok = true
    await buttonByText(wrapper, 'Copy').trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-testid="snippet-text"]').text()).not.toContain(SECRET)
    expect(wrapper.text()).toContain('Copied')

    clipboard.ok = false
    await buttonByText(wrapper, 'Cop').trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-testid="snippet-copy-blocked"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="snippet-text"]').text()).toBe(SECRET)
  })

  it('shows a command with its token masked but copies the full command', async () => {
    const full = `helm install x --set-string enrollment.token=${SECRET}`
    const wrapper = mount(SnippetBlock, {
      props: { text: full, maskedText: 'helm install x --set-string enrollment.token=v1.••••', label: 'helm install', secret: true },
    })
    expect(wrapper.find('[data-testid="snippet-text"]').text()).toBe('helm install x --set-string enrollment.token=v1.••••')
    clipboard.ok = true
    await buttonByText(wrapper, 'Copy').trigger('click')
    await flushPromises()
    expect(copyToClipboard).toHaveBeenLastCalledWith(full)
    await buttonByText(wrapper, 'Show').trigger('click')
    expect(wrapper.find('[data-testid="snippet-text"]').text()).toBe(full)
  })

  it('renders commands with the same footer actions and no Show', async () => {
    const wrapper = mount(SnippetBlock, { props: { text: 'helm install x', label: 'Step 1' } })
    const labels = wrapper.findAll('button').map(b => b.text())
    expect(labels).toEqual(['Copy'])
    expect(wrapper.find('[data-testid="snippet-text"]').text()).toBe('helm install x')
  })
})

describe('AgentClusterDetails', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.clearAllMocks()
  })

  it('revokes only on the second click', async () => {
    const cluster = agent('rc-a', 'CLUSTER_PHASE_ACTIVE', 'CLUSTER_STATUS_HEALTHY')
    useClustersStore().clusters = [cluster]
    const wrapper = mount(AgentClusterDetails, { props: { cluster } })
    await flushPromises()
    await buttonByText(wrapper, 'Revoke access').trigger('click')
    expect(agentsApi.revokeAgentAccess).not.toHaveBeenCalled()
    await buttonByText(wrapper, 'Confirm: revoke agent access').trigger('click')
    await flushPromises()
    expect(agentsApi.revokeAgentAccess).toHaveBeenCalledWith('rc-a')
  })

  it('removes only a revoked cluster, and only on the second click', async () => {
    const active = agent('rc-a', 'CLUSTER_PHASE_ACTIVE', 'CLUSTER_STATUS_HEALTHY')
    useClustersStore().clusters = [active]
    const wrapper = mount(AgentClusterDetails, { props: { cluster: active } })
    await flushPromises()
    expect(wrapper.findAll('button').some(b => b.text() === 'Remove')).toBe(false)

    const revoked = agent('rc-a', 'CLUSTER_PHASE_REVOKED')
    useClustersStore().clusters = [revoked]
    await wrapper.setProps({ cluster: revoked })
    await buttonByText(wrapper, 'Remove').trigger('click')
    expect(agentsApi.removeRegistration).not.toHaveBeenCalled()
    expect(wrapper.text()).toContain('cannot be recovered')
    await buttonByText(wrapper, 'Confirm: remove this cluster').trigger('click')
    await flushPromises()
    expect(agentsApi.removeRegistration).toHaveBeenCalledWith('rc-a')
  })

  it('recovers a revoked cluster with a one-time token and the upgrade command', async () => {
    const cluster = agent('rc-r', 'CLUSTER_PHASE_REVOKED')
    useClustersStore().clusters = [cluster]
    await useAgentsStore().loadInstallParameters()
    const wrapper = mount(AgentClusterDetails, { props: { cluster } })
    await flushPromises()
    expect(wrapper.findAll('button').some(b => b.text().includes('Revoke access'))).toBe(false)
    await buttonByText(wrapper, 'Recover').trigger('click')
    await flushPromises()
    expect(agentsApi.createRecoveryToken).toHaveBeenCalledWith('rc-r')
    expect(wrapper.text()).toContain('shown once')
    expect(wrapper.text()).not.toContain(SECRET)
    expect(wrapper.text()).toContain('helm upgrade vorp-agent vorpilot-agent --namespace vorp-agent --reset-then-reuse-values')
    expect(wrapper.text()).toContain('--set routing=null')
    expect(wrapper.text()).toContain('enrollment.token=v1.••')

    // Live progress from the catalog record: Revoked → Pending → Active → Ready.
    const progress = () => wrapper.find('[data-testid="agent-recovery-progress"]').text()
    expect(progress()).toContain('Waiting for the agent to re-enroll')
    await wrapper.setProps({ cluster: agent('rc-r', 'CLUSTER_PHASE_PENDING') })
    expect(progress()).toContain('Waiting for its tunnel')
    await wrapper.setProps({ cluster: agent('rc-r', 'CLUSTER_PHASE_ACTIVE') })
    expect(progress()).toContain('first health check')
    await wrapper.setProps({ cluster: agent('rc-r', 'CLUSTER_PHASE_ACTIVE', 'CLUSTER_STATUS_HEALTHY') })
    expect(progress()).toContain('Recovered')
  })

  it('offers Recover only when the hub can build the recovery command', async () => {
    agentsApi.getInstallParameters.mockResolvedValueOnce({ ...params, ready: false, unavailableReason: 'agent ingress is not configured on this hub' })
    const cluster = agent('rc-r', 'CLUSTER_PHASE_REVOKED')
    useClustersStore().clusters = [cluster]
    await useAgentsStore().loadInstallParameters()
    const wrapper = mount(AgentClusterDetails, { props: { cluster } })
    await flushPromises()

    const recover = wrapper.find('[data-testid="agent-recover"]')
    expect(recover.attributes('disabled')).toBeDefined()
    expect(wrapper.find('[data-testid="agent-recover-blocked"]').text()).toContain('agent ingress is not configured on this hub')
    await recover.trigger('click')
    await flushPromises()
    expect(agentsApi.createRecoveryToken).not.toHaveBeenCalled()
  })

  it('re-reads the install parameters before creating a recovery token', async () => {
    const cluster = agent('rc-r', 'CLUSTER_PHASE_REVOKED')
    useClustersStore().clusters = [cluster]
    await useAgentsStore().loadInstallParameters()
    const wrapper = mount(AgentClusterDetails, { props: { cluster } })
    await flushPromises()

    // The hub stopped being able to build commands since the page loaded.
    agentsApi.getInstallParameters.mockResolvedValueOnce({ ...params, ready: false, unavailableReason: 'the agent image is not configured on this hub' })
    await buttonByText(wrapper, 'Recover').trigger('click')
    await flushPromises()
    expect(agentsApi.createRecoveryToken).not.toHaveBeenCalled()
    expect(wrapper.text()).toContain('the agent image is not configured on this hub')
  })

  it('does not fall back to cached parameters when the re-read before Recover fails', async () => {
    const cluster = agent('rc-r', 'CLUSTER_PHASE_REVOKED')
    useClustersStore().clusters = [cluster]
    await useAgentsStore().loadInstallParameters()
    const wrapper = mount(AgentClusterDetails, { props: { cluster } })
    await flushPromises()

    agentsApi.getInstallParameters.mockRejectedValueOnce(new ConnectError('no healthy upstream', Code.Unavailable))
    await buttonByText(wrapper, 'Recover').trigger('click')
    await flushPromises()
    expect(agentsApi.createRecoveryToken).not.toHaveBeenCalled()
    expect(wrapper.text()).toContain('The hub did not answer. Try again in a moment.')
  })

  it('says a check did not run instead of "passed"', async () => {
    const active = agent('rc-u', 'CLUSTER_PHASE_ACTIVE', 'CLUSTER_STATUS_HEALTHY')
    useClustersStore().clusters = [active]
    const wrapper = mount(AgentClusterDetails, { props: { cluster: active } })
    await flushPromises()
    agentsApi.probeCluster.mockResolvedValueOnce({ status: 'CLUSTER_STATUS_UNKNOWN' } as never)
    await buttonByText(wrapper, 'Check now').trigger('click')
    await flushPromises()
    const result = wrapper.find('[data-testid="agent-probe-result"]').text()
    expect(result).toContain('no check ran')
    expect(result).not.toContain('passed')

    agentsApi.probeCluster.mockResolvedValueOnce({ status: 'CLUSTER_STATUS_HEALTHY' } as never)
    await buttonByText(wrapper, 'Check now').trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-testid="agent-probe-result"]').text()).toContain('passed')
  })

  it('shows the route host without an upgrade step and checks an ACTIVE cluster on demand', async () => {
    const pending = agent('rc-p', 'CLUSTER_PHASE_PENDING')
    useClustersStore().clusters = [pending]
    await useAgentsStore().loadInstallParameters()
    const wrapper = mount(AgentClusterDetails, { props: { cluster: pending } })
    await flushPromises()
    expect(wrapper.text()).toContain('r-rc-p.vorp-agent.svc.cluster.local')
    expect(wrapper.text()).not.toContain('helm upgrade')
    expect(wrapper.findAll('button').some(b => b.text().includes('Check now'))).toBe(false)

    const active = agent('rc-p', 'CLUSTER_PHASE_ACTIVE', 'CLUSTER_STATUS_DEGRADED')
    useClustersStore().clusters = [active]
    await wrapper.setProps({ cluster: active })
    agentsApi.probeCluster.mockResolvedValueOnce({ status: 'CLUSTER_STATUS_DEGRADED', errorMessage: 'no agent is connected to the tunnel gateway' } as never)
    await buttonByText(wrapper, 'Check now').trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-testid="agent-probe-result"]').text()).toContain('no agent is connected to the tunnel gateway')
  })
})
