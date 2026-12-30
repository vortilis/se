// VorpfDialogPanel.test.ts — the dialog panel of a remote session:
// it launches vorpf on mount, follows the
// session from waiting to active to ended (also when attach and close fall
// between two polls), offers the installer after the helper wait, and retries
// with "Open in vorpf".
import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest'
import { usePortForwardStore } from '@/stores/portForwardStore'
import type {
  PortForwardCreateResult,
  PortForwardSessionInfo,
  RemotePortForwardState,
} from '@/services/adapters/types'
import VorpfDialogPanel from '../VorpfDialogPanel.vue'
import { forgetAllHandoffs, rememberHandoff } from '../vorpfHandoff'

const mockScoutClient = vi.hoisted(() => ({
  listPortForwardSessions: vi.fn(),
  closePortForwardSession: vi.fn(),
}))

vi.mock('@/services/scoutClient', () => ({
  useScoutClient: () => mockScoutClient,
  isWailsMode: false,
}))

const stubs = {
  Button: { emits: ['click'], template: '<button @click="$emit(\'click\')"><slot /></button>' },
  VorpfInstallPrompt: { props: ['message'], template: '<aside data-testid="install">{{ message }}</aside>' },
}

const result: Extract<PortForwardCreateResult, { mode: 'remote' }> = {
  sessionId: 'pf-remote',
  mode: 'remote',
  localPort: 8080,
  token: 'temporary-token',
  serverAddress: 'grpcs://vorp.example.test:443',
  expiresIn: 300,
}

function addPendingSession(store: ReturnType<typeof usePortForwardStore>) {
  store.sessions.set('pf-remote', {
    sessionId: 'pf-remote', clusterId: 'cluster-1', namespace: 'default', targetType: 'service',
    targetName: 'web', targetPort: 80, localPort: 8080, createdAt: new Date(),
    status: 'pending-helper', mode: 'remote',
  })
  return store.sessions.get('pf-remote')!
}

function listed(remoteState: RemotePortForwardState): PortForwardSessionInfo[] {
  return [{
    sessionId: 'pf-remote', clusterName: 'cluster-1', namespace: 'default', targetType: 'service',
    targetName: 'web', localPort: 8080, podPort: 80, mode: 'remote', remoteState, healthStatus: 'healthy',
  }]
}

describe('VorpfDialogPanel', () => {
  let launched: string[]

  beforeEach(() => {
    launched = []
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
      launched.push(this.href)
    })
    mockScoutClient.listPortForwardSessions.mockResolvedValue([])
  })

  afterEach(() => {
    forgetAllHandoffs()
    vi.restoreAllMocks()
    vi.useRealTimers()
  })

  test('launches vorpf on mount, then shows active and ended', async () => {
    const store = usePortForwardStore()
    const session = addPendingSession(store)
    rememberHandoff(result, 80)

    const wrapper = mount(VorpfDialogPanel, { props: { session, clusterId: 'cluster-1' }, global: { stubs } })
    await flushPromises()

    expect(launched).toHaveLength(1)
    const url = new URL(launched[0])
    expect(url.protocol).toBe('vorpf:')
    expect(url.searchParams.get('session')).toBe('pf-remote')
    expect(wrapper.text()).toContain('Waiting for vorpf…')
    // vorpf asks before it connects to a server it does not know.
    expect(wrapper.text()).toContain('If vorpf asks about this server, allow it there.')
    expect(wrapper.text()).toContain('The handoff expires at')

    store.processSessionInfos(listed('attached'), 'cluster-1')
    await flushPromises()
    expect(wrapper.text()).toContain('Port forward active')
    expect(wrapper.text()).toContain('vorpf is listening on localhost:8080.')

    store.processSessionInfos([], 'cluster-1')
    await flushPromises()
    expect(wrapper.text()).toContain('The active port forward ended')
    wrapper.unmount()
  })

  test('does not claim the session was active when attach and close fall between polls', async () => {
    const store = usePortForwardStore()
    const session = addPendingSession(store)
    rememberHandoff(result, 80)
    const wrapper = mount(VorpfDialogPanel, { props: { session, clusterId: 'cluster-1' }, global: { stubs } })
    await flushPromises()

    store.processSessionInfos([], 'cluster-1')
    await flushPromises()
    expect(wrapper.text()).toContain('The remote port forward ended')
    wrapper.unmount()
  })

  test('polls Scout while waiting, offers the installer after the wait, and retries on Open in vorpf', async () => {
    vi.useFakeTimers()
    const store = usePortForwardStore()
    const session = addPendingSession(store)
    rememberHandoff(result, 80)
    mockScoutClient.listPortForwardSessions.mockResolvedValue(listed('pending-helper'))
    const wrapper = mount(VorpfDialogPanel, { props: { session, clusterId: 'cluster-1' }, global: { stubs } })

    await vi.advanceTimersByTimeAsync(4000)
    expect(mockScoutClient.listPortForwardSessions).toHaveBeenCalledWith('cluster-1')
    expect(wrapper.get('[data-testid="install"]').text()).toContain('vorpf has not connected yet')

    const openButton = wrapper.findAll('button').find((b) => b.text().includes('Open in vorpf'))
    expect(openButton).toBeDefined()
    await openButton!.trigger('click')
    expect(launched).toHaveLength(2)

    // Unmounted, it polls no more.
    wrapper.unmount()
    const calls = mockScoutClient.listPortForwardSessions.mock.calls.length
    await vi.advanceTimersByTimeAsync(5000)
    expect(mockScoutClient.listPortForwardSessions.mock.calls.length).toBe(calls)
  })

  test('stops polling once the session no longer waits', async () => {
    vi.useFakeTimers()
    const store = usePortForwardStore()
    const session = addPendingSession(store)
    rememberHandoff(result, 80)
    mockScoutClient.listPortForwardSessions.mockResolvedValue(listed('attached'))
    const wrapper = mount(VorpfDialogPanel, { props: { session, clusterId: 'cluster-1' }, global: { stubs } })

    await vi.advanceTimersByTimeAsync(1000)
    expect(wrapper.text()).toContain('Port forward active')
    const calls = mockScoutClient.listPortForwardSessions.mock.calls.length
    await vi.advanceTimersByTimeAsync(5000)
    expect(mockScoutClient.listPortForwardSessions.mock.calls.length).toBe(calls)
    wrapper.unmount()
  })

  test('a refused launch offers the installer instead of throwing', async () => {
    vi.mocked(HTMLAnchorElement.prototype.click).mockImplementation(() => { throw new Error('refused') })
    const store = usePortForwardStore()
    const session = addPendingSession(store)
    rememberHandoff(result, 80)
    const wrapper = mount(VorpfDialogPanel, { props: { session, clusterId: 'cluster-1' }, global: { stubs } })
    await flushPromises()

    expect(wrapper.find('[data-testid="install"]').exists()).toBe(true)
    wrapper.unmount()
  })

  test('without a live handoff the launch fails over to the installer at once', async () => {
    const store = usePortForwardStore()
    const session = addPendingSession(store)
    const wrapper = mount(VorpfDialogPanel, { props: { session, clusterId: 'cluster-1' }, global: { stubs } })
    await flushPromises()

    expect(launched).toHaveLength(0)
    expect(wrapper.find('[data-testid="install"]').exists()).toBe(true)
    expect(wrapper.findAll('button').some((b) => b.text().includes('Open in vorpf'))).toBe(false)
    wrapper.unmount()
  })
})
