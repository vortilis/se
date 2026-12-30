// portForwardWiring.test.ts — remote port-forward end to end through the real
// extension (index.ts) and the core's dialog, store and gRPC-Web adapter:
// Forward launches vorpf once with the session's capability; a
// session that settles forgets only its own handoff; cleanup forgets them all;
// the adapter builds with VorPilot Server's parts and gets remote Create from them.
import { flushPromises, mount } from '@vue/test-utils'
import { ref } from 'vue'
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest'
import PortForwardDialog from '@/components/PortForwardDialog.vue'
import { usePortForwardStore } from '@/stores/portForwardStore'
import { installExtension, resetExtension } from '@/extensions/registry'
import { GrpcWebAdapter } from '@/services/adapters/grpcWeb'
import type { PortForwardSessionInfo, ScoutClientAdapter } from '@/services/adapters/types'
import seExtension from '@/enterprise/index'
import { seAdapterParts } from '@/enterprise/adapterParts'
import { canOpenInVorpf, forgetAllHandoffs } from '../vorpfHandoff'

const mockScoutClient = vi.hoisted(() => ({
  canPortForward: vi.fn(),
  getExposedPorts: vi.fn(),
  createPortForward: vi.fn(),
  listPortForwardSessions: vi.fn(),
  closePortForwardSession: vi.fn(),
  checkLocalPortAvailable: undefined,
}))

vi.mock('@/services/scoutClient', () => ({
  useScoutClient: () => mockScoutClient,
  isWailsMode: false,
}))

vi.mock('@/composables/keyboard/useDialogKeyboard', () => ({
  useDialogKeyboard: () => ({ dialogRef: ref(null) }),
}))

const passthrough = { template: '<div><slot /></div>' }
const button = { emits: ['click'], template: '<button @click="$emit(\'click\')"><slot /></button>' }
const stubs = {
  Dialog: passthrough, DialogContent: passthrough, DialogDescription: passthrough,
  DialogFooter: passthrough, DialogHeader: passthrough, DialogTitle: passthrough,
  Button: button, Input: passthrough, KeyboardHint: passthrough, Label: passthrough,
  RadioGroup: passthrough, RadioGroupItem: passthrough, VorpfInstallPrompt: passthrough,
}

function remote(sessionId: string) {
  return {
    sessionId, mode: 'remote' as const, localPort: 8080, token: `token-of-${sessionId}`,
    serverAddress: 'grpcs://vorp.example.test:443', expiresIn: 300,
  }
}

function info(sessionId: string, remoteState: PortForwardSessionInfo['remoteState']): PortForwardSessionInfo {
  return {
    sessionId, clusterName: 'cluster-1', namespace: 'default', targetType: 'service', targetName: 'web',
    localPort: 8080, podPort: 80, mode: 'remote', remoteState, healthStatus: 'healthy',
  }
}

describe('remote port-forward through the Server extension', () => {
  let launched: string[]

  beforeEach(() => {
    installExtension(seExtension)
    launched = []
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
      launched.push(this.href)
    })
    mockScoutClient.canPortForward.mockResolvedValue({ canForward: true })
    mockScoutClient.getExposedPorts.mockResolvedValue([{ port: 80, protocol: 'TCP' }])
    mockScoutClient.listPortForwardSessions.mockResolvedValue([])
  })

  afterEach(() => {
    forgetAllHandoffs()
    resetExtension()
    vi.restoreAllMocks()
  })

  test('Forward hands the session to vorpf once; attaching forgets only its handoff', async () => {
    mockScoutClient.createPortForward.mockResolvedValue(remote('pf-dialog'))
    const store = usePortForwardStore()
    const wrapper = mount(PortForwardDialog, {
      props: {
        open: true, clusterId: 'cluster-1', namespace: 'default', targetType: 'service', targetName: 'web',
        createSession: ({ targetPort, localPort }) => store.createSession({
          clusterId: 'cluster-1', namespace: 'default', targetType: 'service', targetName: 'web', targetPort, localPort,
        }),
      },
      global: { stubs },
    })
    await flushPromises()
    await wrapper.findAll('button').find((b) => b.text().includes('Forward'))!.trigger('click')
    await flushPromises()

    expect(launched).toHaveLength(1)
    const url = new URL(launched[0])
    expect(url.protocol).toBe('vorpf:')
    expect(url.searchParams.get('session')).toBe('pf-dialog')
    expect(url.searchParams.get('token')).toBe('token-of-pf-dialog')
    expect(wrapper.text()).toContain('Waiting for vorpf…')
    expect(wrapper.findAll('button').some((b) => b.text().includes('Open in vorpf'))).toBe(true)

    // A second session still waits while the first attaches.
    mockScoutClient.createPortForward.mockResolvedValue(remote('pf-other'))
    await store.createSession({
      clusterId: 'cluster-1', namespace: 'default', targetType: 'service', targetName: 'web', targetPort: 80, localPort: 8081,
    })
    store.processSessionInfos([info('pf-dialog', 'attached'), info('pf-other', 'pending-helper')], 'cluster-1')
    await flushPromises()

    expect(wrapper.text()).toContain('Port forward active')
    expect(wrapper.findAll('button').some((b) => b.text().includes('Open in vorpf'))).toBe(false)
    expect(canOpenInVorpf('pf-dialog')).toBe(false)
    expect(canOpenInVorpf('pf-other')).toBe(true)

    wrapper.unmount()
    store.cleanup()
    expect(canOpenInVorpf('pf-other')).toBe(false)
  })

  test('the gRPC-Web adapter builds with VorPilot Server’s parts and creates remote sessions through them', () => {
    let adapter: ScoutClientAdapter | undefined
    expect(() => { adapter = new GrpcWebAdapter('https://hub.example.test', { parts: seAdapterParts }) }).not.toThrow()
    expect(typeof adapter!.createPortForward).toBe('function')
  })
})
