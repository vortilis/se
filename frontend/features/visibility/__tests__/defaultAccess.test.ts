/**
 * defaultAccess.test.ts — the hub-wide default on /admin/visibility:
 * the card (none on an older Scout), the dialog's
 * consequences, the one write of both halves, and that nothing can be saved
 * against a policy the admin was not shown.
 */
import { describe, it, expect, beforeEach, vi } from 'vitest'
import { ref } from 'vue'
import { mount, flushPromises } from '@vue/test-utils'
import { setActivePinia, createPinia } from 'pinia'
import { ConnectError, Code } from '@connectrpc/connect'
import type { ClusterVisibilityEntry, ClusterVisibilityView } from '@/enterprise/services/adapters/types-visibility'
import type { KubectlPolicyView, KubectlRule } from '@/enterprise/services/adapters/types-kube-access'

const visibilityApi = { get: vi.fn(), set: vi.fn(), reset: vi.fn(), setMany: vi.fn(), resetMany: vi.fn(), setDefault: vi.fn() }
const kubeAccess = { getPolicy: vi.fn(), setPolicy: vi.fn(), listTokens: vi.fn() }
vi.mock('@/services/scoutClient', () => ({
  isWailsMode: false,
  useScoutClient: () => ({
    listClusters: vi.fn(async () => []),
    watchClusters: vi.fn(() => () => {}),
    onConnectionChange: vi.fn(() => () => {}),
    getConnectionState: vi.fn(() => ({ status: 'connected' })),
    visibility: visibilityApi,
    kubeAccess,
  }),
}))
vi.mock('@/stores/subscriptionDebugStore', () => ({
  useSubscriptionDebugStore: () => ({ reportEvent: vi.fn(), reportSubscribe: vi.fn(), confirmUnsubscribe: vi.fn() }),
}))
vi.mock('@/composables/keyboard/useDialogKeyboard', () => ({ useDialogKeyboard: () => ({ dialogRef: ref(null) }) }))
vi.mock('@/composables/usePlatform', () => ({ isDesktopMode: () => false }))
vi.mock('@/services/runtimeConfig', () => ({
  runtimeConfig: { get: (key: string) => (key === 'SCOUT_AGENT_ENROLLMENT_ENABLED' ? 'true' : undefined), isInitialized: () => true },
}))
vi.mock('@/enterprise/edition', () => ({
  useServerEdition: () => ({ oidcManaged: { value: true }, deployment: { value: 'server' } }),
  serverEditionFacts: () => ({ oidcManaged: true, deployment: 'server' }),
}))
vi.mock('@/composables/useNotifications', () => ({ useNotifications: () => ({ error: vi.fn() }) }))

import { useSessionStore } from '@/enterprise/stores/sessionStore'
import { useClusterVisibilityStore } from '@/enterprise/stores/clusterVisibilityStore'
import { useKubectlPolicyStore } from '@/enterprise/stores/kubectlPolicyStore'
import { seIdentity } from '@/enterprise/identity'
import { useExtension } from '@/test/extension'
import DefaultAccessDialog from '../components/DefaultAccessDialog.vue'
import ClusterVisibilityPage from '../ClusterVisibilityPage.vue'

useExtension({ identity: seIdentity })

const slot = { template: '<div><slot /></div>' }
const stubs = { Dialog: slot, DialogContent: slot, DialogHeader: slot, DialogTitle: slot, DialogFooter: slot }

const agent = (id: string, over: Partial<ClusterVisibilityEntry> = {}): ClusterVisibilityEntry => ({
  clusterId: id, displayName: id, provider: 'CLUSTER_PROVIDER_REMOTE',
  policy: { mode: 'CLUSTER_VISIBILITY_MODE_ADMIN_ONLY', groups: [] }, explicit: false, orphan: false, invalid: false, ...over,
})
const seven = ['a', 'b', 'c', 'd', 'e', 'f', 'g'].map(id => agent(id))

function view(revision: string, over: Partial<ClusterVisibilityView> = {}): ClusterVisibilityView {
  return { revision, clusters: seven, defaultPolicy: { policy: null, invalid: false }, ...over }
}
function kubectl(revision: string, agentDefault: KubectlRule['mode'] = 'all-authenticated'): KubectlPolicyView {
  return {
    revision,
    policy: {
      directDefault: { mode: 'admin-only', groups: [] }, agentDefault: { mode: agentDefault, groups: [] }, overrides: {},
      leaseHours: 24, idleDays: 30, maxLifetimeDays: 0, contextPrefix: 'vp-', leaseRenewalDefault: 'sign-in', leaseRenewalUsers: {},
    },
    clusters: seven.map(row => ({
      clusterId: row.clusterId, displayName: row.displayName, provider: row.provider, rule: { mode: agentDefault, groups: [] },
      explicit: false, unsupported: false, unsupportedReason: '',
    })),
  }
}

async function openDialog() {
  await Promise.all([useClusterVisibilityStore().load(), useKubectlPolicyStore().load()])
  const wrapper = mount(DefaultAccessDialog, { props: { open: true }, global: { stubs } })
  await flushPromises()
  return wrapper
}
const save = (wrapper: ReturnType<typeof mount>) => wrapper.get('[data-testid="default-access-save"]')

async function pickGroup(wrapper: ReturnType<typeof mount>, group: string) {
  await wrapper.get('#default-vis-CLUSTER_VISIBILITY_MODE_GROUPS').trigger('click')
  await wrapper.get('[data-testid="visibility-group-input"]').setValue(group)
  ;(wrapper.vm as unknown as { handleConfirm: () => void }).handleConfirm()
  await flushPromises()
}

beforeEach(() => {
  setActivePinia(createPinia())
  vi.resetAllMocks()
  visibilityApi.get.mockResolvedValue(view('1'))
  kubeAccess.getPolicy.mockResolvedValue(kubectl('1'))
  useSessionStore().isAdmin = true
  useSessionStore().serverSessionKnown = true
})

describe('the card', () => {
  async function page() {
    const wrapper = mount(ClusterVisibilityPage, { global: { stubs: { ...stubs, BackButton: true } } })
    await flushPromises()
    return wrapper
  }

  it('says the default of both halves', async () => {
    visibilityApi.get.mockResolvedValue(view('1', {
      defaultPolicy: { policy: { mode: 'CLUSTER_VISIBILITY_MODE_GROUPS', groups: ['dev'] }, invalid: false },
    }))
    const text = (await page()).get('[data-testid="visibility-default"]').text()
    expect(text).toContain('Groups: dev')
    expect(text).toContain('Admins only for direct clusters, Everyone who sees it for agent clusters')
  })

  // The table and the card then show kubectl rules nobody has set.
  it('warns over the page when the kubectl rules cannot be read', async () => {
    expect((await page()).find('[data-testid="kubectl-unreadable"]').exists()).toBe(false)
    setActivePinia(createPinia())
    useSessionStore().isAdmin = true
    useSessionStore().serverSessionKnown = true
    kubeAccess.getPolicy.mockResolvedValue({ ...kubectl('1'), unreadable: true })
    expect((await page()).get('[data-testid="kubectl-unreadable"]').text()).toContain('cannot be read')
  })

  it('says a default nobody can read, and is not there on an older Scout', async () => {
    visibilityApi.get.mockResolvedValue(view('1', { defaultPolicy: { policy: null, invalid: true } }))
    expect((await page()).get('[data-testid="visibility-default"]').text()).toContain('cannot be read')
    setActivePinia(createPinia())
    useSessionStore().isAdmin = true
    useSessionStore().serverSessionKnown = true
    visibilityApi.get.mockResolvedValue(view('1', { defaultPolicy: undefined }))
    expect((await page()).find('[data-testid="visibility-default"]').exists()).toBe(false)
  })
})

describe('DefaultAccessDialog', () => {
  it('shows what changes, kubectl that opens by itself included, and saves both in one write', async () => {
    const wrapper = await openDialog()
    expect(wrapper.text()).toContain('Nothing for the clusters connected now.')
    await pickGroup(wrapper, 'dev')

    const visible = wrapper.get('[data-testid="default-access-change-visibility"]')
    expect(visible.text()).toContain('7 agent clusters: Admins only → Groups: dev')
    expect(visible.text()).toContain('a, b, c, d, e and 2 more')
    await visible.get('button').trigger('click')
    expect(wrapper.get('[data-testid="default-access-change-visibility"]').text()).toContain('a, b, c, d, e, f, g')
    expect(wrapper.get('[data-testid="default-access-change-kubectl"]').text()).toContain('7 agent clusters: Admins only → Groups: dev')
    expect(wrapper.find('[data-testid="default-access-narrows"]').exists()).toBe(false)

    // Narrow kubectl in the same change.
    await wrapper.get('#default-kubectl-admin-only').trigger('click')
    expect(wrapper.find('[data-testid="default-access-change-kubectl"]').exists()).toBe(false)
    visibilityApi.setDefault.mockResolvedValue('2')
    await save(wrapper).trigger('click')
    await flushPromises()
    expect(visibilityApi.setDefault).toHaveBeenCalledExactlyOnceWith(
      { mode: 'CLUSTER_VISIBILITY_MODE_GROUPS', groups: ['dev'] }, { mode: 'admin-only', groups: [] }, '1')
    expect(kubeAccess.setPolicy).not.toHaveBeenCalled()
    expect(wrapper.emitted('update:open')?.at(-1)).toEqual([false])
  })

  it('leaves the kubectl rules alone until they are touched, and resets to the built-in default', async () => {
    visibilityApi.get.mockResolvedValue(view('1', {
      clusters: seven.map(row => ({ ...row, policy: { mode: 'CLUSTER_VISIBILITY_MODE_GROUPS' as const, groups: ['dev'] } })),
      defaultPolicy: { policy: { mode: 'CLUSTER_VISIBILITY_MODE_GROUPS', groups: ['dev'] }, invalid: false },
    }))
    const wrapper = await openDialog()
    await wrapper.get('#default-vis-CLUSTER_VISIBILITY_MODE_UNSPECIFIED').trigger('click')
    expect(wrapper.get('[data-testid="default-access-narrows"]').text()).toContain('cut off at once')
    visibilityApi.setDefault.mockResolvedValue('2')
    await save(wrapper).trigger('click')
    await flushPromises()
    expect(visibilityApi.setDefault).toHaveBeenCalledExactlyOnceWith(null, undefined, '1')
  })

  it('saves the kubectl half alone with the default as it is', async () => {
    visibilityApi.get.mockResolvedValue(view('1', {
      defaultPolicy: { policy: { mode: 'CLUSTER_VISIBILITY_MODE_GROUPS', groups: ['dev'] }, invalid: false },
    }))
    const wrapper = await openDialog()
    await wrapper.get('#default-kubectl-off').trigger('click')
    expect(wrapper.get('[data-testid="default-access-narrows"]').text()).toContain('running kubectl commands')
    expect(wrapper.get('[data-testid="default-access-narrows"]').text()).not.toContain('terminals')
    visibilityApi.setDefault.mockResolvedValue('2')
    visibilityApi.get.mockResolvedValue(view('2'))
    kubeAccess.getPolicy.mockResolvedValue(kubectl('2', 'off'))
    await save(wrapper).trigger('click')
    await flushPromises()
    expect(visibilityApi.setDefault).toHaveBeenCalledExactlyOnceWith(
      { mode: 'CLUSTER_VISIBILITY_MODE_GROUPS', groups: ['dev'] }, { mode: 'off', groups: [] }, '1')
    // Its own write is no conflict, and the kubectl half was read again.
    expect(wrapper.find('[data-testid="default-access-error"]').exists()).toBe(false)
    expect(useKubectlPolicyStore().revision).toBe('2')
  })

  it('Save and Enter add a typed group first: it is not in the consequences yet', async () => {
    const wrapper = await openDialog()
    await wrapper.get('#default-vis-CLUSTER_VISIBILITY_MODE_GROUPS').trigger('click')
    await wrapper.get('[data-testid="visibility-group-input"]').setValue('dev')
    await save(wrapper).trigger('click')
    await wrapper.get('#default-kubectl-groups').trigger('click')
    await wrapper.get('[data-testid="default-kubectl-group-input"]').setValue('ops')
    ;(wrapper.vm as unknown as { handleConfirm: () => void }).handleConfirm()
    await flushPromises()
    expect(visibilityApi.setDefault).not.toHaveBeenCalled()
    expect(wrapper.get('[data-testid="default-access-change-kubectl"]').text()).toContain('Groups: dev (only those also in ops)')
  })

  it('reads again when the halves come from different revisions, but not forever', async () => {
    kubeAccess.getPolicy.mockResolvedValueOnce(kubectl('0'))
    let wrapper = await openDialog()
    expect(wrapper.find('[data-testid="default-access-blocked"]').exists()).toBe(false)
    expect(kubeAccess.getPolicy).toHaveBeenCalledTimes(2)

    setActivePinia(createPinia())
    useSessionStore().isAdmin = true
    useSessionStore().serverSessionKnown = true
    kubeAccess.getPolicy.mockReset().mockResolvedValue(kubectl('0'))
    wrapper = await openDialog()
    expect(wrapper.get('[data-testid="default-access-blocked"]').text()).toContain('keep changing')
    expect(kubeAccess.getPolicy).toHaveBeenCalledTimes(4)
  })

  it('cannot save over rows that could not be re-read, nor over a default it does not know', async () => {
    const wrapper = await openDialog()
    visibilityApi.get.mockRejectedValue(new ConnectError('no leader', Code.Unavailable))
    await useClusterVisibilityStore().load()
    await flushPromises()
    expect(wrapper.get('[data-testid="default-access-blocked"]').text()).toContain('no leader')
    expect(save(wrapper).attributes('disabled')).toBeDefined()

    setActivePinia(createPinia())
    useSessionStore().isAdmin = true
    useSessionStore().serverSessionKnown = true
    visibilityApi.get.mockReset().mockResolvedValue(view('1', {
      defaultPolicy: { policy: { mode: 'CLUSTER_VISIBILITY_MODE_UNSPECIFIED', groups: [] }, invalid: false },
    }))
    expect((await openDialog()).get('[data-testid="default-access-blocked"]').text()).toContain('does not know')
  })

  it('an untouched form follows the policy without a word', async () => {
    const wrapper = await openDialog()
    visibilityApi.get.mockResolvedValue(view('2', {
      defaultPolicy: { policy: { mode: 'CLUSTER_VISIBILITY_MODE_GROUPS', groups: ['ops'] }, invalid: false },
    }))
    kubeAccess.getPolicy.mockResolvedValue(kubectl('2'))
    await Promise.all([useClusterVisibilityStore().load(), useKubectlPolicyStore().load()])
    await flushPromises()
    expect(wrapper.find('[data-testid="default-access-error"]').exists()).toBe(false)
    expect(wrapper.get('[data-testid="visibility-groups"]').text()).toContain('ops')
  })

  it('writes nothing when nothing changed, but replaces an unreadable default', async () => {
    let wrapper = await openDialog()
    await save(wrapper).trigger('click')
    await flushPromises()
    expect(visibilityApi.setDefault).not.toHaveBeenCalled()
    expect(wrapper.emitted('update:open')?.at(-1)).toEqual([false])

    visibilityApi.get.mockResolvedValue(view('1', { defaultPolicy: { policy: null, invalid: true } }))
    visibilityApi.setDefault.mockResolvedValue('2')
    wrapper = await openDialog()
    expect(wrapper.find('[data-testid="default-access-invalid"]').exists()).toBe(true)
    await save(wrapper).trigger('click')
    await flushPromises()
    expect(visibilityApi.setDefault).toHaveBeenCalledWith({ mode: 'CLUSTER_VISIBILITY_MODE_ADMIN_ONLY', groups: [] }, undefined, '1')
  })

  it('cannot save while the two halves are of different revisions or kubectl rules are unknown', async () => {
    kubeAccess.getPolicy.mockReset().mockResolvedValueOnce(kubectl('0')).mockReturnValue(new Promise(() => {}))
    let wrapper = await openDialog()
    expect(wrapper.get('[data-testid="default-access-blocked"]').text()).toContain('Reading the current rules')
    expect(save(wrapper).attributes('disabled')).toBeDefined()
    ;(wrapper.vm as unknown as { handleConfirm: () => void }).handleConfirm()
    await flushPromises()
    expect(visibilityApi.setDefault).not.toHaveBeenCalled()

    setActivePinia(createPinia())
    useSessionStore().isAdmin = true
    useSessionStore().serverSessionKnown = true
    kubeAccess.getPolicy.mockReset().mockRejectedValue(new ConnectError('the policy is not loaded yet', Code.Unavailable))
    wrapper = await openDialog()
    expect(wrapper.get('[data-testid="default-access-blocked"]').text()).toContain('could not be read')
    expect(save(wrapper).attributes('disabled')).toBeDefined()
  })

  it('works without kubectl access: visibility alone', async () => {
    kubeAccess.getPolicy.mockReset().mockRejectedValue(new ConnectError('kubectl access is not enabled', Code.FailedPrecondition))
    const wrapper = await openDialog()
    expect(wrapper.find('[data-testid="default-access-blocked"]').exists()).toBe(false)
    expect(wrapper.find('#default-kubectl-off').exists()).toBe(false)
    expect(save(wrapper).attributes('disabled')).toBeUndefined()
  })

  it('after a conflict shows the other admin\'s default instead of sending this form over it', async () => {
    const wrapper = await openDialog()
    await pickGroup(wrapper, 'dev')
    visibilityApi.setDefault.mockRejectedValue(new ConnectError('revision moved', Code.Aborted))
    visibilityApi.get.mockResolvedValue(view('2', {
      defaultPolicy: { policy: { mode: 'CLUSTER_VISIBILITY_MODE_GROUPS', groups: ['ops'] }, invalid: false },
    }))
    kubeAccess.getPolicy.mockResolvedValue(kubectl('2'))
    await save(wrapper).trigger('click')
    await flushPromises()
    expect(wrapper.get('[data-testid="default-access-error"]').text()).toMatch(/changed by someone else/)
    expect(wrapper.get('[data-testid="visibility-groups"]').text()).toContain('ops')
    expect(wrapper.get('[data-testid="visibility-groups"]').text()).not.toContain('dev')
    expect(wrapper.emitted('update:open')).toBeUndefined()
  })

  it('fills the form again when the policy moves while it is open', async () => {
    const wrapper = await openDialog()
    await pickGroup(wrapper, 'dev')
    visibilityApi.get.mockResolvedValue(view('2'))
    kubeAccess.getPolicy.mockResolvedValue(kubectl('2'))
    await Promise.all([useClusterVisibilityStore().load(), useKubectlPolicyStore().load()])
    await flushPromises()
    expect(wrapper.get('[data-testid="default-access-error"]').text()).toMatch(/changed by someone else/)
    expect(wrapper.get('#default-vis-CLUSTER_VISIBILITY_MODE_UNSPECIFIED').attributes('data-state')).toBe('checked')
  })

  it('says an older hub leader in words', async () => {
    const wrapper = await openDialog()
    await pickGroup(wrapper, 'dev')
    visibilityApi.setDefault.mockRejectedValue(new ConnectError('unknown method', Code.Unimplemented))
    await save(wrapper).trigger('click')
    await flushPromises()
    expect(wrapper.get('[data-testid="default-access-error"]').text()).toContain('older version')
  })
})
