/**
 * clusterVisibilityPage.test.ts — the /admin/visibility components: table
 * labels and flags, the two-click reset of an orphan, the edit dialog (filled
 * from the row, Enter adds a group and saves when nothing is typed, groups sent
 * only with GROUPS, a conflict keeps the dialog open with the message, reset to
 * default) and the page (refusal for non-admins, read on entry, re-read when the
 * catalog gains or loses a cluster, view dropped on leave; filter, selection
 * and the bulk change with its conflict, NotFound and two-click reset).
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { computed, defineComponent, h, nextTick, ref } from 'vue'
import { mount, flushPromises } from '@vue/test-utils'
import { setActivePinia, createPinia } from 'pinia'
import { ConnectError, Code } from '@connectrpc/connect'
import type { ClusterInfo } from '@/services/adapters/types'
import type { ClusterVisibilityEntry, ClusterVisibilityView } from '@/enterprise/services/adapters/types-visibility'

const visibilityApi = { get: vi.fn(), set: vi.fn(), reset: vi.fn(), setMany: vi.fn(), resetMany: vi.fn() }
vi.mock('@/services/scoutClient', () => ({
  isWailsMode: false,
  useScoutClient: () => ({
    listClusters: vi.fn(async () => []),
    watchClusters: vi.fn(() => () => {}),
    onConnectionChange: vi.fn(() => () => {}),
    getConnectionState: vi.fn(() => ({ status: 'connected' })),
    visibility: visibilityApi,
  }),
}))
vi.mock('@/stores/subscriptionDebugStore', () => ({
  useSubscriptionDebugStore: () => ({ reportEvent: vi.fn(), reportSubscribe: vi.fn(), confirmUnsubscribe: vi.fn() }),
}))
vi.mock('@/composables/keyboard/useDialogKeyboard', () => ({ useDialogKeyboard: () => ({ dialogRef: ref(null) }) }))
vi.mock('@/composables/usePlatform', () => ({ isDesktopMode: () => false }))
const config = vi.hoisted(() => ({ values: {} as Record<string, string> }))
vi.mock('@/services/runtimeConfig', () => ({
  runtimeConfig: { get: (key: string) => config.values[key], isInitialized: () => true },
}))
vi.mock('@/enterprise/edition', () => ({
  useServerEdition: () => ({ oidcManaged: { value: true }, deployment: { value: 'server' } }),
  serverEditionFacts: () => ({ oidcManaged: true, deployment: 'server' }),
}))
const notify = vi.hoisted(() => ({ error: vi.fn() }))
vi.mock('@/composables/useNotifications', () => ({ useNotifications: () => notify }))
vi.mock('vue-router', () => ({ useRouter: () => ({ back: vi.fn() }) }))

import { useSessionStore } from '@/enterprise/stores/sessionStore'
import { useClustersStore } from '@/stores/clustersStore'
import { seIdentity } from '@/enterprise/identity'
import { useExtension } from '@/test/extension'

// The session reaches the core's useHubAdmin through VorPilot Server's identity source.
useExtension({ identity: seIdentity })
import { useClusterVisibilityStore } from '@/enterprise/stores/clusterVisibilityStore'
import VisibilityTable from '../components/VisibilityTable.vue'
import EditVisibilityDialog from '../components/EditVisibilityDialog.vue'
import ClusterVisibilityPage from '../ClusterVisibilityPage.vue'

const slot = { template: '<div><slot /></div>' }
const stubs = { Dialog: slot, DialogContent: slot, DialogHeader: slot, DialogTitle: slot, DialogFooter: slot }

function entry(clusterId: string, over: Partial<ClusterVisibilityEntry> = {}): ClusterVisibilityEntry {
  return {
    clusterId, displayName: clusterId, provider: 'CLUSTER_PROVIDER_DIRECT',
    policy: { mode: 'CLUSTER_VISIBILITY_MODE_ALL_AUTHENTICATED', groups: [] },
    explicit: false, orphan: false, invalid: false, ...over,
  }
}
const view = (revision: string, ...clusters: ClusterVisibilityEntry[]): ClusterVisibilityView => ({ revision, clusters })

function button(wrapper: ReturnType<typeof mount>, text: string) {
  const found = wrapper.findAll('button').find(b => b.text().includes(text))
  if (!found) throw new Error(`no button "${text}"`)
  return found
}

beforeEach(() => {
  setActivePinia(createPinia())
  vi.clearAllMocks()
  config.values = { SCOUT_AGENT_ENROLLMENT_ENABLED: 'true' }
  useSessionStore().isAdmin = true
  useSessionStore().serverSessionKnown = true
})
afterEach(() => vi.useRealTimers())

describe('VisibilityTable', () => {
  it('shows who sees each cluster, the source and the flags', () => {
    const wrapper = mount(VisibilityTable, {
      props: {
        busy: false,
        rows: [
          entry('rc-1', {
            displayName: 'spoke', provider: 'CLUSTER_PROVIDER_REMOTE', explicit: true,
            policy: { mode: 'CLUSTER_VISIBILITY_MODE_GROUPS', groups: ['qa', 'dev'] },
          }),
          entry('rc-1', { displayName: '', orphan: true, invalid: true, policy: { mode: 'CLUSTER_VISIBILITY_MODE_ADMIN_ONLY', groups: [] } }),
          entry('k3d'),
        ],
      },
    })
    const member = wrapper.get('[data-testid="visibility-row-member:rc-1"]').text()
    expect(member).toContain('spoke')
    expect(member).toContain('Agent')
    expect(member).toContain('Groups')
    expect(member).toContain('qa')
    expect(member).toContain('Set')
    const orphan = wrapper.get('[data-testid="visibility-row-orphan:rc-1"]').text()
    expect(orphan).toContain('Orphan')
    expect(orphan).toContain('Invalid')
    expect(orphan).toContain('Admins only')
    // Stored, though invalid: not the default that would show for a direct cluster.
    expect(orphan).toContain('Set')
    expect(orphan).not.toContain('Default')
    const direct = wrapper.get('[data-testid="visibility-row-member:k3d"]').text()
    expect(direct).toContain('Direct')
    expect(direct).toContain('All signed-in users')
    expect(direct).toContain('Default')
  })

  it('edits a member and resets an orphan only on the second click', async () => {
    vi.useFakeTimers()
    const member = entry('k3d')
    const orphan = entry('gone', { displayName: '', orphan: true })
    const wrapper = mount(VisibilityTable, { props: { busy: false, rows: [member, orphan] } })

    await wrapper.get('[data-testid="visibility-row-member:k3d"] button').trigger('click')
    expect(wrapper.emitted('edit')?.[0]).toEqual([member])

    const reset = () => wrapper.get('[data-testid="visibility-row-orphan:gone"] button')
    await reset().trigger('click')
    expect(wrapper.emitted('reset')).toBeUndefined()
    expect(reset().text()).toBe('Confirm reset')
    vi.advanceTimersByTime(4000)
    await nextTick()
    expect(reset().text()).toBe('Reset')
    await reset().trigger('click')
    await reset().trigger('click')
    expect(wrapper.emitted('reset')?.[0]).toEqual([orphan])
  })

  it('shows the kubectl rule a gone cluster left, so it can be reset', () => {
    const gone = entry('away', { displayName: '', orphan: true, kubectlRule: { mode: 'groups', groups: ['ops'] } })
    const wrapper = mount(VisibilityTable, { props: { busy: false, rows: [gone], kubectl: new Map() } })
    expect(wrapper.get('[data-testid="kubectl-cell-orphan:away"]').text()).toBe('Groups: ops')
    expect(button(wrapper, 'Reset')).toBeTruthy()
  })

  it('disables actions while a write is in flight', () => {
    const wrapper = mount(VisibilityTable, { props: { busy: true, rows: [entry('k3d')] } })
    expect(wrapper.get('button').attributes('disabled')).toBeDefined()
  })
})

describe('EditVisibilityDialog', () => {
  function open(row: ClusterVisibilityEntry) {
    return mount(EditVisibilityDialog, { props: { open: true, entry: row }, global: { stubs } })
  }

  it('adds the typed group on Enter and saves when nothing is typed', async () => {
    visibilityApi.set.mockResolvedValue('2')
    visibilityApi.get.mockResolvedValue(view('2', entry('k3d')))
    useSessionStore().groups = ['qa', 'admins']
    const wrapper = open(entry('k3d', { explicit: true, policy: { mode: 'CLUSTER_VISIBILITY_MODE_GROUPS', groups: ['dev'] } }))

    await wrapper.get('[data-testid="visibility-group-input"]').setValue('ops')
    ;(wrapper.vm as unknown as { handleConfirm: () => void }).handleConfirm()
    await nextTick()
    expect(wrapper.get('[data-testid="visibility-groups"]').text()).toContain('ops')
    expect(visibilityApi.set).not.toHaveBeenCalled()

    await button(wrapper, 'qa').trigger('click') // suggestion from the admin's groups
    ;(wrapper.vm as unknown as { handleConfirm: () => void }).handleConfirm()
    await flushPromises()
    expect(visibilityApi.set).toHaveBeenCalledWith(
      'k3d', { mode: 'CLUSTER_VISIBILITY_MODE_GROUPS', groups: ['dev', 'ops', 'qa'] }, '',
    )
    expect(wrapper.emitted('update:open')?.at(-1)).toEqual([false])
  })

  it('keeps the dialog open with the message after a conflict', async () => {
    visibilityApi.set.mockRejectedValue(new ConnectError('revision moved', Code.Aborted))
    visibilityApi.get.mockResolvedValue(view('5', entry('k3d')))
    const wrapper = open(entry('k3d', { explicit: true }))
    await button(wrapper, 'Save').trigger('click')
    await flushPromises()
    expect(wrapper.get('[data-testid="visibility-dialog-error"]').text()).toMatch(/changed by someone else/)
    expect(wrapper.emitted('update:open')).toBeUndefined()
  })

  it('shows the re-read policy after a conflict instead of the stale form', async () => {
    visibilityApi.get
      .mockResolvedValueOnce(view('1', entry('k3d', { explicit: true })))
      .mockResolvedValueOnce(view('2', entry('k3d', {
        explicit: true, policy: { mode: 'CLUSTER_VISIBILITY_MODE_GROUPS', groups: ['ops'] },
      })))
    visibilityApi.set.mockRejectedValue(new ConnectError('revision moved', Code.Aborted))
    const store = useClusterVisibilityStore()
    await store.load()
    // Like the page: the dialog's row follows the store's view.
    const Parent = defineComponent({
      setup() {
        const row = computed(() => store.rows.find(r => r.clusterId === 'k3d') ?? null)
        return () => h(EditVisibilityDialog, { open: true, entry: row.value })
      },
    })
    const wrapper = mount(Parent, { global: { stubs } })
    expect(wrapper.find('[data-testid="visibility-groups"]').exists()).toBe(false)

    await button(wrapper, 'Save').trigger('click')
    await flushPromises()

    expect(wrapper.get('[data-testid="visibility-dialog-error"]').text()).toMatch(/changed by someone else/)
    expect(wrapper.get('[data-testid="visibility-groups"]').text()).toContain('ops')
  })

  it('shows a validation error without calling Scout', async () => {
    const wrapper = open(entry('k3d', { explicit: true, policy: { mode: 'CLUSTER_VISIBILITY_MODE_GROUPS', groups: [] } }))
    await button(wrapper, 'Save').trigger('click')
    await flushPromises()
    expect(wrapper.get('[data-testid="visibility-dialog-error"]').text()).toMatch(/at least one group/)
    expect(visibilityApi.set).not.toHaveBeenCalled()
  })

  // A rule that says the same as the default today parts ways
  // with it later, so one is only written when the admin picks it.
  it('leaves a cluster on the default without a rule, and writes the same policy when picked', async () => {
    const store = useClusterVisibilityStore()
    visibilityApi.get.mockResolvedValue({
      ...view('4', entry('k3d')), defaultPolicy: { policy: { mode: 'CLUSTER_VISIBILITY_MODE_GROUPS', groups: ['dev'] }, invalid: false },
    })
    await store.load()
    const wrapper = open(entry('k3d', { policy: { mode: 'CLUSTER_VISIBILITY_MODE_GROUPS', groups: ['dev'] } }))
    expect(wrapper.get('#vis-CLUSTER_VISIBILITY_MODE_UNSPECIFIED').attributes('data-state')).toBe('checked')
    expect(wrapper.text()).toContain('Now: Groups: dev.')
    await button(wrapper, 'Save').trigger('click')
    await flushPromises()
    expect(wrapper.emitted('update:open')?.at(-1)).toEqual([false])
    expect(visibilityApi.set).not.toHaveBeenCalled()
    expect(visibilityApi.reset).not.toHaveBeenCalled()

    visibilityApi.set.mockResolvedValue('5')
    await wrapper.get('#vis-CLUSTER_VISIBILITY_MODE_GROUPS').trigger('click')
    await button(wrapper, 'Save').trigger('click')
    await flushPromises()
    expect(visibilityApi.set).toHaveBeenCalledWith('k3d', { mode: 'CLUSTER_VISIBILITY_MODE_GROUPS', groups: ['dev'] }, '4')
  })

  // The page re-reads on every new cluster, so the write goes out with the
  // fresh revision: only the form can notice the other admin's rule.
  it('does not undo a rule another admin set while the dialog was open', async () => {
    const store = useClusterVisibilityStore()
    visibilityApi.get.mockResolvedValue(view('1', entry('k3d')))
    await store.load()
    const wrapper = mount(defineComponent({
      setup: () => () => h(EditVisibilityDialog, { open: true, entry: store.rows.find(r => r.clusterId === 'k3d') ?? null }),
    }), { global: { stubs } })
    const closed = entry('k3d', { explicit: true, policy: { mode: 'CLUSTER_VISIBILITY_MODE_ADMIN_ONLY', groups: [] } })
    visibilityApi.get.mockResolvedValue(view('2', closed))
    await store.load()
    await flushPromises()
    // Untouched: the form follows.
    expect(wrapper.get('#vis-CLUSTER_VISIBILITY_MODE_ADMIN_ONLY').attributes('data-state')).toBe('checked')
    expect(wrapper.find('[data-testid="visibility-dialog-error"]').exists()).toBe(false)

    // Touched: it starts over and says so.
    await wrapper.get('#vis-CLUSTER_VISIBILITY_MODE_ALL_AUTHENTICATED').trigger('click')
    visibilityApi.get.mockResolvedValue(view('3', entry('k3d')))
    await store.load()
    await flushPromises()
    expect(wrapper.get('[data-testid="visibility-dialog-error"]').text()).toMatch(/changed by someone else/)
    expect(wrapper.get('#vis-CLUSTER_VISIBILITY_MODE_UNSPECIFIED').attributes('data-state')).toBe('checked')
    expect(visibilityApi.set).not.toHaveBeenCalled()
    expect(visibilityApi.reset).not.toHaveBeenCalled()
  })

  it('picking Default for a cluster with a rule removes the rule', async () => {
    visibilityApi.reset.mockResolvedValue('3')
    visibilityApi.get.mockResolvedValue(view('3', entry('k3d')))
    const wrapper = open(entry('k3d', { explicit: true }))
    await wrapper.get('#vis-CLUSTER_VISIBILITY_MODE_UNSPECIFIED').trigger('click')
    await button(wrapper, 'Save').trigger('click')
    await flushPromises()
    expect(visibilityApi.reset).toHaveBeenCalledWith('k3d', '', false)
    expect(visibilityApi.set).not.toHaveBeenCalled()
  })

  /** Like the page: the dialog's row follows the store's view. */
  async function openOverStore(first: ClusterVisibilityEntry) {
    const store = useClusterVisibilityStore()
    visibilityApi.get.mockResolvedValue(view('1', first))
    await store.load()
    return mount(defineComponent({
      setup: () => () => h(EditVisibilityDialog, { open: true, entry: store.rows.find(r => r.clusterId === 'k3d') ?? null }),
    }), { global: { stubs } })
  }

  it('after a failed write starts over when the re-read brought another admin\'s rule', async () => {
    const wrapper = await openOverStore(entry('k3d', { explicit: true, policy: { mode: 'CLUSTER_VISIBILITY_MODE_ADMIN_ONLY', groups: [] } }))
    await wrapper.get('#vis-CLUSTER_VISIBILITY_MODE_ALL_AUTHENTICATED').trigger('click')
    visibilityApi.set.mockRejectedValue(new ConnectError('no leader', Code.Unavailable))
    visibilityApi.get.mockResolvedValue(view('2', entry('k3d', { explicit: true, policy: { mode: 'CLUSTER_VISIBILITY_MODE_GROUPS', groups: ['ops'] } })))
    await button(wrapper, 'Save').trigger('click')
    await flushPromises()
    expect(wrapper.get('[data-testid="visibility-dialog-error"]').text()).toMatch(/changed by someone else/)
    expect(wrapper.get('[data-testid="visibility-groups"]').text()).toContain('ops')
  })

  it('after a failed write keeps the form when nothing else changed', async () => {
    const closed = entry('k3d', { explicit: true, policy: { mode: 'CLUSTER_VISIBILITY_MODE_ADMIN_ONLY', groups: [] } })
    const wrapper = await openOverStore(closed)
    await wrapper.get('#vis-CLUSTER_VISIBILITY_MODE_ALL_AUTHENTICATED').trigger('click')
    visibilityApi.set.mockRejectedValue(new ConnectError('no leader', Code.Unavailable))
    await button(wrapper, 'Save').trigger('click')
    await flushPromises()
    expect(wrapper.get('[data-testid="visibility-dialog-error"]').text()).toContain('no leader')
    expect(wrapper.get('#vis-CLUSTER_VISIBILITY_MODE_ALL_AUTHENTICATED').attributes('data-state')).toBe('checked')
  })

  it('takes its own Reset for no conflict', async () => {
    const wrapper = await openOverStore(entry('k3d', { explicit: true }))
    await wrapper.get('#vis-CLUSTER_VISIBILITY_MODE_ADMIN_ONLY').trigger('click')
    visibilityApi.reset.mockResolvedValue('2')
    visibilityApi.get.mockResolvedValue(view('2', entry('k3d')))
    await button(wrapper, 'Reset to default').trigger('click')
    await flushPromises()
    expect(visibilityApi.reset).toHaveBeenCalledWith('k3d', '1', false)
    expect(wrapper.find('[data-testid="visibility-dialog-error"]').exists()).toBe(false)
  })

  it('Save adds a typed group first', async () => {
    const wrapper = open(entry('k3d', { explicit: true, policy: { mode: 'CLUSTER_VISIBILITY_MODE_GROUPS', groups: ['dev'] } }))
    await wrapper.get('[data-testid="visibility-group-input"]').setValue('ops')
    await button(wrapper, 'Save').trigger('click')
    await flushPromises()
    expect(visibilityApi.set).not.toHaveBeenCalled()
    expect(wrapper.get('[data-testid="visibility-groups"]').text()).toContain('ops')
  })

  it('offers Reset to default only for a set or invalid entry', async () => {
    expect(open(entry('k3d')).findAll('button').some(b => b.text().includes('Reset to default'))).toBe(false)
    visibilityApi.reset.mockResolvedValue('3')
    visibilityApi.get.mockResolvedValue(view('3', entry('k3d')))
    const wrapper = open(entry('k3d', { explicit: true }))
    await button(wrapper, 'Reset to default').trigger('click')
    await flushPromises()
    expect(visibilityApi.reset).toHaveBeenCalledWith('k3d', '', false)
    expect(wrapper.emitted('update:open')?.at(-1)).toEqual([false])
  })
})

describe('ClusterVisibilityPage', () => {
  const pageStubs = { ...stubs, BackButton: true }

  it('explains the page to a non-admin and reads nothing', async () => {
    useSessionStore().isAdmin = false
    const wrapper = mount(ClusterVisibilityPage, { global: { stubs: pageStubs } })
    await flushPromises()
    expect(wrapper.text()).toContain("managed by the hub's administrators")
    expect(visibilityApi.get).not.toHaveBeenCalled()
  })

  it('reads on entry, re-reads when the catalog membership changes and drops the view on leave', async () => {
    vi.useFakeTimers()
    visibilityApi.get.mockResolvedValue(view('1', entry('k3d')))
    const wrapper = mount(ClusterVisibilityPage, { global: { stubs: pageStubs } })
    await flushPromises()
    expect(visibilityApi.get).toHaveBeenCalledTimes(1)
    expect(wrapper.text()).toContain('k3d')

    const clusters = useClustersStore()
    const cluster = (context: string): ClusterInfo => ({ name: context, server: '', context, status: 'CLUSTER_STATUS_HEALTHY' })
    clusters.clusters = [cluster('k3d')]
    await nextTick()
    clusters.clusters = [cluster('k3d'), cluster('new')]
    await nextTick()
    vi.advanceTimersByTime(500)
    await flushPromises()
    expect(visibilityApi.get).toHaveBeenCalledTimes(2) // one read for the burst

    // A status change is not a membership change.
    clusters.clusters = [cluster('k3d'), { ...cluster('new'), status: 'CLUSTER_STATUS_UNHEALTHY' }]
    await nextTick()
    vi.advanceTimersByTime(500)
    await flushPromises()
    expect(visibilityApi.get).toHaveBeenCalledTimes(2)

    const store = useClusterVisibilityStore()
    expect(store.loaded).toBe(true)
    wrapper.unmount()
    expect(store.loaded).toBe(false)
    expect(store.rows).toEqual([])
  })

  it('shows a failed read', async () => {
    visibilityApi.get.mockRejectedValue(new ConnectError('cluster catalog has not loaded every cluster source yet', Code.Unavailable))
    const wrapper = mount(ClusterVisibilityPage, { global: { stubs: pageStubs } })
    await flushPromises()
    expect(wrapper.get('[data-testid="visibility-load-error"]').text())
      .toMatch(/cannot answer right now: cluster catalog has not loaded every cluster source yet/)
  })

  describe('bulk changes', () => {
    const agent = (id: string, name: string) => entry(id, { displayName: name, provider: 'CLUSTER_PROVIDER_REMOTE',
      policy: { mode: 'CLUSTER_VISIBILITY_MODE_ADMIN_ONLY', groups: [] } })
    const rows = () => [entry('k3d'), agent('rc-a', 'spoke-a'), agent('rc-b', 'spoke-b'), entry('gone', { displayName: '', orphan: true })]

    async function mountPage() {
      const wrapper = mount(ClusterVisibilityPage, { global: { stubs: pageStubs } })
      await flushPromises()
      return wrapper
    }
    const rowKeys = (wrapper: ReturnType<typeof mount>) =>
      wrapper.findAll('[data-testid^="visibility-row-"]').map(r => r.attributes('data-testid'))

    it('filters by connection and name, and selects every row shown', async () => {
      visibilityApi.get.mockResolvedValue(view('1', ...rows()))
      const wrapper = await mountPage()
      await wrapper.get('[data-testid="visibility-connection-agent"]').trigger('click')
      expect(rowKeys(wrapper)).toEqual(['visibility-row-member:rc-a', 'visibility-row-member:rc-b'])
      await wrapper.get('[data-testid="visibility-filter"]').setValue('spoke-b')
      expect(rowKeys(wrapper)).toEqual(['visibility-row-member:rc-b'])
      await wrapper.get('[data-testid="visibility-filter"]').setValue('nothing-like-it')
      expect(wrapper.text()).toContain('No cluster matches the filter.')

      await wrapper.get('[data-testid="visibility-filter"]').setValue('')
      await wrapper.get('[data-testid="visibility-select-all"]').trigger('click')
      expect(wrapper.get('[data-testid="visibility-bulk-bar"]').text()).toContain('2 selected')
      // The selection survives the filter, and the bar says what it hides.
      await wrapper.get('[data-testid="visibility-connection-direct"]').trigger('click')
      expect(wrapper.get('[data-testid="visibility-bulk-bar"]').text()).toContain('2 hidden by the filter')
    })

    it('applies one policy to the selected members in one write and clears the selection', async () => {
      visibilityApi.get.mockResolvedValue(view('1', ...rows()))
      visibilityApi.setMany.mockResolvedValue('2')
      const wrapper = await mountPage()
      await wrapper.get('[data-testid="visibility-select-member:rc-a"]').trigger('click')
      await wrapper.get('[data-testid="visibility-select-member:rc-b"]').trigger('click')
      await wrapper.get('[data-testid="visibility-bulk-set"]').trigger('click')
      expect(wrapper.get('[data-testid="bulk-visibility-targets"]').text()).toBe('spoke-a, spoke-b.')
      // Both rows share "Admins only": the form starts from it.
      await wrapper.get('[id="bulk-vis-CLUSTER_VISIBILITY_MODE_ALL_AUTHENTICATED"]').trigger('click')
      await wrapper.get('[data-testid="bulk-visibility-apply"]').trigger('click')
      await flushPromises()
      expect(visibilityApi.setMany).toHaveBeenCalledWith(
        ['rc-a', 'rc-b'], { mode: 'CLUSTER_VISIBILITY_MODE_ALL_AUTHENTICATED', groups: [] }, '1',
      )
      expect(wrapper.find('[data-testid="visibility-bulk-bar"]').exists()).toBe(false)
    })

    it('after a conflict keeps the dialog open and names the selected clusters that changed', async () => {
      visibilityApi.get
        .mockResolvedValueOnce(view('1', ...rows()))
        .mockResolvedValueOnce(view('2', entry('k3d'), agent('rc-a', 'spoke-a'),
          { ...agent('rc-b', 'spoke-b'), explicit: true, policy: { mode: 'CLUSTER_VISIBILITY_MODE_GROUPS', groups: ['ops'] } }))
      visibilityApi.setMany.mockRejectedValue(new ConnectError('revision moved', Code.Aborted))
      const wrapper = await mountPage()
      await wrapper.get('[data-testid="visibility-select-member:rc-a"]').trigger('click')
      await wrapper.get('[data-testid="visibility-select-member:rc-b"]').trigger('click')
      await wrapper.get('[data-testid="visibility-bulk-set"]').trigger('click')
      await wrapper.get('[data-testid="bulk-visibility-apply"]').trigger('click')
      await flushPromises()
      const error = wrapper.get('[data-testid="bulk-visibility-error"]').text()
      expect(error).toMatch(/changed by someone else/)
      expect(error).toContain('Changed meanwhile: spoke-b.')
      expect(wrapper.get('[data-testid="visibility-bulk-bar"]').text()).toContain('2 selected')
    })

    it('keeps Scout\'s list of clusters that left the catalog', async () => {
      visibilityApi.get.mockResolvedValue(view('1', ...rows()))
      visibilityApi.setMany.mockRejectedValue(new ConnectError('1 of the clusters are not in the cluster catalog: rc-b; nothing was changed', Code.NotFound))
      const wrapper = await mountPage()
      await wrapper.get('[data-testid="visibility-select-member:rc-b"]').trigger('click')
      await wrapper.get('[data-testid="visibility-bulk-set"]').trigger('click')
      await wrapper.get('[data-testid="bulk-visibility-apply"]').trigger('click')
      await flushPromises()
      expect(wrapper.get('[data-testid="bulk-visibility-error"]').text()).toContain('not in the cluster catalog: rc-b')
    })

    it('resets the selection, an orphan included, on the second click; orphans cannot get a policy', async () => {
      visibilityApi.get.mockResolvedValue(view('1', ...rows()))
      visibilityApi.resetMany.mockResolvedValue('2')
      const wrapper = await mountPage()
      await wrapper.get('[data-testid="visibility-select-member:rc-a"]').trigger('click')
      await wrapper.get('[data-testid="visibility-select-orphan:gone"]').trigger('click')
      expect(wrapper.get('[data-testid="visibility-bulk-set"]').attributes('disabled')).toBeDefined()

      const reset = () => wrapper.get('[data-testid="visibility-bulk-reset"]')
      await reset().trigger('click')
      expect(visibilityApi.resetMany).not.toHaveBeenCalled()
      expect(reset().text()).toBe('Confirm: reset 2 to default')
      await reset().trigger('click')
      await flushPromises()
      expect(visibilityApi.resetMany).toHaveBeenCalledWith(['rc-a', 'gone'], '1', ['gone'])
      expect(wrapper.find('[data-testid="visibility-bulk-bar"]').exists()).toBe(false)
    })
  })

  it('as a tab of the Admins area has no Back or title of its own, keeps Refresh', async () => {
    visibilityApi.get.mockResolvedValue(view('1', entry('k3d')))
    const wrapper = mount(ClusterVisibilityPage, { global: { stubs: pageStubs } })
    await flushPromises()
    expect(wrapper.find('h1').exists()).toBe(false)
    expect(wrapper.findAll('button').some(b => b.text().includes('Refresh'))).toBe(true)
  })
})
