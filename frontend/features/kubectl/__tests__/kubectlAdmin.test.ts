/**
 * kubectlAdmin.test.ts — the admin side of kubectl access: the
 * store (a cluster rule written on the freshest policy, the form's
 * compare-and-swap and validation, a hub without kubectl access), the kubectl
 * column of the visibility table, the kubectl field of the visibility dialog
 * (only the kubectl rule written when only it changed, Enter adding a group),
 * the bulk kubectl dialog (one write, unsupported clusters skipped, the
 * starting rule) and the kubectl access tab (defaults read-only, save, another
 * admin's change under unsaved edits, resets, extension and revoke behind a
 * dialog, each user's lease end, the explanation when kubectl access is off or
 * the stored rules cannot be read).
 */
import { describe, it, expect, beforeEach, vi } from 'vitest'
import { ref } from 'vue'
import { mount, flushPromises } from '@vue/test-utils'
import { setActivePinia, createPinia } from 'pinia'
import { ConnectError, Code } from '@connectrpc/connect'
import { shortDateTimeText } from '@/enterprise/lib/dates'
import type { ClusterVisibilityEntry } from '@/enterprise/services/adapters/types-visibility'
import type { KubeToken, KubectlPolicy, KubectlPolicyView } from '@/enterprise/services/adapters/types-kube-access'

const kubeAccess = {
  getPolicy: vi.fn(),
  setPolicy: vi.fn(),
  listTokens: vi.fn(),
  revokeUserTokens: vi.fn(),
  resetLeases: vi.fn(),
  extendLease: vi.fn(),
}
const visibilityApi = { get: vi.fn(), set: vi.fn(), reset: vi.fn() }
vi.mock('@/services/scoutClient', () => ({
  isWailsMode: false,
  useScoutClient: () => ({ kubeAccess, visibility: visibilityApi }),
}))
vi.mock('@/composables/usePlatform', () => ({ isDesktopMode: () => false }))
vi.mock('@/services/runtimeConfig', () => ({ runtimeConfig: { get: () => undefined, isInitialized: () => true } }))
vi.mock('@/enterprise/edition', () => ({
  useServerEdition: () => ({ oidcManaged: { value: true }, deployment: { value: 'server' } }),
  serverEditionFacts: () => ({ oidcManaged: true, deployment: 'server' }),
}))
vi.mock('@/composables/keyboard/useDialogKeyboard', () => ({ useDialogKeyboard: () => ({ dialogRef: ref(null) }) }))

import { useSessionStore } from '@/enterprise/stores/sessionStore'
import { useKubectlPolicyStore, kubectlRowKey } from '@/enterprise/stores/kubectlPolicyStore'
import { seIdentity } from '@/enterprise/identity'
import { useExtension } from '@/test/extension'

// The session reaches the core's useHubAdmin through VorPilot Server's identity source.
useExtension({ identity: seIdentity })
import VisibilityTable from '@/enterprise/features/visibility/components/VisibilityTable.vue'
import EditVisibilityDialog from '@/enterprise/features/visibility/components/EditVisibilityDialog.vue'
import BulkKubectlDialog from '@/enterprise/features/visibility/components/BulkKubectlDialog.vue'
import KubectlAccessAdminPage from '../KubectlAccessAdminPage.vue'
import { kubectlUserRows } from '../components/kubectlUsers'

const slot = { template: '<div><slot /></div>' }
const stubs = { Dialog: slot, DialogContent: slot, DialogHeader: slot, DialogTitle: slot, DialogFooter: slot }

function policy(over: Partial<KubectlPolicy> = {}): KubectlPolicy {
  return {
    directDefault: { mode: 'admin-only', groups: [] },
    agentDefault: { mode: 'admin-only', groups: [] },
    overrides: {},
    leaseHours: 24,
    idleDays: 30,
    maxLifetimeDays: 0,
    contextPrefix: 'vp-',
    leaseRenewalDefault: 'sign-in',
    leaseRenewalUsers: {},
    ...over,
  }
}

function view(revision: string, over: Partial<KubectlPolicy> = {}): KubectlPolicyView {
  return {
    revision,
    policy: policy(over),
    clusters: [
      { clusterId: 'prod', displayName: 'prod', provider: 'CLUSTER_PROVIDER_DIRECT', rule: { mode: 'admin-only', groups: [] }, explicit: false, unsupported: false, unsupportedReason: '' },
      { clusterId: 'eks', displayName: 'eks', provider: 'CLUSTER_PROVIDER_DIRECT', rule: { mode: 'admin-only', groups: [] }, explicit: false, unsupported: true, unsupportedReason: 'the cluster signs in with an exec plugin' },
    ],
  }
}

function entry(clusterId: string): ClusterVisibilityEntry {
  return {
    clusterId, displayName: clusterId, provider: 'CLUSTER_PROVIDER_DIRECT',
    policy: { mode: 'CLUSTER_VISIBILITY_MODE_ALL_AUTHENTICATED', groups: [] },
    explicit: false, orphan: false, invalid: false,
  }
}

function button(wrapper: ReturnType<typeof mount>, text: string) {
  const found = wrapper.findAll('button').find(b => b.text().includes(text))
  if (!found) throw new Error(`no button "${text}"`)
  return found
}

beforeEach(() => {
  setActivePinia(createPinia())
  vi.clearAllMocks()
  useSessionStore().isAdmin = true
  useSessionStore().serverSessionKnown = true
  kubeAccess.getPolicy.mockResolvedValue(view('1'))
  kubeAccess.setPolicy.mockResolvedValue('2')
  kubeAccess.listTokens.mockResolvedValue([])
  visibilityApi.set.mockResolvedValue('2')
  visibilityApi.get.mockResolvedValue({ revision: '2', clusters: [entry('prod')] })
})

describe('kubectlPolicyStore', () => {
  // One write on the freshest policy, keys normalized, null
  // back to the default, other admins' entries kept.
  it('sets the lease renewal of users on the freshest policy', async () => {
    const store = useKubectlPolicyStore()
    await store.load()
    kubeAccess.getPolicy.mockResolvedValueOnce(view('5', { leaseRenewalUsers: { 'other@x': 'sign-in', 'old@x': 'kubectl-use' } }))
    expect((await store.setUsersRenewal([' A@x', 'b@x', 'a@x'], 'kubectl-use')).ok).toBe(true)
    const [written, expected] = kubeAccess.setPolicy.mock.calls[0]
    expect(expected).toBe('5')
    expect(written.leaseRenewalUsers).toEqual({ 'other@x': 'sign-in', 'old@x': 'kubectl-use', 'a@x': 'kubectl-use', 'b@x': 'kubectl-use' })
    kubeAccess.getPolicy.mockResolvedValueOnce(view('6', { leaseRenewalUsers: { 'old@x': 'kubectl-use' } }))
    expect((await store.setUsersRenewal(['old@x'], null)).ok).toBe(true)
    expect(kubeAccess.setPolicy.mock.calls[1][0].leaseRenewalUsers).toEqual({})
    expect((await store.setUsersRenewal([' '], 'sign-in')).ok).toBe(false)
  })

  it('runs a bulk action for every user and reports the failures', async () => {
    kubeAccess.resetLeases.mockResolvedValueOnce(undefined).mockRejectedValueOnce(new ConnectError('gone', Code.Internal))
    const store = useKubectlPolicyStore()
    const result = await store.resetUserLeases(['a@x', 'b@x'])
    expect(kubeAccess.resetLeases.mock.calls).toEqual([[{ user: 'a@x' }], [{ user: 'b@x' }]])
    expect(result.ok).toBe(false)
    expect(result.error).toContain('1 of 2 failed')
  })

  it('writes a cluster rule on the freshest policy, keeping other changes', async () => {
    const store = useKubectlPolicyStore()
    await store.load()
    // Another admin changed the lease and added an override meanwhile.
    kubeAccess.getPolicy.mockResolvedValueOnce(view('7', { leaseHours: 8, overrides: { other: { mode: 'off', groups: [] } } }))
    expect((await store.setClusterRule('prod', { mode: 'all-authenticated', groups: [] })).ok).toBe(true)
    const [written, expected] = kubeAccess.setPolicy.mock.calls[0]
    expect(expected).toBe('7')
    expect(written.leaseHours).toBe(8)
    expect(written.overrides).toEqual({ other: { mode: 'off', groups: [] }, prod: { mode: 'all-authenticated', groups: [] } })
  })

  it('removes the override for "default"', async () => {
    kubeAccess.getPolicy.mockResolvedValue(view('3', { overrides: { prod: { mode: 'off', groups: [] } } }))
    const store = useKubectlPolicyStore()
    await store.setClusterRule('prod', null)
    expect(kubeAccess.setPolicy.mock.calls[0][0].overrides).toEqual({})
  })

  it('writes one rule for many clusters in one write, and removes them all for "default"', async () => {
    const store = useKubectlPolicyStore()
    kubeAccess.getPolicy.mockResolvedValueOnce(view('4', { overrides: { other: { mode: 'off', groups: [] } } }))
    expect((await store.setClusterRules(['prod', 'rc-1'], { mode: 'groups', groups: ['dev'] })).ok).toBe(true)
    expect(kubeAccess.setPolicy).toHaveBeenCalledTimes(1)
    expect(kubeAccess.setPolicy.mock.calls[0]).toEqual([expect.objectContaining({
      overrides: { other: { mode: 'off', groups: [] }, prod: { mode: 'groups', groups: ['dev'] }, 'rc-1': { mode: 'groups', groups: ['dev'] } },
    }), '4'])

    kubeAccess.getPolicy.mockResolvedValueOnce(view('5', { overrides: { prod: { mode: 'off', groups: [] }, 'rc-1': { mode: 'off', groups: [] }, keep: { mode: 'off', groups: [] } } }))
    await store.setClusterRules(['prod', 'rc-1'], null)
    expect(kubeAccess.setPolicy.mock.calls[1][0].overrides).toEqual({ keep: { mode: 'off', groups: [] } })
    expect((await store.setClusterRules([], null)).ok).toBe(false)
  })

  it('re-reads after a write even when another read started meanwhile', async () => {
    const store = useKubectlPolicyStore()
    await store.load()
    let write!: (revision: string) => void
    kubeAccess.setPolicy.mockImplementationOnce(() => new Promise((resolve) => { write = resolve }))
    const saving = store.savePolicy(policy({ leaseHours: 12 }))
    // A cluster appears in the catalog during the write: this read has the old policy.
    await store.load()
    expect(store.policy?.leaseHours).toBe(24)
    kubeAccess.getPolicy.mockResolvedValue(view('2', { leaseHours: 12 }))
    write('2')
    await saving
    expect(store.policy?.leaseHours).toBe(12)
  })

  it('does not fill a page that was left during a write', async () => {
    const store = useKubectlPolicyStore()
    await store.load()
    let write!: (revision: string) => void
    kubeAccess.setPolicy.mockImplementationOnce(() => new Promise((resolve) => { write = resolve }))
    const saving = store.savePolicy(policy({ leaseHours: 12 }))
    store.reset()
    write('2')
    await saving
    expect(store.policy).toBeNull()
  })

  it('saves the form against the revision read last and reports a conflict', async () => {
    const store = useKubectlPolicyStore()
    await store.load()
    kubeAccess.setPolicy.mockRejectedValueOnce(new ConnectError('moved', Code.Aborted))
    const result = await store.savePolicy(policy({ leaseHours: 12 }))
    expect(kubeAccess.setPolicy.mock.calls[0][1]).toBe('1')
    expect(result).toMatchObject({ ok: false, error: expect.stringContaining('changed by someone else') })
    expect(kubeAccess.getPolicy).toHaveBeenCalledTimes(2)
  })

  it('refuses an invalid form before calling Scout', async () => {
    const store = useKubectlPolicyStore()
    await store.load()
    expect((await store.savePolicy(policy({ contextPrefix: 'My Hub' }))).error).toContain('prefix')
    expect((await store.savePolicy(policy({ agentDefault: { mode: 'groups', groups: [] } }))).error).toContain('group')
    expect(kubeAccess.setPolicy).not.toHaveBeenCalled()
  })

  it('marks a hub without kubectl access as absent', async () => {
    kubeAccess.getPolicy.mockRejectedValue(new ConnectError('kubectl access is not enabled', Code.FailedPrecondition))
    const store = useKubectlPolicyStore()
    await store.load()
    expect(store.absent).toBe(true)
    expect(store.available).toBe(false)
  })
})

describe('VisibilityTable kubectl column', () => {
  it('shows the rule, the default and "Not supported" with its reason', async () => {
    const store = useKubectlPolicyStore()
    await store.load()
    const wrapper = mount(VisibilityTable, { props: { rows: [entry('prod'), entry('eks')], busy: false, kubectl: store.rowsByKey } })
    expect(wrapper.get('[data-testid="kubectl-cell-member:prod"]').text()).toBe('Admins only (default)')
    const eks = wrapper.get('[data-testid="kubectl-cell-member:eks"] span')
    expect(eks.text()).toBe('Not supported')
    expect(eks.attributes('title')).toContain('exec plugin')
  })

  it('has no kubectl column without kubectl access', () => {
    const wrapper = mount(VisibilityTable, { props: { rows: [entry('prod')], busy: false } })
    expect(wrapper.text()).not.toContain('kubectl')
  })
})

describe('EditVisibilityDialog kubectl field', () => {
  async function openDialog(id = 'prod') {
    const store = useKubectlPolicyStore()
    await store.load()
    expect(store.rowsByKey.has(kubectlRowKey('CLUSTER_PROVIDER_DIRECT', id))).toBe(true)
    const wrapper = mount(EditVisibilityDialog, { props: { open: true, entry: entry(id) }, global: { stubs } })
    await flushPromises()
    return wrapper
  }

  it('writes only the kubectl rule when only it changed', async () => {
    const wrapper = await openDialog()
    await wrapper.get('#vis-kubectl-off').trigger('click')
    await button(wrapper, 'Save').trigger('click')
    await flushPromises()
    expect(visibilityApi.set).not.toHaveBeenCalled()
    expect(kubeAccess.setPolicy.mock.calls[0][0].overrides).toEqual({ prod: { mode: 'off', groups: [] } })
    expect(wrapper.emitted('update:open')?.at(-1)).toEqual([false])
  })

  it('reloads visibility after a kubectl write: the shared revision moved', async () => {
    const wrapper = await openDialog()
    await wrapper.get('#vis-kubectl-off').trigger('click')
    await button(wrapper, 'Save').trigger('click')
    await flushPromises()
    expect(visibilityApi.get).toHaveBeenCalled()
  })

  it('fills the kubectl field when its policy arrives after the dialog opened', async () => {
    kubeAccess.getPolicy.mockResolvedValue({
      ...view('1'),
      clusters: [{ ...view('1').clusters[0], rule: { mode: 'off', groups: [] }, explicit: true }],
    })
    const wrapper = mount(EditVisibilityDialog, { props: { open: true, entry: entry('prod') }, global: { stubs } })
    await flushPromises()
    await useKubectlPolicyStore().load()
    await flushPromises()
    expect((wrapper.get('#vis-kubectl-off').attributes('data-state'))).toBe('checked')
    await button(wrapper, 'Save').trigger('click')
    await flushPromises()
    // Untouched: nothing to write for kubectl, the explicit rule stays.
    expect(kubeAccess.setPolicy).not.toHaveBeenCalled()
  })

  it('writes visibility alone when the kubectl rule is untouched', async () => {
    const wrapper = await openDialog()
    await wrapper.get('#vis-CLUSTER_VISIBILITY_MODE_ADMIN_ONLY').trigger('click')
    await button(wrapper, 'Save').trigger('click')
    await flushPromises()
    expect(visibilityApi.set).toHaveBeenCalled()
    expect(kubeAccess.setPolicy).not.toHaveBeenCalled()
  })

  it('Enter adds a typed kubectl group instead of saving', async () => {
    const wrapper = await openDialog()
    await wrapper.get('#vis-kubectl-groups').trigger('click')
    await wrapper.get('[data-testid="vis-kubectl-group-input"]').setValue('ops')
    ;(wrapper.vm as unknown as { handleConfirm: () => void }).handleConfirm()
    await flushPromises()
    expect(wrapper.get('[data-testid="vis-kubectl-groups"]').text()).toContain('ops')
    expect(kubeAccess.setPolicy).not.toHaveBeenCalled()
    expect(visibilityApi.set).not.toHaveBeenCalled()
  })

  it('explains an unsupported cluster instead of offering a rule', async () => {
    const wrapper = await openDialog('eks')
    expect(wrapper.get('[data-testid="visibility-kubectl"]').text()).toContain('exec plugin')
    expect(wrapper.find('#vis-kubectl-off').exists()).toBe(false)
  })
})

describe('BulkKubectlDialog', () => {
  async function openDialog(ids: string[]) {
    await useKubectlPolicyStore().load()
    const wrapper = mount(BulkKubectlDialog, { props: { open: true, entries: ids.map(entry) }, global: { stubs } })
    await flushPromises()
    return wrapper
  }

  it('skips clusters kubectl cannot serve and writes one rule for the rest, then re-reads visibility', async () => {
    const wrapper = await openDialog(['prod', 'eks'])
    expect(wrapper.get('[data-testid="bulk-kubectl-skipped"]').text()).toContain('eks')
    expect(wrapper.get('[data-testid="bulk-kubectl-targets"]').text()).toBe('prod.')
    // Both on the default: the form starts from "Default", which names it.
    expect(wrapper.get('#bulk-kubectl-default').attributes('data-state')).toBe('checked')
    expect(wrapper.text()).toContain('Removes their own rules: Admins only.')
    await wrapper.get('#bulk-kubectl-all-authenticated').trigger('click')
    await wrapper.get('[data-testid="bulk-kubectl-apply"]').trigger('click')
    await flushPromises()
    expect(kubeAccess.setPolicy.mock.calls[0][0].overrides).toEqual({ prod: { mode: 'all-authenticated', groups: [] } })
    expect(visibilityApi.get).toHaveBeenCalled()
    expect(wrapper.emitted('applied')).toHaveLength(1)
  })

  it('starts from "Admins only" when the clusters differ, and keeps the dialog open on a refusal', async () => {
    kubeAccess.getPolicy.mockResolvedValue({
      ...view('1'),
      clusters: [
        { ...view('1').clusters[0], rule: { mode: 'off', groups: [] }, explicit: true },
        { ...view('1').clusters[0], clusterId: 'dev', displayName: 'dev' },
      ],
    })
    const wrapper = await openDialog(['prod', 'dev'])
    expect(wrapper.get('#bulk-kubectl-admin-only').attributes('data-state')).toBe('checked')
    kubeAccess.setPolicy.mockRejectedValueOnce(new ConnectError('moved', Code.Aborted))
    await wrapper.get('[data-testid="bulk-kubectl-apply"]').trigger('click')
    await flushPromises()
    expect(wrapper.get('[data-testid="bulk-kubectl-error"]').text()).toContain('changed by someone else')
    expect(wrapper.emitted('applied')).toBeUndefined()
  })
})

const pageStubs = { ...stubs, DialogDescription: slot, RouterLink: { template: '<a><slot /></a>' } }
const mountPage = () => mount(KubectlAccessAdminPage, { global: { stubs: pageStubs } })

function token(user: string, over: Partial<KubeToken> = {}): KubeToken {
  return {
    id: `${user}-t`, user, label: 'l', createdAt: 1, expiresAt: 0, lastUsedAt: 5, lastUsedIp: '', lastUsedUserAgent: '', leaseExpiresAt: 0,
    groupsFromObject: false, kubectlDisabled: false, ...over,
  }
}

/** Selects a row, clicks a bulk action and confirms it in the dialog. */
async function bulk(wrapper: ReturnType<typeof mount>, user: string, action: string): Promise<void> {
  await wrapper.get(`[aria-label="Select ${user}"]`).trigger('click')
  await wrapper.get(`[data-testid="kubectl-bulk-${action}"]`).trigger('click')
  await flushPromises()
  expect(wrapper.get('[data-testid="kubectl-confirm-users"]').text()).toContain(user)
  await wrapper.get('[data-testid="kubectl-confirm-run"]').trigger('click')
  await flushPromises()
}

describe('kubectlUserRows', () => {
  it('groups tokens by user, adds users with an entry only, and resolves the renewal', () => {
    const rows = kubectlUserRows(
      [token('Dev@x', { leaseExpiresAt: 10, lastUsedAt: 3 }), token('dev@x', { id: 'b', lastUsedAt: 7 }), token('ops@x')],
      policy({ leaseRenewalDefault: 'kubectl-use', leaseRenewalUsers: { 'ops@x': 'sign-in', 'new@x': 'kubectl-use' } }),
    )
    expect(rows.map(row => [row.key, row.tokens.length, row.renewal, row.ownRenewal])).toEqual([
      ['dev@x', 2, 'kubectl-use', null],
      ['new@x', 0, 'kubectl-use', 'kubectl-use'],
      ['ops@x', 1, 'sign-in', 'sign-in'],
    ])
    expect(rows[0]).toMatchObject({ lastUsedAt: 7, leaseExpiresAt: 10 })
  })
})

describe('KubectlAccessAdminPage', () => {
  // The defaults are shown, not edited, and saved back as read.
  it('shows the defaults read-only and saves the expiries and prefix with them unchanged', async () => {
    const wrapper = mountPage()
    await flushPromises()
    expect(wrapper.get('[data-testid="kubectl-admin-defaults"]').text()).toMatch(/^Admins only\./)
    expect(wrapper.find('#kubectl-agent-all-authenticated').exists()).toBe(false)
    await wrapper.get('[data-testid="kubectl-lease-hours"]').setValue('8')
    await wrapper.get('[data-testid="kubectl-prefix"]').setValue('hub-')
    await wrapper.get('[data-testid="kubectl-admin-save"]').trigger('click')
    await flushPromises()
    const [written, expected] = kubeAccess.setPolicy.mock.calls[0]
    expect(expected).toBe('1')
    expect(written).toMatchObject({
      directDefault: { mode: 'admin-only', groups: [] }, agentDefault: { mode: 'admin-only', groups: [] },
      leaseHours: 8, contextPrefix: 'hub-',
    })
  })

  // Actions on the selected users, each confirmed in a dialog
  // that names them.
  it('resets, extends and revokes the selected users after the confirmation', async () => {
    kubeAccess.listTokens.mockResolvedValue([token('dev@x')])
    kubeAccess.resetLeases.mockResolvedValue(undefined)
    kubeAccess.extendLease.mockResolvedValue(1)
    kubeAccess.revokeUserTokens.mockResolvedValue(1)
    const wrapper = mountPage()
    await flushPromises()
    await bulk(wrapper, 'dev@x', 'reset')
    expect(kubeAccess.resetLeases).toHaveBeenCalledWith({ user: 'dev@x' })
    await bulk(wrapper, 'dev@x', 'extend')
    expect(kubeAccess.extendLease).toHaveBeenCalledWith('dev@x')
    await bulk(wrapper, 'dev@x', 'revoke')
    expect(kubeAccess.revokeUserTokens).toHaveBeenCalledWith('dev@x')
    // Every action read the list again to show the new state.
    expect(kubeAccess.listTokens).toHaveBeenCalledTimes(4)
  })

  it('does nothing until the dialog is confirmed', async () => {
    kubeAccess.listTokens.mockResolvedValue([token('dev@x')])
    const wrapper = mountPage()
    await flushPromises()
    await wrapper.get('[aria-label="Select dev@x"]').trigger('click')
    await wrapper.get('[data-testid="kubectl-bulk-revoke"]').trigger('click')
    await flushPromises()
    expect(wrapper.get('[data-testid="kubectl-confirm"]').text()).toContain('Revoke tokens')
    expect(kubeAccess.revokeUserTokens).not.toHaveBeenCalled()
  })

  // Each user's lease end and lease renewal.
  it('shows each user\'s lease end and renewal, the default marked', async () => {
    const end = Date.UTC(2026, 10, 28, 10, 0, 0)
    kubeAccess.getPolicy.mockResolvedValue(view('1', { leaseRenewalUsers: { 'dev@x': 'kubectl-use' } }))
    kubeAccess.listTokens.mockResolvedValue([token('dev@x', { leaseExpiresAt: end }), token('ops@x')])
    const wrapper = mountPage()
    await flushPromises()
    expect(wrapper.get('[data-testid="kubectl-lease-dev@x"]').text()).toBe(shortDateTimeText(end))
    expect(wrapper.get('[data-testid="kubectl-lease-ops@x"]').text()).toBe('Renewal needed')
    expect(wrapper.get('[data-testid="kubectl-renewal-dev@x"]').text()).toBe('On kubectl use')
    expect(wrapper.get('[data-testid="kubectl-renewal-ops@x"]').text()).toBe('Sign in (default)')
  })

  // What a UserGroups object applied.
  it('marks users whose groups come from an object and those it turned off', async () => {
    kubeAccess.listTokens.mockResolvedValue([
      token('dev@x', { groupsFromObject: true }),
      token('gone@x', { groupsFromObject: true, kubectlDisabled: true }),
      token('ops@x'),
    ])
    const wrapper = mountPage()
    await flushPromises()
    expect(wrapper.get('[data-testid="kubectl-object-dev@x"]').text()).toBe('Groups from object')
    expect(wrapper.get('[data-testid="kubectl-object-gone@x"]').text()).toContain('kubectl off')
    expect(wrapper.find('[data-testid="kubectl-object-ops@x"]').exists()).toBe(false)
    expect(wrapper.get('[data-testid="kubectl-lease-gone@x"]').text()).toBe('kubectl off')
    expect(kubectlUserRows([token('gone@x', { kubectlDisabled: true })], null)[0]).toMatchObject({ disabled: true, groupsFromObject: false })
  })

  it('saves the renewal by default with the rest of the settings', async () => {
    const wrapper = mountPage()
    await flushPromises()
    expect(wrapper.get('[data-testid="kubectl-renewal-default-sign-in"]').attributes('aria-checked')).toBe('true')
    await wrapper.get('[data-testid="kubectl-renewal-default-kubectl-use"]').trigger('click')
    await wrapper.get('[data-testid="kubectl-admin-save"]').trigger('click')
    await flushPromises()
    expect(kubeAccess.setPolicy.mock.calls[0][0]).toMatchObject({ leaseRenewalDefault: 'kubectl-use', leaseHours: 24 })
  })

  it('adds a user without tokens by name', async () => {
    const wrapper = mountPage()
    await flushPromises()
    await wrapper.get('[data-testid="kubectl-add-user-save"]').trigger('click')
    expect(wrapper.get('[data-testid="kubectl-add-user-error"]').text()).toContain('Enter the user')
    await wrapper.get('[data-testid="kubectl-add-user-name"]').setValue(' New@X ')
    await wrapper.get('[data-testid="kubectl-add-user-save"]').trigger('click')
    await flushPromises()
    const [written, expected] = kubeAccess.setPolicy.mock.calls[0]
    expect(expected).toBe('1')
    expect(written.leaseRenewalUsers).toEqual({ 'new@x': 'kubectl-use' })
  })

  it('refuses an emptied expiry instead of turning it off', async () => {
    const wrapper = mountPage()
    await flushPromises()
    await wrapper.get('[data-testid="kubectl-idle-days"]').setValue('')
    await wrapper.get('[data-testid="kubectl-admin-save"]').trigger('click')
    await flushPromises()
    expect(kubeAccess.setPolicy).not.toHaveBeenCalled()
    expect(wrapper.get('[data-testid="kubectl-admin-error"]').text()).toContain('whole number')
  })

  it('keeps unsaved edits when a user action reloads the policy', async () => {
    kubeAccess.listTokens.mockResolvedValue([token('dev@x')])
    kubeAccess.resetLeases.mockResolvedValue(undefined)
    const wrapper = mountPage()
    await flushPromises()
    await wrapper.get('[data-testid="kubectl-prefix"]').setValue('hub-')
    await bulk(wrapper, 'dev@x', 'reset')
    expect(kubeAccess.getPolicy).toHaveBeenCalledTimes(2)
    expect(valueOf(wrapper, 'kubectl-prefix')).toBe('hub-')
  })

  const valueOf = (wrapper: ReturnType<typeof mountPage>, field: string) =>
    (wrapper.get(`[data-testid="${field}"]`).element as HTMLInputElement).value
  const refresh = async (wrapper: ReturnType<typeof mountPage>) => {
    await button(wrapper, 'Refresh').trigger('click')
    await flushPromises()
  }

  // Save writes every field: with the old values beside its own edit it would take
  // the other admin's change back, and both would see "Saved".
  it('saves an edit with what another admin has changed meanwhile, not over it', async () => {
    const wrapper = mountPage()
    await flushPromises()
    await wrapper.get('[data-testid="kubectl-prefix"]').setValue('hub-')
    kubeAccess.getPolicy.mockResolvedValue(view('5', { leaseHours: 2, leaseRenewalDefault: 'kubectl-use' }))
    await refresh(wrapper)
    expect(valueOf(wrapper, 'kubectl-prefix')).toBe('hub-')
    expect(valueOf(wrapper, 'kubectl-lease-hours')).toBe('2')

    await wrapper.get('[data-testid="kubectl-admin-save"]').trigger('click')
    await flushPromises()
    expect(kubeAccess.setPolicy).toHaveBeenCalledExactlyOnceWith(
      expect.objectContaining({ contextPrefix: 'hub-', leaseHours: 2, leaseRenewalDefault: 'kubectl-use' }), '5')
  })

  it('shows the other admin\'s value of a field edited here too, and says so', async () => {
    const wrapper = mountPage()
    await flushPromises()
    await wrapper.get('[data-testid="kubectl-lease-hours"]').setValue('48')
    await wrapper.get('[data-testid="kubectl-prefix"]').setValue('hub-')
    kubeAccess.getPolicy.mockResolvedValue(view('5', { leaseHours: 2 }))
    await refresh(wrapper)
    expect(valueOf(wrapper, 'kubectl-lease-hours')).toBe('2')
    expect(valueOf(wrapper, 'kubectl-prefix')).toBe('hub-')
    expect(wrapper.get('[data-testid="kubectl-admin-error"]').text()).toContain('changed by someone else')
  })

  it('after a conflict the same edit can be saved again, over what is stored now', async () => {
    const wrapper = mountPage()
    await flushPromises()
    await wrapper.get('[data-testid="kubectl-prefix"]').setValue('hub-')
    kubeAccess.setPolicy.mockRejectedValueOnce(new ConnectError('moved', Code.Aborted))
    kubeAccess.getPolicy.mockResolvedValue(view('5', { leaseHours: 2 }))
    const save = wrapper.get('[data-testid="kubectl-admin-save"]')
    await save.trigger('click')
    await flushPromises()
    expect(wrapper.get('[data-testid="kubectl-admin-error"]').text()).toContain('changed by someone else')

    await save.trigger('click')
    await flushPromises()
    expect(kubeAccess.setPolicy).toHaveBeenLastCalledWith(expect.objectContaining({ contextPrefix: 'hub-', leaseHours: 2 }), '5')
    expect(wrapper.find('[data-testid="kubectl-admin-error"]').exists()).toBe(false)
  })

  it('warns when the stored rules cannot be read, and saves the defaults shown without an edit', async () => {
    kubeAccess.getPolicy.mockResolvedValue({ ...view('3'), unreadable: true })
    const wrapper = mountPage()
    await flushPromises()
    expect(wrapper.get('[data-testid="kubectl-admin-unreadable"]').text()).toContain('kubectl reaches no cluster through this hub')
    await wrapper.get('[data-testid="kubectl-admin-save"]').trigger('click')
    await flushPromises()
    expect(kubeAccess.setPolicy).toHaveBeenCalledExactlyOnceWith(policy(), '3')
  })

  it('explains when kubectl access is off', async () => {
    kubeAccess.getPolicy.mockRejectedValue(new ConnectError('kubectl access is not enabled', Code.FailedPrecondition))
    const wrapper = mountPage()
    await flushPromises()
    expect(wrapper.get('[data-testid="kubectl-admin-absent"]').text()).toContain('scout.kubeAccess.enabled')
  })
})
