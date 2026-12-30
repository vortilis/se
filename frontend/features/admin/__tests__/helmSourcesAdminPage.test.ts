/**
 * helmSourcesAdminPage.test.ts — the Chart sources tab: Scout is asked only
 * for an admin, the values' sources are read-only and the hub's own are
 * editable, a save sends the source with whether its password changes and
 * shows the list it answers with, a remove asks for a second click, internal
 * addresses are offered only where the values allow them, a shadowed source
 * is marked, an unreadable stored list locks the editing, the Artifact Hub
 * switch is sent and locked while the values turn it on, and a refusal reads
 * as plain text.
 */
import { describe, it, expect, beforeEach, vi } from 'vitest'
import { mount, flushPromises } from '@vue/test-utils'
import { Code, ConnectError } from '@connectrpc/connect'
import type { HubHelmSources } from '@/enterprise/services/adapters/types-helm-sources'

const state = vi.hoisted(() => {
  // eslint-disable-next-line @typescript-eslint/no-require-imports
  const vue = require('vue')
  return {
    onboarding: { visibilityOffered: vue.ref(true), resolving: vue.ref(false), offered: vue.ref(false) },
    list: vi.fn(),
    save: vi.fn(),
    check: vi.fn(),
    remove: vi.fn(),
    setArtifactHub: vi.fn(),
  }
})

vi.mock('@/enterprise/composables/useAgentOnboarding', () => ({ useAgentOnboarding: () => state.onboarding }))
vi.mock('@/services/scoutClient', () => ({
  useScoutClient: () => ({
    helmSources: { list: state.list, save: state.save, check: state.check, remove: state.remove, setArtifactHub: state.setArtifactHub },
  }),
}))

import HelmSourcesAdminPage from '../HelmSourcesAdminPage.vue'

const source = { allowInternal: false, username: '', hasPassword: false, credentialsSecret: '', shadowed: false }
const answer: HubHelmSources = {
  configured: [{ ...source, name: 'jetstack', kind: 'http', url: 'https://charts.jetstack.io', credentialsSecret: 'jetstack-creds' }],
  added: [{ ...source, name: 'private', kind: 'http', url: 'http://charts.svc', allowInternal: true, username: 'ci', hasPassword: true }],
  unreadable: '',
  loading: false,
  allowInternalPermitted: true,
  artifactHub: false,
  artifactHubByValues: false,
}

async function mountPage() {
  const wrapper = mount(HelmSourcesAdminPage, { attachTo: document.body })
  await flushPromises()
  return wrapper
}

describe('HelmSourcesAdminPage', () => {
  beforeEach(() => {
    state.onboarding.visibilityOffered.value = true
    state.onboarding.resolving.value = false
    state.list.mockReset().mockResolvedValue(answer)
    state.save.mockReset().mockResolvedValue({ sources: answer, checkError: '' })
    state.check.mockReset().mockResolvedValue({ error: '', charts: -1 })
    state.remove.mockReset().mockResolvedValue({ ...answer, added: [] })
  })

  it('asks Scout only for an admin', async () => {
    state.onboarding.visibilityOffered.value = false
    state.onboarding.resolving.value = true
    const wrapper = await mountPage()
    expect(state.list).not.toHaveBeenCalled()
    state.onboarding.visibilityOffered.value = true
    await flushPromises()
    expect(state.list).toHaveBeenCalledTimes(1)
    wrapper.unmount()
  })

  it('lists the values read-only and the hub\'s own with their controls', async () => {
    const wrapper = await mountPage()
    const configured = wrapper.find('[data-testid="hub-helm-sources-configured"]').text()
    expect(configured).toContain('jetstack')
    expect(configured).toContain('credentials from Secret jetstack-creds')
    expect(wrapper.find('[data-testid="hub-helm-source-remove-jetstack"]').exists()).toBe(false)
    const added = wrapper.find('[data-testid="hub-helm-sources-added"]').text()
    expect(added).toContain('private')
    expect(added).toContain('internal addresses allowed')
    expect(wrapper.find('[data-testid="hub-helm-source-remove-private"]').exists()).toBe(true)
    wrapper.unmount()
  })

  it('adds a source and sends whether its password changes', async () => {
    const wrapper = await mountPage()
    await wrapper.find('[data-testid="hub-helm-source-add"]').trigger('click')
    await wrapper.find('[data-testid="hub-helm-source-name"]').setValue('registry')
    await wrapper.find('[data-testid="hub-helm-source-url"]').setValue('https://charts.example.com')
    await wrapper.find('[data-testid="hub-helm-source-password"]').setValue('token')
    await wrapper.find('[data-testid="hub-helm-source-save"]').trigger('click')
    await flushPromises()
    expect(state.save).toHaveBeenCalledWith({
      previousName: '', name: 'registry', kind: 'http', url: 'https://charts.example.com', allowInternal: false,
      username: '', password: 'token', setPassword: true, skipCheck: false,
    })
    // The answer carries the list: no read that could reach a lagging replica.
    expect(state.list).toHaveBeenCalledTimes(1)
    expect(wrapper.find('[data-testid="hub-helm-source-form"]').exists()).toBe(false)
    wrapper.unmount()
  })

  it('offers internal addresses only where the hub\'s values allow it, and marks a shadowed source', async () => {
    state.list.mockResolvedValue({
      ...answer, allowInternalPermitted: false,
      added: [...answer.added, { ...source, name: 'jetstack', kind: 'http', url: 'https://mirror.example.com', shadowed: true }],
    })
    const wrapper = await mountPage()
    expect(wrapper.find('[data-testid="hub-helm-sources-added"]').text()).toContain('not allowed by the hub\'s values')
    expect(wrapper.find('[data-testid="hub-helm-source-shadowed-jetstack"]').text()).toContain('Not used')
    await wrapper.find('[data-testid="hub-helm-source-add"]').trigger('click')
    expect(wrapper.find('[data-testid="hub-helm-source-internal"]').exists()).toBe(false)
    expect(wrapper.find('[data-testid="hub-helm-source-internal-off"]').text()).toContain('scout.helmSourcesAdmin.allowInternal')
    wrapper.unmount()
  })

  it('tries the source: Test says what it found, a failed save offers "Save anyway"', async () => {
    const wrapper = await mountPage()
    await wrapper.find('[data-testid="hub-helm-source-add"]').trigger('click')
    await wrapper.find('[data-testid="hub-helm-source-name"]').setValue('registry')
    await wrapper.find('[data-testid="hub-helm-source-url"]').setValue('oci://registry.example.com/charts')
    await wrapper.find('[data-testid="hub-helm-source-test"]').trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-testid="hub-helm-source-check"]').text()).toContain('The registry answered')

    state.save.mockResolvedValueOnce({ sources: answer, checkError: 'refused the credentials (401)' })
    await wrapper.find('[data-testid="hub-helm-source-save"]').trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-testid="hub-helm-source-check"]').text()).toContain('refused the credentials (401)')
    expect(wrapper.find('[data-testid="hub-helm-source-form"]').exists()).toBe(true)
    await wrapper.find('[data-testid="hub-helm-source-save-anyway"]').trigger('click')
    await flushPromises()
    expect(state.save).toHaveBeenLastCalledWith(expect.objectContaining({ name: 'registry', skipCheck: true }))
    expect(wrapper.find('[data-testid="hub-helm-source-form"]').exists()).toBe(false)
    wrapper.unmount()
  })

  it('drops a check that answers after the form changed, and says what anonymous registry access means', async () => {
    let answer: (v: unknown) => void = () => {}
    state.check.mockReturnValueOnce(new Promise(resolve => { answer = resolve }))
    const wrapper = await mountPage()
    await wrapper.find('[data-testid="hub-helm-source-add"]').trigger('click')
    await wrapper.find('[data-testid="hub-helm-source-name"]').setValue('registry')
    await wrapper.find('[data-testid="hub-helm-source-url"]').setValue('oci://slow.example.com/charts')
    await wrapper.find('[data-testid="hub-helm-source-test"]').trigger('click')
    await wrapper.find('[data-testid="hub-helm-source-url"]').setValue('oci://registry.example.com/charts')
    answer({ error: 'did not answer in time', charts: 0 })
    await flushPromises()
    expect(wrapper.find('[data-testid="hub-helm-source-check"]').exists()).toBe(false)
    expect(wrapper.find('[data-testid="hub-helm-source-save-anyway"]').exists()).toBe(false)

    await wrapper.find('[data-testid="hub-helm-source-test"]').trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-testid="hub-helm-source-check"]').text()).toContain('charts in its private repositories will not be found')
    wrapper.unmount()
  })

  it('shows the hub\'s refusal of a save in the form', async () => {
    state.save.mockRejectedValue(new ConnectError('the chart\'s values already have a source named "jetstack"', Code.InvalidArgument))
    const wrapper = await mountPage()
    await wrapper.find('[data-testid="hub-helm-source-add"]').trigger('click')
    await wrapper.find('[data-testid="hub-helm-source-name"]').setValue('jetstack')
    await wrapper.find('[data-testid="hub-helm-source-url"]').setValue('https://x.example.com')
    await wrapper.find('[data-testid="hub-helm-source-save"]').trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-testid="hub-helm-source-error"]').text()).toContain('already have a source named "jetstack"')
    wrapper.unmount()
  })

  it('removes on the second click', async () => {
    const wrapper = await mountPage()
    const button = wrapper.find('[data-testid="hub-helm-source-remove-private"]')
    await button.trigger('click')
    expect(state.remove).not.toHaveBeenCalled()
    await button.trigger('click')
    await flushPromises()
    expect(state.remove).toHaveBeenCalledWith('private')
    expect(wrapper.find('[data-testid="hub-helm-source-remove-private"]').exists()).toBe(false)
    wrapper.unmount()
  })

  it('takes a click long after the first one for a first one', async () => {
    const wrapper = await mountPage()
    vi.useFakeTimers()
    try {
      const button = wrapper.find('[data-testid="hub-helm-source-remove-private"]')
      await button.trigger('click')
      expect(button.text()).toBe('Remove?')
      await vi.advanceTimersByTimeAsync(4000)
      expect(button.text()).toBe('')
      await button.trigger('click')
      expect(state.remove).not.toHaveBeenCalled()
      wrapper.unmount()
    } finally {
      vi.useRealTimers()
    }
  })

  it('an unreadable stored list locks the editing', async () => {
    state.list.mockResolvedValue({ ...answer, added: [], unreadable: 'the stored chart sources list is unreadable: bad kind' })
    const wrapper = await mountPage()
    expect(wrapper.find('[data-testid="hub-helm-sources-unreadable"]').text()).toContain('bad kind')
    expect(wrapper.find('[data-testid="hub-helm-source-add"]').exists()).toBe(false)
    wrapper.unmount()
  })

  it('switches Artifact Hub, and leaves the switch locked while the values turn it on', async () => {
    state.setArtifactHub.mockResolvedValue({ ...answer, artifactHub: true })
    const wrapper = await mountPage()
    await wrapper.find('[data-testid="hub-artifact-hub-switch"]').trigger('click')
    await flushPromises()
    expect(state.setArtifactHub).toHaveBeenCalledWith(true)
    expect(wrapper.find('[data-testid="hub-artifact-hub-switch"]').attributes('data-state')).toBe('checked')
    wrapper.unmount()

    state.list.mockResolvedValue({ ...answer, artifactHubByValues: true })
    const locked = await mountPage()
    expect(locked.find('[data-testid="hub-artifact-hub-switch"]').attributes('disabled')).toBeDefined()
    expect(locked.find('[data-testid="hub-artifact-hub-by-values"]').text()).toContain('scout.artifactHub.enabled')
    locked.unmount()
  })

  it('a refusal reads as plain text', async () => {
    state.list.mockRejectedValue(new ConnectError('admin access required', Code.PermissionDenied))
    const wrapper = await mountPage()
    expect(wrapper.find('[data-testid="hub-helm-sources-error"]').text()).toBe('Only VorPilot admins can change the chart sources.')
    wrapper.unmount()
  })
})
