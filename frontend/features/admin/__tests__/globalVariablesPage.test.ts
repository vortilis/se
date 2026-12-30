/**
 * globalVariablesPage.test.ts — the Global variables tab: Scout is
 * asked only for an admin, the important settings come first and the rest sit
 * in collapsed groups, each card says where its value comes from and how the
 * hub chart sets it, and a refusal reads as plain text.
 */
import { describe, it, expect, beforeEach, vi } from 'vitest'
import { mount, flushPromises } from '@vue/test-utils'
import { Code, ConnectError } from '@connectrpc/connect'
import type { GlobalVariable, GlobalVariables } from '@/enterprise/services/adapters/types-admin'

const state = vi.hoisted(() => {
  // eslint-disable-next-line @typescript-eslint/no-require-imports
  const vue = require('vue')
  return {
    onboarding: { visibilityOffered: vue.ref(true), resolving: vue.ref(false), offered: vue.ref(false) },
    list: vi.fn(),
  }
})

vi.mock('@/enterprise/composables/useAgentOnboarding', () => ({ useAgentOnboarding: () => state.onboarding }))
vi.mock('@/services/scoutClient', () => ({
  useScoutClient: () => ({ admin: { listGlobalVariables: state.list } }),
}))

import GlobalVariablesPage from '../GlobalVariablesPage.vue'
import { chartSetting, groupVariables } from '../useGlobalVariables'

function variable(over: Partial<GlobalVariable>): GlobalVariable {
  return {
    name: 'SCOUT_X', group: 'Lists and updates', description: 'What it does.', kind: 'int', important: false,
    allowedValues: [], value: '1', defaultValue: '1', inEnvironment: false, adjusted: false, ...over,
  }
}

const answer: GlobalVariables = {
  replica: 'scout-0',
  variables: [
    variable({ name: 'SCOUT_ACCESS_SCOPE_MAX_NAMESPACES', group: 'Access scope', important: true, value: '60', defaultValue: '50', inEnvironment: true }),
    variable({ name: 'SCOUT_SESSION_TTL', group: 'Access and sign-in', kind: 'duration', value: '30m0s', defaultValue: '5m0s', inEnvironment: true, adjusted: true }),
    variable({ name: 'SCOUT_VIEWER_GROUPS', group: 'Access and sign-in', kind: 'group-list', value: '', defaultValue: 'viewers', inEnvironment: true }),
    variable({ name: 'SCOUT_INFORMER_TTL', group: 'Memory and caches', kind: 'duration', value: '5m0s', defaultValue: '5m0s' }),
  ],
}

async function mountPage() {
  const wrapper = mount(GlobalVariablesPage, { attachTo: document.body })
  await flushPromises()
  return wrapper
}

describe('GlobalVariablesPage', () => {
  beforeEach(() => {
    state.onboarding.visibilityOffered.value = true
    state.onboarding.resolving.value = false
    state.list.mockReset()
    state.list.mockResolvedValue(answer)
  })

  it('asks Scout only for an admin, and waits while the session loads', async () => {
    state.onboarding.visibilityOffered.value = false
    state.onboarding.resolving.value = true
    const wrapper = await mountPage()
    expect(state.list).not.toHaveBeenCalled()
    expect(wrapper.text()).toContain('Loading')

    state.onboarding.visibilityOffered.value = true
    state.onboarding.resolving.value = false
    await flushPromises()
    expect(state.list).toHaveBeenCalledTimes(1)
  })

  it('shows the important settings first and the rest in collapsed groups', async () => {
    const wrapper = await mountPage()
    const important = wrapper.find('[data-testid="global-variables-important"]')
    expect(important.text()).toContain('Important variables')
    expect(important.text()).toContain('SCOUT_ACCESS_SCOPE_MAX_NAMESPACES')
    expect(important.text()).not.toContain('SCOUT_INFORMER_TTL')
    expect(wrapper.find('[data-testid="global-variables-group-Memory and caches"]').exists()).toBe(true)
    // Collapsed: a group's cards are not rendered until it is opened.
    expect(wrapper.find('[data-testid="global-variable-SCOUT_INFORMER_TTL"]').exists()).toBe(false)
    expect(wrapper.find('[data-testid="global-variables-replica"]').text()).toContain('scout-0')
    wrapper.unmount()
  })

  it('says where a value comes from and how to change it', async () => {
    const wrapper = await mountPage()
    const card = wrapper.find('[data-testid="global-variable-SCOUT_ACCESS_SCOPE_MAX_NAMESPACES"]')
    expect(card.find('[data-testid="global-variable-source"]').text()).toBe('Set in the environment')
    expect(card.find('[data-testid="global-variable-how"]').text()).toContain('scout.accessScope.maxNamespaces')
    // Rendered only under a condition: no chart default.
    expect(card.find('[data-testid="global-variable-chart-default"]').exists()).toBe(false)
    wrapper.unmount()
  })

  it('a refusal reads as plain text', async () => {
    state.list.mockRejectedValue(new ConnectError('admin access required', Code.PermissionDenied))
    const wrapper = await mountPage()
    expect(wrapper.find('[data-testid="global-variables-error"]').text()).toBe('Only VorPilot admins can see the hub settings.')
    wrapper.unmount()
  })
})

describe('GlobalVariableCard details', () => {
  it('marks an adjusted value, an empty one, a chart default and a variable the chart does not set', async () => {
    const { default: GlobalVariableCard } = await import('../GlobalVariableCard.vue')
    const adjusted = mount(GlobalVariableCard, {
      props: { row: { ...answer.variables[1]!, chart: chartSetting('SCOUT_SESSION_TTL') } },
    })
    expect(adjusted.find('[data-testid="global-variable-source"]').text()).toBe('Adjusted')
    expect(adjusted.text()).toContain('out of range or could not be read')
    expect(adjusted.find('[data-testid="global-variable-chart-default"]').text()).toBe('15m')

    const empty = mount(GlobalVariableCard, {
      props: { row: { ...answer.variables[2]!, chart: chartSetting('SCOUT_VIEWER_GROUPS') } },
    })
    expect(empty.find('[data-testid="global-variable-value"]').text()).toBe('(empty)')

    const unset = mount(GlobalVariableCard, {
      props: { row: { ...answer.variables[3]!, chart: chartSetting('SCOUT_INFORMER_TTL') } },
    })
    expect(unset.find('[data-testid="global-variable-source"]').text()).toBe('Default')
    expect(unset.find('[data-testid="global-variable-how"]').text()).toBe('Not settable through the hub chart')
  })

  it('a conditional chart key names its condition', async () => {
    const { default: GlobalVariableCard } = await import('../GlobalVariableCard.vue')
    const card = mount(GlobalVariableCard, {
      props: { row: { ...variable({ name: 'SCOUT_METRICS_PORT', value: '0' }), chart: chartSetting('SCOUT_METRICS_PORT') } },
    })
    const how = card.find('[data-testid="global-variable-how"]').text()
    expect(how).toContain('applies with scout.metrics.enabled: true')
    // The template's line break between the key and the condition is condensed away.
    expect(how).toMatch(/\S \(applies with/)
  })

  it('a variable the chart map does not know is not settable through the chart', () => {
    expect(chartSetting('SCOUT_NOT_IN_THE_MAP')).toEqual({ keys: [], chartDefault: null, conditional: false })
  })

  it('groups keep Scout order', () => {
    const rows = answer.variables.map(v => ({ ...v, chart: chartSetting(v.name) }))
    expect(groupVariables(rows).map(g => g.name)).toEqual(['Access scope', 'Access and sign-in', 'Memory and caches'])
  })
})
