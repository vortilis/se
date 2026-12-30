/**
 * adminAreaPage.test.ts — the Admins area shell: which tabs it
 * offers, the cold-link decisions it takes once the session is known (stay on
 * Cluster agents, move to Cluster visibility, send a non-admin home), that
 * tabs switch with replace, so Back leaves the area, and that License stays out
 * where licensing is kept out of the UI.
 */
import { describe, it, expect, beforeEach, vi } from 'vitest'
import { mount, flushPromises } from '@vue/test-utils'
import { createRouter, createMemoryHistory, type Router } from 'vue-router'

const onboarding = vi.hoisted(() => {
  // eslint-disable-next-line @typescript-eslint/no-require-imports
  const vue = require('vue')
  return { offered: vue.ref(false), visibilityOffered: vue.ref(false), resolving: vue.ref(true) }
})

const license = vi.hoisted(() => {
  // eslint-disable-next-line @typescript-eslint/no-require-imports
  const vue = require('vue')
  return vue.reactive({ state: 'unknown', uiHidden: false })
})

vi.mock('@/enterprise/composables/useAgentOnboarding', () => ({ useAgentOnboarding: () => onboarding }))
vi.mock('@/enterprise/stores/licenseStore', () => ({ useLicenseStore: () => license }))

import AdminAreaPage from '../AdminAreaPage.vue'

const stub = (name: string) => ({ template: `<div data-testid="tab-${name}" />` })

function makeRouter(): Router {
  return createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/', name: 'home', component: stub('home') },
      { path: '/somewhere', component: stub('somewhere') },
      {
        path: '/admin',
        component: AdminAreaPage,
        children: [
          { path: 'agents', name: 'admin-agents', component: stub('agents') },
          { path: 'visibility', name: 'admin-visibility', component: stub('visibility') },
          { path: 'variables', name: 'admin-variables', component: stub('variables') },
          { path: 'license', name: 'admin-license', component: stub('license') },
        ],
      },
    ],
  })
}

async function open(path: string) {
  const router = makeRouter()
  await router.push('/somewhere')
  await router.push(path)
  await router.isReady()
  const wrapper = mount({ template: '<router-view />' }, { global: { plugins: [router] } })
  await flushPromises()
  return { router, wrapper }
}

describe('AdminAreaPage', () => {
  beforeEach(() => {
    onboarding.offered.value = false
    onboarding.visibilityOffered.value = false
    onboarding.resolving.value = true
    license.state = 'active'
    license.uiHidden = false
  })

  it('offers Cluster agents only with agent enrollment on', async () => {
    onboarding.resolving.value = false
    onboarding.visibilityOffered.value = true
    const without = await open('/admin/visibility')
    expect(without.wrapper.find('[data-testid="admin-tab-admin-agents"]').exists()).toBe(false)
    expect(without.wrapper.find('[data-testid="admin-tab-admin-variables"]').exists()).toBe(true)

    onboarding.offered.value = true
    const withAgents = await open('/admin/visibility')
    expect(withAgents.wrapper.find('[data-testid="admin-tab-admin-agents"]').exists()).toBe(true)
  })

  it('a cold /admin/agents stays on agents once enrollment turns out on', async () => {
    const { router } = await open('/admin/agents')
    expect(router.currentRoute.value.name).toBe('admin-agents')

    onboarding.visibilityOffered.value = true
    onboarding.offered.value = true
    onboarding.resolving.value = false
    await flushPromises()
    expect(router.currentRoute.value.name).toBe('admin-agents')
  })

  it('a cold /admin/agents moves to Cluster visibility when agents are off, keeping the query', async () => {
    const { router } = await open('/admin/agents?x=1')
    onboarding.visibilityOffered.value = true
    onboarding.resolving.value = false
    await flushPromises()
    expect(router.currentRoute.value.fullPath).toBe('/admin/visibility?x=1')
  })

  it('a cold link of a non-admin waits, then goes home', async () => {
    const { router } = await open('/admin/variables')
    expect(router.currentRoute.value.name).toBe('admin-variables')
    onboarding.resolving.value = false
    await flushPromises()
    expect(router.currentRoute.value.path).toBe('/')
  })

  it('a failed session poll later does not throw an admin out of the area', async () => {
    onboarding.resolving.value = false
    onboarding.visibilityOffered.value = true
    onboarding.offered.value = true
    const { router } = await open('/admin/agents')
    // sessionStore marks the session non-admin when the hub refuses GetSession.
    onboarding.visibilityOffered.value = false
    onboarding.offered.value = false
    await flushPromises()
    expect(router.currentRoute.value.name).toBe('admin-agents')
  })

  it('switches tabs with replace: Back leaves the area', async () => {
    onboarding.resolving.value = false
    onboarding.visibilityOffered.value = true
    const { router, wrapper } = await open('/admin/visibility')
    await wrapper.find('[data-testid="admin-tab-admin-variables"]').trigger('mousedown', { button: 0 })
    await flushPromises()
    expect(router.currentRoute.value.name).toBe('admin-variables')

    router.back()
    await flushPromises()
    expect(router.currentRoute.value.path).toBe('/somewhere')
  })

  describe('License tab and licensing kept out of the UI', () => {
    beforeEach(() => {
      onboarding.resolving.value = false
      onboarding.visibilityOffered.value = true
    })

    it('shows License once the license state is known', async () => {
      const { wrapper } = await open('/admin/visibility')
      expect(wrapper.find('[data-testid="admin-tab-admin-license"]').exists()).toBe(true)
    })

    it('hides License while the license state is unknown, then shows it', async () => {
      license.state = 'unknown'
      const { wrapper } = await open('/admin/visibility')
      expect(wrapper.find('[data-testid="admin-tab-admin-license"]').exists()).toBe(false)
      license.state = 'active'
      await flushPromises()
      expect(wrapper.find('[data-testid="admin-tab-admin-license"]').exists()).toBe(true)
    })

    it('hides License from everyone where licensing is kept out of the UI', async () => {
      license.uiHidden = true
      const { wrapper } = await open('/admin/visibility')
      expect(wrapper.find('[data-testid="admin-tab-admin-license"]').exists()).toBe(false)
      expect(wrapper.find('[data-testid="admin-tab-admin-variables"]').exists()).toBe(true)
    })

    it('a cold link to License never renders it and moves to Cluster visibility', async () => {
      // The real order: before the payload the state is unknown and the
      // flag reads false (both come from it); then both arrive in one tick.
      license.state = 'unknown'
      license.uiHidden = false
      const { router, wrapper } = await open('/admin/license')
      expect(wrapper.find('[data-testid="tab-license"]').exists()).toBe(false)
      license.state = 'free'
      license.uiHidden = true
      await flushPromises()
      expect(router.currentRoute.value.path).toBe('/admin/visibility')
      expect(wrapper.find('[data-testid="tab-license"]').exists()).toBe(false)
    })

    it('a link to License opens it where licensing is shown', async () => {
      const { router, wrapper } = await open('/admin/license')
      expect(router.currentRoute.value.name).toBe('admin-license')
      expect(wrapper.find('[data-testid="tab-license"]').exists()).toBe(true)
    })
  })
})
