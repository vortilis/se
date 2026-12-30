/**
 * ConnectClusterAction.test.ts — the cluster switcher's "Connect a cluster…"
 * entry: shown only when agent onboarding is offered; it closes the
 * switcher and opens Admins area → Cluster agents. (The switcher's rendering of
 * extension actions is tested in the core.)
 */
import { describe, it, expect, vi, beforeEach } from 'vitest'
import { mount, flushPromises } from '@vue/test-utils'
import { ref } from 'vue'
import { createRouter, createMemoryHistory } from 'vue-router'

const offered = ref(false)
vi.mock('@/enterprise/composables/useAgentOnboarding', () => ({
  useAgentOnboarding: () => ({ offered, visibilityOffered: offered, resolving: { value: false } }),
}))

import ConnectClusterAction from '../ConnectClusterAction.vue'

async function mountAction() {
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/', component: { template: '<div />' } },
      { path: '/admin/agents', component: { template: '<div />' } },
    ],
  })
  await router.push('/')
  await router.isReady()
  const close = vi.fn()
  const wrapper = mount(ConnectClusterAction, { props: { close }, global: { plugins: [router] } })
  return { wrapper, router, close }
}

describe('ConnectClusterAction', () => {
  beforeEach(() => { offered.value = false })

  it('is absent unless onboarding is offered', async () => {
    const { wrapper } = await mountAction()
    expect(wrapper.find('[data-testid="cluster-switcher-connect"]').exists()).toBe(false)
  })

  it('closes the switcher and opens Admins area → Cluster agents', async () => {
    offered.value = true
    const { wrapper, router, close } = await mountAction()
    const entry = wrapper.get('[data-testid="cluster-switcher-connect"]')
    expect(entry.text()).toContain('Connect a cluster')
    await entry.trigger('click')
    await flushPromises()
    expect(close).toHaveBeenCalledOnce()
    expect(router.currentRoute.value.path).toBe('/admin/agents')
  })
})
