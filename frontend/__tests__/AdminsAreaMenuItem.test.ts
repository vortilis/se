/**
 * AdminsAreaMenuItem.test.ts — the "Admins area" entry of the user menu,
 * VorPilot Server's user menu item rendered by the core's NavUser: one entry for
 * agents, visibility and the rest, shown whenever an admin of Server
 * is known (`visibilityOffered`), agents or not, and it opens /admin. The
 * dropdown and sidebar primitives are slot-rendering stubs so the menu items
 * render inline.
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { mount, flushPromises } from '@vue/test-utils'
import { setActivePinia, createPinia } from 'pinia'
import { createRouter, createMemoryHistory } from 'vue-router'

const { onboardingOffered, visibilityOffered, slotStub, itemStub } = vi.hoisted(() => {
  // eslint-disable-next-line @typescript-eslint/no-require-imports
  const vue = require('vue')
  const slotStub = vue.defineComponent({
    setup(_: unknown, { slots }: { slots: Record<string, () => unknown> }) {
      return () => vue.h('div', slots.default ? slots.default() : [])
    },
  })
  const itemStub = vue.defineComponent({
    emits: ['click'],
    setup(_: unknown, { slots, emit }: { slots: Record<string, () => unknown>, emit: (e: string) => void }) {
      return () => vue.h('div', { 'data-menu-item': '', onClick: () => emit('click') }, slots.default ? slots.default() : [])
    },
  })
  return { onboardingOffered: vue.ref(false), visibilityOffered: vue.ref(false), slotStub, itemStub }
})

vi.mock('@/enterprise/composables/useAgentOnboarding', () => ({
  useAgentOnboarding: () => ({ offered: onboardingOffered, visibilityOffered, resolving: { value: false } }),
}))
vi.mock('@/components/ui/sidebar', () => ({
  SidebarMenu: slotStub, SidebarMenuButton: slotStub, SidebarMenuItem: slotStub,
  useSidebar: () => ({ isMobile: { value: false } }),
}))
vi.mock('@/components/ui/dropdown-menu', () => ({
  DropdownMenu: slotStub, DropdownMenuContent: slotStub, DropdownMenuGroup: slotStub,
  DropdownMenuItem: itemStub, DropdownMenuLabel: slotStub, DropdownMenuSeparator: slotStub,
  DropdownMenuTrigger: slotStub, DropdownMenuSub: slotStub, DropdownMenuSubTrigger: slotStub,
  DropdownMenuSubContent: slotStub, DropdownMenuPortal: slotStub,
}))
vi.mock('@/components/ui/avatar', () => ({ Avatar: slotStub, AvatarFallback: slotStub, AvatarImage: slotStub }))

import NavUser from '@/components/layout/NavUser.vue'
import AdminsAreaMenuItem from '../AdminsAreaMenuItem.vue'
import { installExtension, resetExtension } from '@/extensions/registry'

async function mountMenu() {
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/', component: { template: '<div />' } },
      { path: '/admin', component: { template: '<div />' } },
      { path: '/settings', component: { template: '<div />' } },
    ],
  })
  await router.push('/')
  await router.isReady()
  const wrapper = mount(NavUser, {
    props: { user: { name: 'admin', email: 'admin@example.com', avatar: '' } },
    global: { plugins: [router] },
  })
  return { wrapper, router }
}

describe('Admins area entry', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    installExtension({ userMenu: [AdminsAreaMenuItem] })
    onboardingOffered.value = false
    visibilityOffered.value = false
  })
  afterEach(() => resetExtension())

  it('is absent for a non-admin', async () => {
    const { wrapper } = await mountMenu()
    expect(wrapper.text()).not.toContain('Admins area')
  })

  it('is one entry for an admin with agents, not one per area', async () => {
    onboardingOffered.value = true
    visibilityOffered.value = true
    const { wrapper } = await mountMenu()
    const entries = wrapper.findAll('[data-menu-item]').filter(item => item.text().includes('Admins area'))
    expect(entries).toHaveLength(1)
  })

  it('opens /admin for an admin without agents', async () => {
    visibilityOffered.value = true
    const { wrapper, router } = await mountMenu()
    const entry = wrapper.findAll('[data-menu-item]').find(item => item.text().includes('Admins area'))
    expect(entry).toBeDefined()
    await entry!.trigger('click')
    await flushPromises()
    expect(router.currentRoute.value.path).toBe('/admin')
  })
})
