/**
 * adminRoute.test.ts — the Admins area routes: /admin opens the
 * Cluster visibility tab, the old /agents and /visibility links land on their
 * tabs with the query kept, and a known non-admin is sent home before any tab
 * loads. The pages are stubs: only the route table and its guard are tested.
 * The routes are VorPilot Server's (routes.ts), added under the
 * app layout route the way main.ts adds them.
 */
import { describe, test, expect, vi, beforeEach } from 'vitest'

const session = vi.hoisted(() => ({ isAdmin: true as boolean | null }))

vi.mock('@/enterprise/stores/sessionStore', () => ({ useSessionStore: () => session }))
vi.mock('@/stores/contextStore', () => ({
  useContextStore: () => ({ setCluster: vi.fn(), setNamespace: vi.fn() }),
}))
vi.mock('@/stores/recentViewsStore', () => ({
  useRecentViewsStore: () => ({ addView: vi.fn(), updateViewPath: vi.fn() }),
}))
vi.mock('@/stores/filterStore', () => ({
  useFilterStore: () => ({ consumeCarryDisabled: () => false, text: '', setText: vi.fn(), setActive: vi.fn() }),
}))
vi.mock('@/stores/labelFilterStore', () => ({ useLabelFilterStore: () => ({ setFromSelector: vi.fn() }) }))
vi.mock('@/stores/fieldFilterStore', () => ({ useFieldFilterStore: () => ({ setFromSelector: vi.fn() }) }))
vi.mock('@/config/resourceViewConfig', () => ({ getViewConfig: () => ({ label: 'Test', icon: 'Box' }) }))
vi.mock('@/lib/filterParser', () => ({ stripColumnTerms: (s: string) => s }))
vi.mock('@/lib/parseViewFilters', () => ({ buildEffectivePath: (p: string) => p }))
vi.mock('@/composables/usePlatform', () => ({
  consumeSavedRoute: () => null,
  isDesktopMode: () => false,
  isMac: () => false,
}))
vi.mock('@/layouts/AppLayout.vue', () => ({ default: { template: '<router-view />' } }))
vi.mock('@/features/clusters/ClusterPlaceholder.vue', () => ({ default: { template: '<div />' } }))
vi.mock('@/enterprise/features/admin/AdminAreaPage.vue', () => ({ default: { template: '<router-view />' } }))
vi.mock('@/enterprise/features/admin/GlobalVariablesPage.vue', () => ({ default: { template: '<div />' } }))
vi.mock('@/enterprise/features/agents/AgentsPage.vue', () => ({ default: { template: '<div />' } }))
vi.mock('@/enterprise/features/visibility/ClusterVisibilityPage.vue', () => ({ default: { template: '<div />' } }))

import { router, APP_LAYOUT_ROUTE } from '@/router/index'
import { seRoutes } from '@/enterprise/routes'

for (const route of seRoutes) router.addRoute(APP_LAYOUT_ROUTE, route)

/** Every tab of the area, from the route table itself. */
const area = seRoutes.find(route => route.path === 'admin')!
const tabs = area.children!.filter(route => route.name).map(route => `/admin/${route.path}`)

describe('Admins area routes', () => {
  beforeEach(async () => {
    session.isAdmin = true
    await router.push('/')
  })

  test('/admin opens the Cluster visibility tab, which every admin has', async () => {
    await router.push('/admin')
    expect(router.currentRoute.value.name).toBe('admin-visibility')
  })

  test('the old links land on their tabs and keep the query', async () => {
    await router.push('/agents?cluster=prod')
    expect(router.currentRoute.value.fullPath).toBe('/admin/agents?cluster=prod')
    await router.push('/visibility?x=1')
    expect(router.currentRoute.value.fullPath).toBe('/admin/visibility?x=1')
  })

  test('a known non-admin is sent home from every tab', async () => {
    session.isAdmin = false
    expect(tabs).toHaveLength(8)
    for (const path of ['/admin', ...tabs, '/agents', '/visibility']) {
      await router.push(path)
      expect(router.currentRoute.value.path, path).toBe('/')
    }
  })

  test('an unknown session lets the area decide (cold link)', async () => {
    session.isAdmin = null
    await router.push('/admin/variables')
    expect(router.currentRoute.value.name).toBe('admin-variables')
  })

  test('the area keeps keyboard back navigation on every tab', () => {
    for (const path of tabs) {
      expect(router.resolve(path).meta.hasBackNav, path).toBe(true)
    }
  })
})
