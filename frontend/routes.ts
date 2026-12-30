/**
 * routes.ts — the Admins area of a VorPilot Server hub,
 * added under the core's app layout route (extensions/types.ts routes).
 *
 * One section for the admin pages — Cluster agents, Cluster visibility,
 * Global variables, chart sources, kubectl access, users
 * and seats, sign-in with UserGroups and the
 * license. A known non-admin is sent home here; on a cold link the section
 * waits for the session and sends a non-admin home itself (AdminAreaPage).
 * Tabs switch with router.replace, so Back leaves the area.
 */
import type { RouteRecordRaw } from 'vue-router'
import { useSessionStore } from '@/enterprise/stores/sessionStore'

export const seRoutes: RouteRecordRaw[] = [
  {
    path: 'admin',
    component: () => import('@/enterprise/features/admin/AdminAreaPage.vue'),
    meta: { hasBackNav: true },
    beforeEnter: () => {
      if (useSessionStore().isAdmin === false) return '/'
    },
    children: [
      // Every admin has the visibility tab, agents or not.
      { path: '', redirect: (to) => ({ path: '/admin/visibility', query: to.query }) },
      {
        path: 'agents',
        name: 'admin-agents',
        component: () => import('@/enterprise/features/agents/AgentsPage.vue'),
      },
      {
        path: 'visibility',
        name: 'admin-visibility',
        component: () => import('@/enterprise/features/visibility/ClusterVisibilityPage.vue'),
      },
      {
        path: 'variables',
        name: 'admin-variables',
        component: () => import('@/enterprise/features/admin/GlobalVariablesPage.vue'),
      },
      // Chart sources the Helm releases pages read, on top of the chart's values.
      {
        path: 'chart-sources',
        name: 'admin-chart-sources',
        component: () => import('@/enterprise/features/admin/HelmSourcesAdminPage.vue'),
      },
      // kubectl access through the hub; the page explains when
      // the hub has it off.
      {
        path: 'kubectl',
        name: 'admin-kubectl',
        component: () => import('@/enterprise/features/kubectl/KubectlAccessAdminPage.vue'),
      },
      // Who holds a seat and who is blocked.
      {
        path: 'users',
        name: 'admin-users',
        component: () => import('@/enterprise/features/admin/UsersPage.vue'),
      },
      // Who may sign in with UserGroups; the page explains
      // when the hub has them off.
      {
        path: 'sign-in',
        name: 'admin-sign-in',
        component: () => import('@/enterprise/features/admin/UserGroupsSignInPage.vue'),
      },
      // The license of the hub.
      {
        path: 'license',
        name: 'admin-license',
        component: () => import('@/enterprise/features/admin/LicensePage.vue'),
      },
    ],
  },
  // The pages' earlier addresses, /agents and /visibility.
  { path: 'agents', redirect: (to) => ({ path: '/admin/agents', query: to.query }) },
  { path: 'visibility', redirect: (to) => ({ path: '/admin/visibility', query: to.query }) },
]
