/**
 * LicenseActivateDialog.test.ts — the dialog says which terms a license brings, and while they
 * are read the keys are theirs: with the app's own shortcuts and the Admins area's "Escape goes
 * back" around them, Escape closes the terms alone and Enter activates nothing. After a
 * success it closes by itself.
 */
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { defineComponent, h, reactive, ref } from 'vue'
import { createMemoryHistory, createRouter, RouterView, type Router } from 'vue-router'
import { useGlobalKeyboard } from '@/composables/keyboard/useGlobalKeyboard'
import { provideKeyboardManager } from '@/composables/keyboard/useKeyboardManager'
import { useCommandInputStore } from '@/stores/commandInputStore'

const activate = vi.fn()
vi.mock('@/enterprise/stores/licenseStore', () => ({
  useLicenseStore: () => reactive({ activating: false, licensingRequired: true, isActive: false, licenseKeyFull: 'key-1', activate }),
}))
vi.mock('@/enterprise/stores/sessionStore', () => ({ useSessionStore: () => ({ fetchSession: vi.fn() }) }))
vi.mock('@/services/scoutClient', () => ({ useScoutClient: () => ({}) }))
vi.mock('@/stores/clustersStore', () => ({ useClustersStore: () => ({ getCluster: () => null }) }))

import LicenseActivateDialog from '../LicenseActivateDialog.vue'
import LicenseKeyTermsLink from '../LicenseKeyTermsLink.vue'

const dialogOpen = ref(false)
let wrapper: VueWrapper
let router: Router

beforeEach(async () => {
  setActivePinia(createPinia())
  activate.mockReset().mockResolvedValue({ ok: false, error: 'refused' })
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
  dialogOpen.value = false
  router = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/pods', component: { template: '<p />' } },
      {
        path: '/admin', meta: { hasBackNav: true }, component: RouterView,
        children: [{ path: 'license', component: defineComponent(() => () => h('div', { 'data-page': '' }, [h(LicenseKeyTermsLink)])) }],
      },
    ],
  })
  await router.push('/pods')
  await router.push('/admin/license')
  const Layout = defineComponent(() => {
    useGlobalKeyboard()
    return () => [
      h(RouterView),
      h(LicenseActivateDialog, { open: dialogOpen.value, 'onUpdate:open': (value: boolean) => { dialogOpen.value = value } }),
    ]
  })
  const App = defineComponent(() => {
    provideKeyboardManager()
    return () => h(Layout)
  })
  wrapper = mount(App, { attachTo: document.body, global: { plugins: [router] } })
  await flushPromises()
})
afterEach(() => {
  wrapper.unmount()
  document.body.innerHTML = ''
  vi.useRealTimers()
})

/** A step back in the history and the focus of an opened dialog both come a moment later. */
const settle = async (ms = 120) => {
  await flushPromises()
  await vi.advanceTimersByTimeAsync(ms)
  await flushPromises()
}
async function openDialog(): Promise<void> {
  dialogOpen.value = true
  await settle()
}
async function openTerms(from: string): Promise<void> {
  document.querySelector<HTMLButtonElement>(`${from} button`)!.click()
  await settle()
  expect(termsShown()).toBe(true)
}
async function press(key: string, init: KeyboardEventInit = {}): Promise<void> {
  const on = document.activeElement ?? document.body
  on.dispatchEvent(new KeyboardEvent('keydown', { key, code: key, bubbles: true, cancelable: true, ...init }))
  await settle()
}
const termsShown = () => (document.body.textContent ?? '').includes('What we receive')
const page = () => router.currentRoute.value.path
const IN_DIALOG = '[data-testid="activate-terms"]'

describe('LicenseActivateDialog', () => {
  test('says which terms a license brings', async () => {
    await openDialog()
    expect(document.querySelector(IN_DIALOG)?.textContent?.trim())
      .toBe('By activating a license you accept the License Key Terms.')
  })

  test('Enter activates the key, but not from the link to the terms', async () => {
    await openDialog()
    document.querySelector<HTMLButtonElement>(`${IN_DIALOG} button`)!.focus()
    await press('Enter')
    expect(activate).not.toHaveBeenCalled()

    document.querySelector('input')!.focus()
    await press('Enter')
    expect(activate).toHaveBeenCalledExactlyOnceWith('key-1')
  })

  test('over the dialog, the terms take every key', async () => {
    await openDialog()
    await openTerms(IN_DIALOG)
    await press('Enter')
    expect(activate).not.toHaveBeenCalled()
    await press(':', { code: 'Semicolon', shiftKey: true })
    expect(useCommandInputStore().mode).toBeNull()

    await press('Escape')
    expect([termsShown(), dialogOpen.value, page()]).toEqual([false, true, '/admin/license'])
    await press('Escape')
    expect([dialogOpen.value, page()]).toEqual([false, '/admin/license'])
  })

  test('opened from the page, Escape closes them and stays on the page', async () => {
    await openTerms('[data-page]')
    await press('Escape')
    expect([termsShown(), page()]).toEqual([false, '/admin/license'])
  })

  test('closes by itself a moment after a success, but not once it was closed and opened again', async () => {
    activate.mockResolvedValue({ ok: true })
    await openDialog()
    document.querySelector('input')!.focus()
    await press('Enter')
    expect(document.body.textContent).toContain('License activated successfully')
    await settle(1500)
    expect(dialogOpen.value).toBe(false)

    await openDialog()
    document.querySelector('input')!.focus()
    await press('Enter')
    await press('Escape')
    expect(dialogOpen.value).toBe(false)
    await openDialog()
    await settle(1500)
    expect(dialogOpen.value).toBe(true)
  })

  test('the dialog closed under the terms works when it opens again', async () => {
    await openDialog()
    await openTerms(IN_DIALOG)
    dialogOpen.value = false
    await settle()
    await openDialog()
    document.querySelector('input')!.focus()
    await press('Enter')
    expect(activate).toHaveBeenCalledOnce()
  })
})
