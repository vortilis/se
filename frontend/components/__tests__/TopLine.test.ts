/**
 * TopLine.test.ts — one line at a time: important announcements, the license
 * warning, the rest, with arrows through them. The line somebody went to stays
 * through the session polls; a new first line is shown at once; "2 new" counts
 * what this person has not had on the screen. Nobody but an administrator sees
 * announcements.
 */
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest'
import { enableAutoUnmount, mount } from '@vue/test-utils'
import { nextTick, reactive, ref } from 'vue'

// A page left open would go on marking lines as seen in the next test.
enableAutoUnmount(afterEach)

const session = reactive({
  isAdmin: true as boolean | null,
  announcements: [] as { id: string; text: string; important: boolean; link: { text: string; url: string } | null }[],
})
const licenseText = ref('')
vi.mock('../../stores/sessionStore', () => ({ useSessionStore: () => session }))
const key = ref<string | null>(null)
vi.mock('../../composables/useLicenseEndText', () => ({ useLicenseEndText: () => licenseText }))
vi.mock('@/composables/useUserScopedKey', () => ({ useUserScopedKey: () => key }))

import TopLine from '../TopLine.vue'

const KEY = 'vorp:seen-announcements:root@example.com'
const urgent = { id: 'urgent', text: 'Urgent.', important: true, link: null }
const version = {
  id: 'version-0.22.0', text: 'VorPilot 0.22.0 is available.', important: false,
  link: { text: "What's new", url: 'https://vortilis.com/changelog' },
}
const other = { id: 'other', text: 'Other.', important: false, link: null }

const open = () => mount(TopLine, { global: { stubs: { RouterLink: { props: ['to'], template: '<a :href="to"><slot /></a>' } } } })
type Page = ReturnType<typeof open>
/** The line and its place, as "text 1/3"; the text alone without arrows, '' without a line. */
const shown = (page: Page) => {
  const line = page.find('[role="status"]')
  const place = page.find('[data-testid="top-line-position"]')
  return [line.exists() ? line.get('span').text() : '', place.exists() ? place.text() : ''].join(' ').trim()
}
const fresh = (page: Page) => {
  const badge = page.find('[data-testid="top-line-new"]')
  return badge.exists() ? badge.text() : ''
}
const go = (page: Page, where: 'Next' | 'Previous') => page.get(`button[aria-label="${where}"]`).trigger('click')

describe('TopLine', () => {
  beforeEach(() => {
    Object.assign(session, { isAdmin: true, announcements: [urgent, version, other] })
    licenseText.value = ''
    localStorage.clear()
    key.value = KEY
  })

  test('says how many lines are new until each has been shown, and leads to them', async () => {
    const page = open()
    await nextTick()
    expect(fresh(page)).toBe('2 new')
    await go(page, 'Previous')
    expect([shown(page), fresh(page)]).toEqual(['Other. 3/3', '1 new'])
    await page.get('[data-testid="top-line-new"]').trigger('click')
    expect([shown(page), fresh(page)]).toEqual(['VorPilot 0.22.0 is available. 2/3', ''])

    // Remembered for the person, and only for what they have seen.
    session.announcements = [urgent, { ...version, id: 'version-0.23.0' }, other]
    const again = open()
    expect(fresh(again)).toBe('1 new')
    key.value = 'vorp:seen-announcements:alice@example.com'
    await nextTick()
    expect(fresh(again)).toBe('2 new')
  })

  test('the license warning is not news, and nothing is before the person is known', async () => {
    session.announcements = [urgent]
    licenseText.value = 'The VorPilot license ends.'
    expect(fresh(open())).toBe('')
    session.announcements = [urgent, version]
    key.value = null
    const page = open()
    expect(fresh(page)).toBe('')
    key.value = KEY
    await nextTick()
    expect(fresh(page)).toBe('1 new')
    expect(JSON.parse(localStorage.getItem(KEY)!)).toEqual(['urgent'])
  })

  test('a line shown in another tab is not new here', async () => {
    const page = open()
    localStorage.setItem(KEY, JSON.stringify(['urgent', 'other']))
    window.dispatchEvent(new StorageEvent('storage', { key: KEY }))
    await nextTick()
    expect(fresh(page)).toBe('1 new')
    await go(page, 'Next')
    expect(JSON.parse(localStorage.getItem(KEY)!)).toEqual(['urgent', 'other', 'version-0.22.0'])
  })

  test.each(['{', '"text"', '{"a":1}', '[1,null]'])('a stored value that is not ours (%s) hides nothing', async (stored) => {
    localStorage.setItem(KEY, stored)
    const page = open()
    await nextTick()
    expect(fresh(page)).toBe('2 new')
  })

  test('the arrows go through the lines and around', async () => {
    const page = open()
    const seen = [shown(page)]
    for (let i = 0; i < 3; i++) {
      await go(page, 'Next')
      seen.push(shown(page))
    }
    expect(seen).toEqual(['Urgent. 1/3', 'VorPilot 0.22.0 is available. 2/3', 'Other. 3/3', 'Urgent. 1/3'])
    await go(page, 'Previous')
    expect(shown(page)).toBe('Other. 3/3')
  })

  test('a single line has a link and no arrows', () => {
    session.announcements = [version]
    const page = open()
    expect(shown(page)).toBe('VorPilot 0.22.0 is available.')
    expect(page.get('a').attributes()).toMatchObject({ href: 'https://vortilis.com/changelog', target: '_blank', rel: 'noopener noreferrer' })
    expect(page.get('a').text()).toBe("What's new")
    expect(page.find('button').exists()).toBe(false)
  })

  test('the license warning stands after important announcements and before the rest', async () => {
    licenseText.value = 'The VorPilot license ends.'
    const page = open()
    await go(page, 'Next')
    expect(shown(page)).toBe('The VorPilot license ends. 2/4')
    expect(page.get('a').attributes('href')).toBe('/admin/license')
    session.announcements = [version]
    await nextTick()
    expect(shown(page)).toBe('The VorPilot license ends. 1/2')
  })

  test('a poll with the same lines leaves the open one; one that is over gives way to the first', async () => {
    const page = open()
    await go(page, 'Next')
    session.announcements = [{ ...urgent }, { ...version }, { ...other }]
    await nextTick()
    expect(shown(page)).toBe('VorPilot 0.22.0 is available. 2/3')
    session.announcements = [urgent, other]
    await nextTick()
    expect(shown(page)).toBe('Urgent. 1/2')
  })

  test('a new first line is shown at once', async () => {
    session.announcements = [version, other]
    const page = open()
    await go(page, 'Next')
    session.announcements = [urgent, version, other]
    await nextTick()
    expect(shown(page)).toBe('Urgent. 1/3')
  })

  test('nothing for anyone but an administrator, or without lines', async () => {
    const page = open()
    session.isAdmin = false
    await nextTick()
    expect(shown(page)).toBe('')
    Object.assign(session, { isAdmin: true, announcements: [] })
    await nextTick()
    expect(page.find('[data-testid="top-line"]').exists()).toBe(false)
  })
})
