/**
 * seats.test.ts — the seats as an administrator sees them:
 * SeatsCard lists who holds one and with what, frees one or several after a
 * confirmation, stops at the first failure and names it, never offers the
 * administrator's own seat, and in management says how many to free;
 * BlockedUsersCard; SeatManagementOverlay with the license or, where licensing is
 * kept out of the UI, without a word about it. Real stores over a fake hub.
 */
import { beforeEach, describe, expect, test, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import { reactive } from 'vue'
import { dateTimeText, timeText } from '@/enterprise/lib/dates'
import type { SeatInfo } from '@/enterprise/services/adapters/types-licensing'

const hub = vi.hoisted(() => ({
  listSeats: vi.fn(), releaseSeat: vi.fn(), kickUser: vi.fn(), unblockUser: vi.fn(), listBlockedUsers: vi.fn(), getSession: vi.fn(),
}))
vi.mock('@/services/scoutClient', () => ({ useScoutClient: () => hub }))
const license = reactive({ state: 'free', uiHidden: false })
vi.mock('@/enterprise/stores/licenseStore', () => ({ useLicenseStore: () => license }))

import { pageReload, useSessionStore } from '@/enterprise/stores/sessionStore'
import SeatsCard from '../SeatsCard.vue'
import BlockedUsersCard from '../BlockedUsersCard.vue'
import SeatManagementOverlay from '@/enterprise/features/licensing/SeatManagementOverlay.vue'

const seat = (email: string, uses: Partial<SeatInfo> = { ui: true }): SeatInfo =>
  ({ email, ui: false, portForward: false, kubectl: false, lastSeenUnix: 0, ...uses })

const stubs = {
  Teleport: true,
  Button: { template: '<button :disabled="$attrs.disabled"><slot /></button>' },
  Checkbox: { props: ['modelValue'], emits: ['update:modelValue'], template: '<input type="checkbox" :checked="modelValue" @change="$emit(\'update:modelValue\', $event.target.checked)" />' },
  DropdownMenu: { template: '<div><slot /></div>' },
  DropdownMenuTrigger: { template: '<div><slot /></div>' },
  DropdownMenuContent: { template: '<div><slot /></div>' },
  DropdownMenuItem: { emits: ['select'], template: '<button class="item" @click="$emit(\'select\')"><slot /></button>' },
  // The dialog's own behavior is its test; here it runs the action and shows the reason.
  KubectlConfirmDialog: {
    props: ['open', 'title', 'description', 'users', 'run'],
    data: () => ({ error: '' }),
    methods: { async go(this: { run: () => Promise<{ error?: string }>; error: string }) { this.error = (await this.run()).error ?? '' } },
    template: '<div v-if="open" data-testid="dialog"><p>{{ title }} {{ users.join(",") }}</p><p>{{ description }}</p><p class="error">{{ error }}</p><button class="run" @click="go">run</button></div>',
  },
  LicenseSettings: { template: '<div data-testid="license-card" />' },
}

async function mountCard(props: { management?: boolean } = {}) {
  const wrapper = mount(SeatsCard, { props, global: { stubs } })
  await flushPromises()
  return wrapper
}

beforeEach(() => {
  Object.assign(license, { state: 'free', uiHidden: false })
  hub.listSeats.mockReset().mockResolvedValue({ maxSeats: 3, held: [], seats: [seat('alice@x'), seat('bob@x', { portForward: true, kubectl: true }), seat('root@x')] })
  hub.releaseSeat.mockReset().mockResolvedValue({ success: true })
  hub.kickUser.mockReset().mockResolvedValue({ success: true })
  hub.unblockUser.mockReset().mockResolvedValue({ success: true })
  hub.listBlockedUsers.mockReset().mockResolvedValue([])
  hub.getSession.mockReset().mockResolvedValue({ user: 'root@x', groups: [], isAdmin: true, groupsHash: 'h', groupsFromObject: false })
  useSessionStore().user = 'root@x'
})

describe('SeatsCard', () => {
  test('lists the people, what they use and the limit; the own seat has no actions', async () => {
    const wrapper = await mountCard()
    expect(wrapper.get('[data-testid="seats-count"]').text()).toBe('3  of 3 taken')
    expect(wrapper.get('[data-testid="seat-alice@x"]').text()).toContain('Web UI')
    expect(wrapper.get('[data-testid="seat-bob@x"]').text()).toMatch(/Port forward\s*kubectl/)
    const own = wrapper.get('[data-testid="seat-root@x"]')
    expect(own.text()).toContain('(you)')
    expect(own.find('input').exists()).toBe(false)
    expect(own.find('.item').exists()).toBe(false)
  })

  test('frees the selected seats one by one, after the confirmation, and reads the list again', async () => {
    const wrapper = await mountCard()
    expect(wrapper.get('[data-testid="seats-free-selected"]').attributes('disabled')).toBeDefined()
    for (const email of ['alice@x', 'bob@x']) await wrapper.get(`[data-testid="seat-${email}"] input`).setValue(true)
    await wrapper.get('[data-testid="seats-free-selected"]').trigger('click')
    expect(wrapper.get('[data-testid="dialog"]').text()).toContain('Free 2 seats? alice@x,bob@x')
    expect(hub.releaseSeat).not.toHaveBeenCalled()

    await wrapper.get('.run').trigger('click')
    await flushPromises()
    expect(hub.releaseSeat.mock.calls).toEqual([['alice@x'], ['bob@x']])
    expect(hub.listSeats).toHaveBeenCalledTimes(2)
    expect(hub.getSession).toHaveBeenCalledOnce()
  })

  test('a failure stops the rest and names the person', async () => {
    hub.releaseSeat.mockResolvedValueOnce({ success: false, error: 'the seat is not free: try again' })
    const wrapper = await mountCard()
    for (const email of ['alice@x', 'bob@x']) await wrapper.get(`[data-testid="seat-${email}"] input`).setValue(true)
    await wrapper.get('[data-testid="seats-free-selected"]').trigger('click')
    await wrapper.get('.run').trigger('click')
    await flushPromises()
    expect(hub.releaseSeat).toHaveBeenCalledOnce()
    expect(wrapper.get('.error').text()).toBe('alice@x: the seat is not free: try again')
    // The seat may be the administrator's by now: reading the session would reload the page and
    // take the reason away.
    expect(hub.listSeats).toHaveBeenCalledTimes(2)
    expect(hub.getSession).not.toHaveBeenCalled()
  })

  test('blocks a user until an unblock, and says so', async () => {
    const wrapper = await mountCard()
    const block = wrapper.findAll('[data-testid="seat-alice@x"] .item').find(b => b.text() === 'Block user')!
    await block.trigger('click')
    expect(wrapper.get('[data-testid="dialog"]').text()).toContain('they cannot come back until you unblock them. To remove someone for good, also disable them in your identity provider.')
    await wrapper.get('.run').trigger('click')
    await flushPromises()
    expect(hub.kickUser).toHaveBeenCalledWith('alice@x')
    expect(hub.listBlockedUsers).toHaveBeenCalled()
  })

  test('in management: how many to free, and no block', async () => {
    hub.listSeats.mockResolvedValue({ maxSeats: 3, held: [], seats: ['a@x', 'b@x', 'c@x'].map(email => seat(email)) })
    let wrapper = await mountCard({ management: true })
    expect(wrapper.get('[data-testid="seats-to-free"]').text()).toBe('Free 1 seat to take it yourself.')
    expect(wrapper.text()).not.toContain('Block user')

    // The license ended: five people on three seats.
    hub.listSeats.mockResolvedValue({ maxSeats: 3, held: [], seats: ['a@x', 'b@x', 'c@x', 'd@x', 'e@x'].map(email => seat(email)) })
    wrapper = await mountCard({ management: true })
    expect(wrapper.get('[data-testid="seats-to-free"]').text()).toContain('Free 3 seats')

    // The administrator's own kubectl holds one of them.
    hub.listSeats.mockResolvedValue({ maxSeats: 3, held: [], seats: ['a@x', 'b@x', 'c@x', 'root@x'].map(email => seat(email)) })
    wrapper = await mountCard({ management: true })
    expect(wrapper.get('[data-testid="seats-to-free"]').text()).toContain('Free 1 seat')
  })

  test('names who cannot come back yet, until when and by whom', async () => {
    let wrapper = await mountCard()
    expect(wrapper.find('[data-testid="seats-held"]').exists()).toBe(false)

    const until = Math.floor(Date.now() / 1000) + 240
    const at = timeText(until * 1000)
    hub.listSeats.mockResolvedValue({
      maxSeats: 3, seats: [],
      held: [{ email: 'carol@x', untilUnix: until, freedBy: 'other@x' }, { email: 'root@x', untilUnix: until, freedBy: '' }],
    })
    wrapper = await mountCard()
    const rows = wrapper.findAll('[data-testid="seats-held"] li').map(row => row.text())
    expect(rows[0]).toContain('carol@x')
    expect(rows[0]).toContain(`until ${at}, freed by other@x`)
    expect(rows[1]).toContain('root@x (you)')
    expect(rows[1]).not.toContain('freed by')
  })

  test('a failed read keeps the list and says why', async () => {
    const wrapper = await mountCard()
    hub.listSeats.mockRejectedValue(new Error('offline'))
    await wrapper.findAll('[data-testid="seat-alice@x"] .item')[0].trigger('click')
    await wrapper.get('.run').trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-testid="seat-alice@x"]').exists()).toBe(true)
    expect(wrapper.get('[data-testid="seats-error"]').text()).toContain('offline')
  })
})

describe('BlockedUsersCard', () => {
  test('nothing while nobody is blocked; otherwise each with Unblock', async () => {
    let wrapper = mount(BlockedUsersCard, { global: { stubs } })
    await flushPromises()
    expect(wrapper.find('[data-testid="blocked-users-card"]').exists()).toBe(false)

    hub.listBlockedUsers.mockResolvedValue([{ email: 'eve@x', blockedAtUnix: 1_766_796_723, blockedBy: 'root@x' }])
    wrapper = mount(BlockedUsersCard, { global: { stubs } })
    await flushPromises()
    expect(wrapper.text()).toContain('eve@x')
    expect(wrapper.text()).toContain(`blocked ${dateTimeText(1_766_796_723_000)} by root@x`)
    expect(wrapper.text()).toContain('until you unblock them')
    hub.unblockUser.mockResolvedValueOnce({ success: false, error: 'no' })
    await wrapper.get('button').trigger('click')
    await flushPromises()
    expect(hub.unblockUser).toHaveBeenCalledWith('eve@x')
    expect(wrapper.get('[data-testid="unblock-error"]').text()).toBe('eve@x: no')
  })

  test('a block written by hand names neither the time nor the administrator', async () => {
    hub.listBlockedUsers.mockResolvedValue([{ email: 'eve@x', blockedAtUnix: 0, blockedBy: '' }])
    const wrapper = mount(BlockedUsersCard, { global: { stubs } })
    await flushPromises()
    expect(wrapper.get('li').text()).toMatch(/^eve@x\s*blocked\s*Unblock$/)
  })

  test('a list that cannot be read is an error, not an empty list', async () => {
    hub.listBlockedUsers.mockRejectedValue(new Error('offline'))
    const wrapper = mount(BlockedUsersCard, { global: { stubs } })
    await flushPromises()
    expect(wrapper.get('[data-testid="blocked-users-error"]').text()).toContain('The list could not be read')
    expect(wrapper.get('[data-testid="blocked-users-error"]').text()).toContain('offline')
    expect(wrapper.find('ul').exists()).toBe(false)
  })
})

describe('SeatManagementOverlay', () => {
  test('covers the app only for an administrator without a seat', async () => {
    const wrapper = mount(SeatManagementOverlay, { global: { stubs } })
    expect(wrapper.find('[data-testid="seat-management"]').exists()).toBe(false)
    useSessionStore().management = true
    await flushPromises()
    expect(wrapper.find('[data-testid="seats-card"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="license-card"]').exists()).toBe(true)
  })

  test('where licensing is kept out of the UI: the seats, and not a word about a license', async () => {
    useSessionStore().management = true
    for (const state of [{ state: 'free', uiHidden: true }, { state: 'unknown', uiHidden: false }]) {
      Object.assign(license, state)
      const wrapper = mount(SeatManagementOverlay, { global: { stubs } })
      await flushPromises()
      expect(wrapper.find('[data-testid="seats-card"]').exists()).toBe(true)
      expect(wrapper.find('[data-testid="license-card"]').exists()).toBe(false)
      expect(wrapper.text().toLowerCase()).not.toContain('license')
    }
  })

  test('says which it is: a full hub, or a seat another administrator freed', async () => {
    vi.useFakeTimers({ now: new Date('2026-12-27T02:37:30Z') })
    try {
      const session = useSessionStore()
      session.management = true
      const wrapper = mount(SeatManagementOverlay, { global: { stubs } })
      await flushPromises()
      const reason = () => wrapper.get('[data-testid="seat-management-reason"]').text().replace(/\s+/g, ' ')
      expect(wrapper.get('h1').text()).toBe('You have no seat')
      expect(reason()).toBe('Every seat of this hub is taken. Free seats below to take one. As an administrator you can still manage seats and the license. VorPilot opens as soon as you get a seat.')

      const until = Date.parse('2026-12-27T02:41:32Z') / 1000
      const at = timeText(until * 1000).replace(/\s/g, ' ')
      session.seatHold = { untilUnix: until, freedBy: 'other@x' }
      await flushPromises()
      expect(wrapper.get('h1').text()).toBe('Your seat was freed')
      expect(reason()).toBe(`other@x freed your seat. You can have one again at ${at}, in 5 minutes, at the earliest. VorPilot opens by itself once a seat is free. Until then you can still manage seats and the license.`)
      // Another free seat would not help: no advice to free one.
      hub.listSeats.mockResolvedValue({ maxSeats: 1, held: [], seats: [seat('a@x')] })
      await vi.advanceTimersByTimeAsync(180_000)
      expect(reason()).toContain(`at ${at}, in 2 minutes,`)
      expect(wrapper.find('[data-testid="seats-to-free"]').exists()).toBe(false)

      // The session is asked for when the hold ends, not at the next poll.
      hub.getSession.mockClear()
      await vi.advanceTimersByTimeAsync(62_000)
      expect(hub.getSession).not.toHaveBeenCalled()
      await vi.advanceTimersByTimeAsync(2_000)
      expect(hub.getSession).toHaveBeenCalledOnce()

      session.seatHold = { untilUnix: until + 600, freedBy: '' }
      await flushPromises()
      expect(reason()).toContain('An administrator freed your seat.')
      wrapper.unmount()
      expect(vi.getTimerCount()).toBe(0)
    } finally {
      vi.useRealTimers()
    }
  })

  test('the seat that comes reloads the page: nothing in it has loaded', async () => {
    const reload = vi.spyOn(pageReload, 'inPlace').mockImplementation(() => {})
    const session = useSessionStore()
    const answer = { user: 'root@x', groups: [], isAdmin: true, groupsHash: 'h', groupsFromObject: false }
    hub.getSession.mockResolvedValue({ ...answer, management: true, seatHold: { untilUnix: 5, freedBy: 'other@x' } })
    await session.fetchSession(hub as never)
    expect(session.management).toBe(true)
    expect(session.seatHold).toEqual({ untilUnix: 5, freedBy: 'other@x' })
    hub.getSession.mockResolvedValue({ ...answer, management: true })
    await session.fetchSession(hub as never)
    expect(session.seatHold).toBeNull()

    // A failed poll says nothing about the seat.
    hub.getSession.mockRejectedValueOnce(new Error('offline'))
    await session.fetchSession(hub as never)
    expect(session.management).toBe(true)
    expect(reload).not.toHaveBeenCalled()

    hub.getSession.mockResolvedValue({ ...answer, management: false })
    await session.fetchSession(hub as never)
    expect(reload).toHaveBeenCalledOnce()
    reload.mockRestore()
  })
})
