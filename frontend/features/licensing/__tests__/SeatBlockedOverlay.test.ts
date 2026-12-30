/**
 * SeatBlockedOverlay.test.ts -- the screen of a person the hub does not let in: what it says for
 * each reason, that it waits instead of signing them out (with a live session at
 * the identity provider that would go round in circles), and that it leaves with the block.
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { useSeatStore, type SeatBlockReason } from '@/enterprise/stores/seatStore'
import SeatBlockedOverlay from '../SeatBlockedOverlay.vue'

vi.mock('lucide-vue-next', () => ({ UserX: { template: '<svg />' }, Users: { template: '<svg />' } }))

const mountOverlay = () => mount(SeatBlockedOverlay, { global: { stubs: { Teleport: true } } })

describe('SeatBlockedOverlay', () => {
  let store: ReturnType<typeof useSeatStore>
  const originalLocation = window.location

  beforeEach(() => {
    vi.useFakeTimers()
    setActivePinia(createPinia())
    store = useSeatStore()
    Object.defineProperty(window, 'location', { writable: true, value: { ...originalLocation, href: 'http://localhost/' } })
  })
  afterEach(() => {
    vi.useRealTimers()
    Object.defineProperty(window, 'location', { writable: true, value: originalLocation })
  })

  test.each<[SeatBlockReason, string, string]>([
    ['exhausted', 'No free seats', 'once one is free'],
    ['released', 'Your seat was freed', 'in 5 minutes at the earliest'],
    ['blocked', 'Access blocked', 'blocked your access'],
    ['no-groups', 'Not set up yet', 'set your groups'],
    ['invalid-groups', 'Groups need fixing', 'are invalid'],
  ])('%s: says why and waits for the Sign out button', async (reason, title, message) => {
    store.handleSeatBlocked(reason)
    const wrapper = mountOverlay()
    expect(wrapper.get('[data-testid="seat-blocked-title"]').text()).toBe(title)
    expect(wrapper.get('[data-testid="seat-blocked-message"]').text()).toContain(message)
    await vi.advanceTimersByTimeAsync(60_000)
    expect(window.location.href).toBe('http://localhost/')
    await wrapper.get('[data-testid="seat-blocked-sign-out"]').trigger('click')
    expect(window.location.href).toBe('/oauth2/sign_out?rd=/')
  })

  test('names the seats taken, when the hub said how many', () => {
    store.handleSeatBlocked('exhausted', 'no available seats (12/10 active); ask an administrator to free one')
    expect(mountOverlay().text()).toContain('All seats are taken (12 of 10).')
    store.handleSeatBlocked('exhausted')
    expect(mountOverlay().text()).toContain('All seats are taken. ')
  })

  test('follows a reason that changes, and goes with the block', async () => {
    store.handleSeatBlocked('released')
    const wrapper = mountOverlay()
    store.handleSeatBlocked('blocked')
    await wrapper.vm.$nextTick()
    expect(wrapper.text()).toContain('Access blocked')
    store.clearSeatBlock()
    await wrapper.vm.$nextTick()
    expect(wrapper.find('.fixed').exists()).toBe(false)
  })
})
