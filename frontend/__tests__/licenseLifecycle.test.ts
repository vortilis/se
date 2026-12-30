/**
 * licenseLifecycle.test.ts — the license's part of the app's life:
 * the periodic check starts on mount and stops on
 * unmount. That a lost license changes nothing else, and whose license key stays in
 * the browser, is appSetup.test.ts.
 */
import { describe, test, expect, vi, beforeEach } from 'vitest'
import { mount } from '@vue/test-utils'
import { computed, defineComponent, nextTick } from 'vue'
import { createPinia, setActivePinia } from 'pinia'

const license = vi.hoisted(() => ({
  startPeriodicCheck: vi.fn(), stopPeriodicCheck: vi.fn(), check: vi.fn(), keepStoredLicenseKeyOf: vi.fn(),
}))
vi.mock('@/enterprise/stores/licenseStore', () => ({ useLicenseStore: () => license }))

import { licenseAppSetup } from '../licenseLifecycle'
import { useSeatStore } from '@/enterprise/stores/seatStore'
import { useSessionStore } from '@/enterprise/stores/sessionStore'
import type { SeAppContext } from '../edition'

beforeEach(() => setActivePinia(createPinia()))

describe('licenseAppSetup', () => {
  test('starts the periodic check on mount with the adapter, asks again when the seats change, stops on unmount', async () => {
    const ctx = { scoutClient: {}, oidcManaged: computed(() => true) }
    const wrapper = mount(defineComponent({
      setup() {
        licenseAppSetup(ctx as unknown as SeAppContext)
        return {}
      },
      template: '<div />',
    }))
    expect(license.startPeriodicCheck).toHaveBeenCalledWith(ctx.scoutClient)

    // A changed number of seats is a changed license; the first answer is no change.
    const session = useSessionStore()
    session.maxSeats = 50
    await nextTick()
    expect(license.check).not.toHaveBeenCalled()
    session.maxSeats = 10
    await nextTick()
    expect(license.check).toHaveBeenCalledOnce()

    // So does a person who became an administrator: they are told more.
    session.isAdmin = false
    await nextTick()
    expect(license.check).toHaveBeenCalledOnce()
    session.isAdmin = true
    await nextTick()
    expect(license.check).toHaveBeenCalledTimes(2)

    const seats = useSeatStore()
    seats.handleSeatBlocked('blocked')
    wrapper.unmount()
    expect(license.stopPeriodicCheck).toHaveBeenCalledOnce()
    expect(seats.seatBlocked).toBe(false)
  })
})
