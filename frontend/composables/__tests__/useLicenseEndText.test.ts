/**
 * useLicenseEndText.test.ts — the warning about the end of the license:
 * for an administrator the hub has named, for a license
 * that ends soon, has just ended or is not in force; to nobody else, in no other state, and never
 * where licensing is kept out of the UI.
 */
import { beforeEach, describe, expect, test, vi } from 'vitest'
import { computed, reactive } from 'vue'

const license = reactive({ state: 'active', isExpired: false, heldNotInForce: false, uiHidden: false, graceDaysRemaining: 0, payload: { expiry: '2027-01-10T00:00:00Z' } })
const session = reactive({ isAdmin: true, serverSessionKnown: true })
const edition = reactive({ oidcManaged: true })
vi.mock('../../stores/licenseStore', () => ({ useLicenseStore: () => license }))
vi.mock('../../stores/sessionStore', () => ({ useSessionStore: () => session }))
vi.mock('../../edition', () => ({ useServerEdition: () => ({ oidcManaged: computed(() => edition.oidcManaged) }) }))

import { useLicenseEndText } from '../useLicenseEndText'

const text = () => useLicenseEndText().value

describe('useLicenseEndText', () => {
  beforeEach(() => {
    Object.assign(license, { state: 'active', isExpired: false, heldNotInForce: false, uiHidden: false, graceDaysRemaining: 0 })
    Object.assign(session, { isAdmin: true, serverSessionKnown: true })
    edition.oidcManaged = true
  })

  test('before the end: the date', () => {
    license.state = 'expiring-soon'
    expect(text()).toMatch(/license ends on .*2027/)
  })

  test('after it: how long the seats stay and what comes then', () => {
    Object.assign(license, { state: 'expired', isExpired: true, graceDaysRemaining: 1 })
    expect(text()).toContain('1 more day, then up to 10 people')
  })

  test('a license the hub holds that is not in force: the seats have already gone', () => {
    Object.assign(license, { state: 'free', heldNotInForce: true })
    expect(text()).toContain('not in force: up to 10 people')
    license.uiHidden = true
    expect(text()).toBe('')
  })

  test.each(['active', 'free', 'unknown'])('nothing in state %s', (state) => {
    license.state = state
    expect(text()).toBe('')
  })

  test('nothing for others or where licensing is kept out of the UI', () => {
    license.state = 'expiring-soon'
    session.isAdmin = false
    expect(text()).toBe('')
    Object.assign(session, { isAdmin: true, serverSessionKnown: false })
    expect(text()).toBe('')
    session.serverSessionKnown = true
    license.uiHidden = true
    expect(text()).toBe('')
    license.uiHidden = false
    edition.oidcManaged = false
    expect(text()).toBe('')
  })
})
