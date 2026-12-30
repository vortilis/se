/**
 * appSetup.test.ts — this extension's setups against the REAL license
 * store: the session poll runs on a hub without a license from its
 * first payload, a license that comes or goes at runtime neither stops the
 * poll nor touches the session or the open streams, and the license key kept in this
 * browser goes as soon as the hub names somebody else than the one who typed it.
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { seAppSetup } from '../appSetup'
import { useLicenseStore } from '@/enterprise/stores/licenseStore'
import { SESSION_CHECK_INTERVAL_MS, useSessionStore } from '@/enterprise/stores/sessionStore'
import { readLicenseKeyCache, writeLicenseKeyCache } from '@/enterprise/lib/licensing/licenseKeyCache'
import { useNotificationStore } from '@/stores/notificationStore'
import type { AppContext } from '@/extensions/types'
import { withSetup } from '@/test/withSetup'

type Payload = Record<string, unknown>

const HUB = { plan: 'none', mode: 'standalone', licensingRequired: true, oidc: true, daysUntilExpiry: 0, checkoutStale: false }
const FREE: Payload = { ...HUB, state: 'free' }
const ACTIVE: Payload = { ...HUB, plan: 'server-std', state: 'active', daysUntilExpiry: 30 }

const ADMIN = { user: 'root@example.com', groups: [], isAdmin: true, groupsHash: '' }

function start(who: typeof ADMIN = ADMIN) {
  const license = useLicenseStore()
  // The periodic check would call Scout; the test sets the payload itself.
  const store = license as unknown as Record<string, unknown>
  store.startPeriodicCheck = () => {}
  store.stopPeriodicCheck = () => {}
  useNotificationStore() // App.vue creates it before the extension's setup
  const getSession = vi.fn().mockResolvedValue(who)
  const ctx = { scoutClient: { getSession, disconnect: vi.fn() }, clustersStore: { initWithRetry: vi.fn() } }
  withSetup(() => seAppSetup(ctx as unknown as AppContext))
  return {
    ctx,
    getSession,
    async payload(next: Payload) {
      store.payload = next
      await vi.advanceTimersByTimeAsync(0)
    },
  }
}

beforeEach(() => vi.useFakeTimers())
afterEach(() => vi.useRealTimers())

describe('seAppSetup', () => {
  test('polls the session on a hub without a license after a cold start', async () => {
    const { getSession, payload } = start()
    await payload(FREE)
    expect(getSession).toHaveBeenCalledOnce()
    await vi.advanceTimersByTimeAsync(SESSION_CHECK_INTERVAL_MS + 1000)
    expect(getSession).toHaveBeenCalledTimes(2)
  })

  test('a license lost and entered again leaves the session and the streams alone', async () => {
    const { ctx, getSession, payload } = start()
    await payload(ACTIVE)
    for (const next of [FREE, ACTIVE]) {
      getSession.mockClear()
      await payload(next)
      expect(useSessionStore().user).toBe('root@example.com')
      await vi.advanceTimersByTimeAsync(SESSION_CHECK_INTERVAL_MS + 1000)
      expect(getSession).toHaveBeenCalledOnce()
    }
    expect(ctx.scoutClient.disconnect).not.toHaveBeenCalled()
    expect(ctx.clustersStore.initWithRetry).not.toHaveBeenCalled()
  })
})

// A session may end while no page is open: nothing of a sign-out runs then, and the
// next person who signs in finds what the browser kept.
describe('the license key an administrator typed here', () => {
  beforeEach(() => {
    localStorage.clear()
    writeLicenseKeyCache('vorp.pd.abc123xyz', ADMIN.user)
  })
  afterEach(() => localStorage.clear())

  test('stays for them', async () => {
    const { payload } = start()
    expect(readLicenseKeyCache()).not.toBeNull()
    await payload(ACTIVE)
    expect(useSessionStore().user).toBe(ADMIN.user)
    expect(readLicenseKeyCache()).not.toBeNull()
  })

  test.each([
    ['another administrator', { ...ADMIN, user: 'other@example.com' }],
    ['the same person, no longer an administrator', { ...ADMIN, isAdmin: false }],
  ])('goes when the one signed in is %s', async (_who, session) => {
    const { payload } = start(session)
    await payload(ACTIVE)
    expect(useSessionStore().user).toBe(session.user)
    expect(readLicenseKeyCache()).toBeNull()
  })
})
