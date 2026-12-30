/**
 * sessionStore.test.ts -- Unit tests for OIDC session state management.
 *
 * Tests cover:
 * - Initial state (tri-state isAdmin = null)
 * - setAnonymousAdmin() action
 * - fetchSession() success, error, loading guard; an adapter without the
 *   session part fails closed; Unimplemented (a stale bundle) asks for a
 *   bounded reload
 * - $reset() action
 * - Periodic timer: startPeriodicSession, stopPeriodicSession, idempotent restart
 * - Seat fields in fetchSession (the seat block and blocked users are
 *   an extension's seatStore tests)
 */

import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { Code, ConnectError } from '@connectrpc/connect'
import { useSessionStore, SESSION_CHECK_INTERVAL_MS, staleBundle } from '../sessionStore'
import type { ScoutClientAdapter } from '@/services/adapters/types'

/** Create a minimal mock adapter with an optional getSession */
function createMockAdapter(overrides?: Partial<ScoutClientAdapter>): ScoutClientAdapter {
  return {
    disconnect: vi.fn(),
    getConnectionState: vi.fn().mockReturnValue({ status: 'connected' }),
    onConnectionChange: vi.fn().mockReturnValue(() => {}),
    listClusters: vi.fn().mockResolvedValue([]),
    watchClusters: vi.fn().mockReturnValue(() => {}),
    stopWatchClusters: vi.fn(),
    watchResources: vi.fn().mockReturnValue(() => {}),
    stopWatchResources: vi.fn(),
    watchKubernetesApiDiscovery: vi.fn().mockReturnValue(() => {}),
    stopWatchKubernetesApiDiscovery: vi.fn(),
    getSession: vi.fn().mockResolvedValue({
      user: 'admin@example.com',
      groups: ['cluster-admins'],
      isAdmin: true,
      groupsHash: 'abc123',
      currentSeats: 5,
      maxSeats: 10,
    }),
    ...overrides,
  } as ScoutClientAdapter
}

describe('sessionStore', () => {
  test('starts with isAdmin = null', () => {
    const store = useSessionStore()
    expect(store.isAdmin).toBeNull()
    expect(store.user).toBe('')
    expect(store.groups).toEqual([])
    expect(store.groupsHash).toBe('')
    expect(store.loading).toBe(false)
    expect(store.error).toBeNull()
  })

  test('setAnonymousAdmin sets isAdmin = true immediately', () => {
    const store = useSessionStore()
    store.setAnonymousAdmin()
    expect(store.isAdmin).toBe(true)
    expect(store.user).toBe('')
    expect(store.groups).toEqual([])
    expect(store.error).toBeNull()
  })

  test('fetchSession populates user/groups/isAdmin from adapter', async () => {
    const store = useSessionStore()
    const adapter = createMockAdapter()
    await store.fetchSession(adapter)
    expect(store.user).toBe('admin@example.com')
    expect(store.groups).toEqual(['cluster-admins'])
    expect(store.isAdmin).toBe(true)
    expect(store.groupsHash).toBe('abc123')
    expect(store.loading).toBe(false)
    expect(store.error).toBeNull()
  })

  // Groups an administrator set through a UserGroups object.
  test('fetchSession keeps whether the groups come from an object, and $reset drops it', async () => {
    const store = useSessionStore()
    const adapter = createMockAdapter({
      getSession: vi.fn().mockResolvedValue({ user: 'a@example.com', groups: ['dev'], isAdmin: false, groupsHash: 'h', groupsFromObject: true }),
    })
    await store.fetchSession(adapter)
    expect(store.groupsFromObject).toBe(true)
    store.$reset()
    expect(store.groupsFromObject).toBe(false)
  })

  // A wake before the network is up must not take an administrator's pages away
  // until the next poll; a refusal by the hub must.
  test.each([
    ['a failed fetch', new ConnectError('Failed to fetch', Code.Unknown), true],
    ['the hub is unreachable', new ConnectError('upstream', Code.Unavailable), true],
    ['the hub refuses', new ConnectError('denied', Code.PermissionDenied), false],
    ['the sign-in is over', new ConnectError('expired', Code.Unauthenticated), false],
    ['the hub fails', new ConnectError('panic', Code.Internal), false],
  ])('after an answer from Scout, %s: isAdmin', async (_name, failure, isAdmin) => {
    const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {})
    const adapter = createMockAdapter()
    const store = useSessionStore()
    await store.fetchSession(adapter)
    vi.mocked(adapter.getSession!).mockRejectedValueOnce(failure)

    await store.fetchSession(adapter)

    expect(store.isAdmin).toBe(isAdmin)
    expect(store.error).toBe(failure.message)
    errorSpy.mockRestore()
  })

  test('fetchSession sets isAdmin = false on an error before any answer', async () => {
    const store = useSessionStore()
    const adapter = createMockAdapter({
      getSession: vi.fn().mockRejectedValue(new Error('network error')),
    })
    const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {})
    await store.fetchSession(adapter)
    expect(store.isAdmin).toBe(false)
    expect(store.error).toBe('network error')
    expect(store.loading).toBe(false)
    errorSpy.mockRestore()
  })

  test('an adapter without getSession (a wiring fault) fails closed: nobody becomes an admin', async () => {
    const store = useSessionStore()
    const adapter = createMockAdapter({ getSession: undefined })
    const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {})
    await store.fetchSession(adapter)
    expect(store.isAdmin).toBe(false)
    expect(store.error).toBe('session unavailable')
    expect(store.serverSessionKnown).toBe(true)
    expect(store.loading).toBe(false)
    errorSpy.mockRestore()
  })

  describe('a hub that does not know GetSession (Unimplemented): a stale bundle', () => {
    const unimplemented = () => createMockAdapter({
      getSession: vi.fn().mockRejectedValue(new ConnectError('unknown method', Code.Unimplemented)),
    })

    afterEach(() => {
      vi.restoreAllMocks()
    })

    test('asks for a reload, and only for Unimplemented', async () => {
      vi.spyOn(console, 'error').mockImplementation(() => {})
      const reload = vi.spyOn(staleBundle, 'reload').mockResolvedValue(true)
      const store = useSessionStore()
      await store.fetchSession(unimplemented())
      expect(reload).toHaveBeenCalledOnce()
      expect(store.isAdmin).toBe(false)

      await store.fetchSession(createMockAdapter({
        getSession: vi.fn().mockRejectedValue(new ConnectError('down', Code.Unavailable)),
      }))
      expect(reload).toHaveBeenCalledOnce()
    })

    test('reloads once per window, and only while the server serves the app', async () => {
      vi.spyOn(console, 'warn').mockImplementation(() => {})
      const locationReload = vi.fn()
      vi.spyOn(window, 'location', 'get').mockReturnValue({ ...window.location, reload: locationReload })
      const fetchMock = vi.fn().mockResolvedValue({ ok: true })
      vi.stubGlobal('fetch', fetchMock)
      window.sessionStorage.clear()
      try {
        expect(await staleBundle.reload()).toBe(true)
        expect(await staleBundle.reload()).toBe(false) // inside the window
        expect(locationReload).toHaveBeenCalledOnce()

        window.sessionStorage.clear()
        fetchMock.mockResolvedValue({ ok: false }) // the server does not serve the app
        expect(await staleBundle.reload()).toBe(false)
        expect(locationReload).toHaveBeenCalledOnce()
      } finally {
        vi.unstubAllGlobals()
        window.sessionStorage.clear()
      }
    })
  })

  // The setAnonymousAdmin stub is not Scout's answer.
  test('serverSessionKnown is set only by an answer from Scout', async () => {
    const store = useSessionStore()
    expect(store.serverSessionKnown).toBe(false)
    store.setAnonymousAdmin()
    expect(store.serverSessionKnown).toBe(false)
    await store.fetchSession(createMockAdapter())
    expect(store.serverSessionKnown).toBe(true)

    store.setAnonymousAdmin()
    expect(store.serverSessionKnown).toBe(false)
    const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {})
    await store.fetchSession(createMockAdapter({ getSession: vi.fn().mockRejectedValue(new Error('down')) }))
    errorSpy.mockRestore()
    expect(store.serverSessionKnown).toBe(true)
    expect(store.isAdmin).toBe(false)

    store.$reset()
    expect(store.serverSessionKnown).toBe(false)
  })

  test('$reset clears all state back to initial', () => {
    const store = useSessionStore()
    store.setAnonymousAdmin()
    expect(store.isAdmin).toBe(true)
    store.$reset()
    expect(store.isAdmin).toBeNull()
    expect(store.user).toBe('')
    expect(store.groups).toEqual([])
    expect(store.groupsHash).toBe('')
    expect(store.loading).toBe(false)
    expect(store.error).toBeNull()
  })

  test('fetchSession is idempotent when loading', async () => {
    const store = useSessionStore()
    const getSessionFn = vi.fn().mockImplementation(
      () => new Promise(resolve => setTimeout(() => resolve({
        user: 'user@example.com',
        groups: ['group1'],
        isAdmin: false,
        groupsHash: 'def456',
      }), 50)),
    )
    const adapter = createMockAdapter({ getSession: getSessionFn })

    // Start first call (will set loading = true)
    const p1 = store.fetchSession(adapter)
    // Second call while first is loading -- should be skipped
    const p2 = store.fetchSession(adapter)
    await Promise.all([p1, p2])

    // getSession should only be called once
    expect(getSessionFn).toHaveBeenCalledTimes(1)
  })

  test('fetchSession with non-admin response sets isAdmin = false', async () => {
    const store = useSessionStore()
    const adapter = createMockAdapter({
      getSession: vi.fn().mockResolvedValue({
        user: 'viewer@example.com',
        groups: ['readonly'],
        isAdmin: false,
        groupsHash: 'xyz789',
      }),
    })
    await store.fetchSession(adapter)
    expect(store.user).toBe('viewer@example.com')
    expect(store.groups).toEqual(['readonly'])
    expect(store.isAdmin).toBe(false)
    expect(store.groupsHash).toBe('xyz789')
  })
})

describe('sessionStore periodic timer', () => {
  beforeEach(() => {
    vi.useFakeTimers()
  })

  afterEach(() => {
    // Ensure timer is stopped to avoid test pollution
    const store = useSessionStore()
    store.stopPeriodicSession()
    vi.useRealTimers()
  })

  test('startPeriodicSession calls fetchSession immediately', async () => {
    const store = useSessionStore()
    const adapter = createMockAdapter()
    store.startPeriodicSession(adapter)

    // fetchSession should have been called (immediate first check)
    expect(adapter.getSession).toHaveBeenCalledTimes(1)
  })

  test('startPeriodicSession calls fetchSession after interval', async () => {
    const store = useSessionStore()
    const adapter = createMockAdapter()
    store.startPeriodicSession(adapter)

    // Initial call
    expect(adapter.getSession).toHaveBeenCalledTimes(1)

    // Advance past one interval (async version for proper microtask handling)
    await vi.advanceTimersByTimeAsync(SESSION_CHECK_INTERVAL_MS)

    expect(adapter.getSession).toHaveBeenCalledTimes(2)
  })

  test('stopPeriodicSession stops the timer', async () => {
    const store = useSessionStore()
    const adapter = createMockAdapter()
    store.startPeriodicSession(adapter)

    expect(adapter.getSession).toHaveBeenCalledTimes(1)

    store.stopPeriodicSession()
    await vi.advanceTimersByTimeAsync(SESSION_CHECK_INTERVAL_MS * 3)

    // No additional calls after stop
    expect(adapter.getSession).toHaveBeenCalledTimes(1)
  })

  test('$reset stops periodic timer', async () => {
    const store = useSessionStore()
    const adapter = createMockAdapter()
    store.startPeriodicSession(adapter)

    // Allow the immediate fetchSession promise to resolve
    await vi.advanceTimersByTimeAsync(0)

    store.$reset()
    await vi.advanceTimersByTimeAsync(SESSION_CHECK_INTERVAL_MS * 3)

    // Only the initial call, no periodic calls after $reset
    expect(adapter.getSession).toHaveBeenCalledTimes(1)
    expect(store.isAdmin).toBeNull()
  })

  test('startPeriodicSession is idempotent (double call cleans previous timer)', async () => {
    const store = useSessionStore()
    const adapter = createMockAdapter()

    store.startPeriodicSession(adapter)
    // Allow the first fetchSession to complete (clears loading guard)
    await vi.advanceTimersByTimeAsync(0)

    store.startPeriodicSession(adapter)

    // Two immediate calls (one per start, loading guard cleared between them)
    expect(adapter.getSession).toHaveBeenCalledTimes(2)

    // Advance past one interval -- should only get ONE additional call (not two timers)
    await vi.advanceTimersByTimeAsync(SESSION_CHECK_INTERVAL_MS)

    // 2 immediate + 1 periodic = 3 (not 4)
    expect(adapter.getSession).toHaveBeenCalledTimes(3)
  })
})

// -----------------------------------------------------------------
// Seat state tests
// -----------------------------------------------------------------

describe('sessionStore seat state', () => {
  test('$reset clears the seat counts', async () => {
    const store = useSessionStore()
    await store.fetchSession(createMockAdapter())
    store.$reset()

    expect(store.currentSeats).toBe(0)
    expect(store.maxSeats).toBe(0)
  })

  test('fetchSession populates currentSeats and maxSeats', async () => {
    const store = useSessionStore()
    const adapter = createMockAdapter()
    await store.fetchSession(adapter)

    expect(store.currentSeats).toBe(5)
    expect(store.maxSeats).toBe(10)
  })

  test('announcements come with the session, survive a failed poll and go with an answer without them', async () => {
    const store = useSessionStore()
    const announcements = [{ id: 'a', text: 'A.', link: null, important: false }]
    const answer = { user: 'root@example.com', groups: [], isAdmin: true, groupsHash: 'h', groupsFromObject: false }
    const getSession = vi.fn()
      .mockResolvedValueOnce({ ...answer, announcements })
      .mockRejectedValueOnce(new ConnectError('down', Code.Unavailable))
      .mockResolvedValue(answer)
    const adapter = createMockAdapter({ getSession })
    await store.fetchSession(adapter)
    expect(store.announcements).toEqual(announcements)
    await store.fetchSession(adapter)
    expect(store.announcements).toEqual(announcements)
    await store.fetchSession(adapter)
    expect(store.announcements).toEqual([])
  })

  test('fetchSession handles missing seat data gracefully (old Scout)', async () => {
    const store = useSessionStore()
    const adapter = createMockAdapter({
      getSession: vi.fn().mockResolvedValue({
        user: 'user@example.com',
        groups: ['group1'],
        isAdmin: false,
        groupsHash: 'hash1',
        // No seat fields -- old Scout version
      }),
    })
    await store.fetchSession(adapter)

    // Should default to 0 via nullish coalescing
    expect(store.currentSeats).toBe(0)
    expect(store.maxSeats).toBe(0)
  })
})
