/**
 * sessionStore.identityRecover.test.ts -- the store reopens the
 * catalog streams when the session's groups change.
 *
 * Tests cover:
 * - Dispatch rules: vorp:connection-recover (reason 'identity') only when a
 *   successful GetSession reports a groupsHash different from the last known
 *   one; never on the first answer, an unchanged hash, an error or an adapter
 *   without getSession
 * - The known hash survives a failed fetch and is cleared by $reset /
 *   setAnonymousAdmin; '' is a real hash, not "unknown"
 * - Dispatch happens after fetchSession completes (loading already false)
 * - The store's own recover listener ignores 'identity' (no refetch loop) but
 *   still refetches on 'visible'
 */

import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { useSessionStore, SESSION_CHECK_INTERVAL_MS } from '../sessionStore'
import type { ScoutClientAdapter } from '@/services/adapters/types'
import type { ConnectionRecoverDetail } from '@/composables/useNetworkState'

type SessionAnswer = Awaited<ReturnType<NonNullable<ScoutClientAdapter['getSession']>>>

function answer(groupsHash: string): SessionAnswer {
  return { user: 'viewer@example.com', groups: ['g'], isAdmin: false, groupsHash } as SessionAnswer
}

/** Adapter whose GetSession answers come from the given queue, in order.
 *  An Error entry makes that call reject. */
function adapterAnswering(...answers: (string | Error)[]): ScoutClientAdapter {
  const getSession = vi.fn()
  for (const a of answers) {
    if (a instanceof Error) getSession.mockRejectedValueOnce(a)
    else getSession.mockResolvedValueOnce(answer(a))
  }
  return { getSession } as unknown as ScoutClientAdapter
}

describe('sessionStore — identity recover', () => {
  const listeners: Map<string, EventListener[]> = new Map()
  let dispatched: CustomEvent<ConnectionRecoverDetail>[] = []
  /** Store state observed at the moment each event was dispatched. */
  let atDispatch: { loading: boolean; groupsHash: string }[] = []

  beforeEach(() => {
    listeners.clear()
    dispatched = []
    atDispatch = []
    // Capture listeners instead of registering them on the real window: every
    // test builds a fresh pinia, and stores from earlier tests would otherwise
    // keep reacting to the events dispatched here.
    vi.spyOn(window, 'addEventListener').mockImplementation((type, listener) => {
      if (!listeners.has(type)) listeners.set(type, [])
      listeners.get(type)!.push(listener as EventListener)
    })
    // Synchronous delivery to the captured listeners, like the real dispatchEvent.
    vi.spyOn(window, 'dispatchEvent').mockImplementation((event) => {
      if (event.type === 'vorp:connection-recover') {
        dispatched.push(event as CustomEvent<ConnectionRecoverDetail>)
        const store = useSessionStore()
        atDispatch.push({ loading: store.loading, groupsHash: store.groupsHash })
      }
      for (const l of listeners.get(event.type) ?? []) l(event)
      return true
    })
    vi.spyOn(console, 'log').mockImplementation(() => {})
    vi.spyOn(console, 'error').mockImplementation(() => {})
    vi.spyOn(console, 'warn').mockImplementation(() => {})
  })

  afterEach(() => {
    useSessionStore().stopPeriodicSession()
    vi.restoreAllMocks()
  })

  describe('dispatch rules', () => {
    test('first answer does not dispatch', async () => {
      const store = useSessionStore()
      await store.fetchSession(adapterAnswering('h1'))
      expect(store.groupsHash).toBe('h1')
      expect(dispatched).toHaveLength(0)
    })

    test('an unchanged hash does not dispatch', async () => {
      const store = useSessionStore()
      const adapter = adapterAnswering('h1', 'h1', 'h1')
      await store.fetchSession(adapter)
      await store.fetchSession(adapter)
      await store.fetchSession(adapter)
      expect(dispatched).toHaveLength(0)
    })

    test('a changed hash dispatches reason identity exactly once', async () => {
      const store = useSessionStore()
      const adapter = adapterAnswering('h1', 'h2', 'h2')
      await store.fetchSession(adapter)
      await store.fetchSession(adapter)
      await store.fetchSession(adapter)
      expect(dispatched).toHaveLength(1)
      expect(dispatched[0].type).toBe('vorp:connection-recover')
      expect(dispatched[0].detail).toEqual({ reason: 'identity' })
    })

    test('dispatches after fetchSession completes, with the new hash in place', async () => {
      const store = useSessionStore()
      const adapter = adapterAnswering('h1', 'h2')
      await store.fetchSession(adapter)
      await store.fetchSession(adapter)
      // loading must already be false: listeners that fetch would otherwise
      // hit the loading guard and be dropped.
      expect(atDispatch).toEqual([{ loading: false, groupsHash: 'h2' }])
    })

    test('a failed fetch neither dispatches nor forgets the known hash', async () => {
      const store = useSessionStore()
      const adapter = adapterAnswering('h1', new Error('down'), 'h1', new Error('down'), 'h2')
      await store.fetchSession(adapter) // h1 known
      await store.fetchSession(adapter) // error
      expect(dispatched).toHaveLength(0)
      await store.fetchSession(adapter) // h1 again — same as the last real answer
      expect(dispatched).toHaveLength(0)
      await store.fetchSession(adapter) // error
      await store.fetchSession(adapter) // h2 — compared against h1, not the error
      expect(dispatched).toHaveLength(1)
    })

    test('an error before any answer leaves the hash unknown', async () => {
      const store = useSessionStore()
      const adapter = adapterAnswering(new Error('down'), 'h1')
      await store.fetchSession(adapter)
      await store.fetchSession(adapter)
      expect(dispatched).toHaveLength(0)
    })

    test("'' is a known hash, not the absence of one", async () => {
      const store = useSessionStore()
      const toNone = adapterAnswering('h1', '')
      await store.fetchSession(toNone)
      await store.fetchSession(toNone)
      expect(dispatched).toHaveLength(1)

      store.$reset()
      dispatched = []
      const fromNone = adapterAnswering('', 'h1')
      await store.fetchSession(fromNone)
      await store.fetchSession(fromNone)
      expect(dispatched).toHaveLength(1)
    })

    test('$reset clears the known hash', async () => {
      const store = useSessionStore()
      const adapter = adapterAnswering('h1', 'h2')
      await store.fetchSession(adapter)
      store.$reset()
      await store.fetchSession(adapter)
      expect(dispatched).toHaveLength(0)
    })

    test('setAnonymousAdmin clears the known hash (the stub is not an answer)', async () => {
      const store = useSessionStore()
      const adapter = adapterAnswering('h1', 'h2')
      await store.fetchSession(adapter)
      store.setAnonymousAdmin()
      await store.fetchSession(adapter)
      expect(dispatched).toHaveLength(0)
    })

    test('an adapter without getSession (a wiring fault) never dispatches', async () => {
      const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {})
      const store = useSessionStore()
      const adapter = {} as ScoutClientAdapter
      await store.fetchSession(adapter)
      await store.fetchSession(adapter)
      expect(dispatched).toHaveLength(0)
      errorSpy.mockRestore()
    })
  })

  describe('own recover listener', () => {
    function fire(detail: ConnectionRecoverDetail) {
      window.dispatchEvent(new CustomEvent('vorp:connection-recover', { detail }))
    }

    test("ignores reason 'identity' — no refetch", async () => {
      vi.useFakeTimers()
      try {
        const store = useSessionStore()
        const adapter = adapterAnswering('h1', 'h1')
        store.startPeriodicSession(adapter)
        await vi.advanceTimersByTimeAsync(0)
        expect(adapter.getSession).toHaveBeenCalledTimes(1)

        fire({ reason: 'identity' })
        await vi.advanceTimersByTimeAsync(0)

        expect(adapter.getSession).toHaveBeenCalledTimes(1)
      } finally {
        vi.useRealTimers()
      }
    })

    test("still refetches on reason 'visible'", async () => {
      vi.useFakeTimers()
      try {
        const store = useSessionStore()
        const adapter = adapterAnswering('h1', 'h1')
        store.startPeriodicSession(adapter)
        await vi.advanceTimersByTimeAsync(0)

        fire({ reason: 'visible', hiddenMs: 900_000 })
        await vi.advanceTimersByTimeAsync(0)

        expect(adapter.getSession).toHaveBeenCalledTimes(2)
      } finally {
        vi.useRealTimers()
      }
    })

    test('a group change triggers no refetch loop through the store itself', async () => {
      vi.useFakeTimers()
      try {
        const store = useSessionStore()
        const adapter = adapterAnswering('h1', 'h2', 'h3')
        store.startPeriodicSession(adapter)
        await vi.advanceTimersByTimeAsync(0)

        // The periodic tick sees the change; its own 'identity' dispatch is
        // delivered synchronously to this store's listener, which must not
        // turn it into another GetSession.
        await vi.advanceTimersByTimeAsync(SESSION_CHECK_INTERVAL_MS)

        expect(dispatched.map((e) => e.detail.reason)).toEqual(['identity'])
        expect(adapter.getSession).toHaveBeenCalledTimes(2)
      } finally {
        vi.useRealTimers()
      }
    })
  })
})
