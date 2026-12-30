/**
 * sessionStore.userChange.test.ts — another person
 * signed in on this browser reloads the page at home before anything reacts —
 * no 'identity' event for the old user's clusters, no session fields of the
 * new user applied. The first answer, the same user, an error, an empty user
 * and setAnonymousAdmin do not reload.
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { setActivePinia, createPinia } from 'pinia'
import { pageReload, useSessionStore } from '../sessionStore'
import type { ScoutClientAdapter } from '@/services/adapters/types'

type SessionAnswer = Awaited<ReturnType<NonNullable<ScoutClientAdapter['getSession']>>>
const answer = (user: string, groupsHash = 'h1'): SessionAnswer =>
  ({ user, groups: ['g'], isAdmin: false, groupsHash }) as SessionAnswer

function adapter(...answers: (SessionAnswer | Error)[]): ScoutClientAdapter {
  const getSession = vi.fn()
  for (const a of answers) {
    if (a instanceof Error) getSession.mockRejectedValueOnce(a)
    else getSession.mockResolvedValueOnce(a)
  }
  return { getSession } as unknown as ScoutClientAdapter
}

describe('sessionStore — user change reloads the page', () => {
  let reload: ReturnType<typeof vi.spyOn>
  let dispatch: ReturnType<typeof vi.spyOn>

  beforeEach(() => {
    setActivePinia(createPinia())
    reload = vi.spyOn(pageReload, 'atHome').mockImplementation(() => {})
    dispatch = vi.spyOn(window, 'dispatchEvent')
    vi.spyOn(console, 'warn').mockImplementation(() => {})
    vi.spyOn(console, 'error').mockImplementation(() => {})
    vi.spyOn(console, 'log').mockImplementation(() => {})
  })
  afterEach(() => vi.restoreAllMocks())

  test('a different user reloads before any identity event or state change', async () => {
    const store = useSessionStore()
    const scout = adapter(answer('qa@example.com', 'h1'), answer('dev@example.com', 'h2'))
    await store.fetchSession(scout)
    await store.fetchSession(scout)
    expect(reload).toHaveBeenCalledTimes(1)
    expect(dispatch).not.toHaveBeenCalled()
    expect(store.user).toBe('qa@example.com')
    expect(store.groupsHash).toBe('h1')
    expect(store.loading).toBe(false)
  })

  test('the first answer, the same user and a failed fetch do not reload', async () => {
    const store = useSessionStore()
    const scout = adapter(answer('qa@example.com'), new Error('boom'), answer('qa@example.com'))
    await store.fetchSession(scout)
    await store.fetchSession(scout)
    await store.fetchSession(scout)
    expect(reload).not.toHaveBeenCalled()
  })

  test('an answer without a user neither reloads nor forgets the known user', async () => {
    const store = useSessionStore()
    const scout = adapter(answer('qa@example.com'), answer(''), answer('dev@example.com'))
    await store.fetchSession(scout)
    await store.fetchSession(scout)
    expect(reload).not.toHaveBeenCalled()
    await store.fetchSession(scout)
    expect(reload).toHaveBeenCalledTimes(1)
  })

  test('setAnonymousAdmin forgets the known user', async () => {
    const store = useSessionStore()
    const scout = adapter(answer('qa@example.com'), answer('dev@example.com'))
    await store.fetchSession(scout)
    store.setAnonymousAdmin()
    await store.fetchSession(scout)
    expect(reload).not.toHaveBeenCalled()
  })
})
