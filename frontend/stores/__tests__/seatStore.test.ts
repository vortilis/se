/**
 * seatStore.test.ts -- the licensed hub's seat state: the seat block
 * set by the seat guard interceptor, and the blocked users from
 * ListBlockedUsers.
 */

import { describe, test, expect, vi } from 'vitest'
import { Code, ConnectError } from '@connectrpc/connect'
import { useSeatStore } from '../seatStore'
import type { ScoutClientAdapter } from '@/services/adapters/types'

function adapterWith(listBlockedUsers: ScoutClientAdapter['listBlockedUsers']): ScoutClientAdapter {
  return { listBlockedUsers } as ScoutClientAdapter
}

describe('seatStore', () => {
  test('handleSeatBlocked sets seatBlocked and reason', () => {
    const store = useSeatStore()
    expect(store.seatBlocked).toBe(false)
    expect(store.seatBlockReason).toBeNull()

    store.handleSeatBlocked('exhausted')
    expect(store.seatBlocked).toBe(true)
    expect(store.seatBlockReason).toBe('exhausted')

    store.$reset()
    store.handleSeatBlocked('blocked')
    expect(store.seatBlocked).toBe(true)
    expect(store.seatBlockReason).toBe('blocked')
  })

  test('clearSeatBlock resets seatBlocked and reason', () => {
    const store = useSeatStore()
    store.handleSeatBlocked('exhausted')
    store.clearSeatBlock()
    expect(store.seatBlocked).toBe(false)
    expect(store.seatBlockReason).toBeNull()
  })

  test('$reset clears all seat state', () => {
    const store = useSeatStore()
    store.handleSeatBlocked('blocked')
    store.blockedUsers = [{ email: 'b@example.com', blockedAtUnix: 1, blockedBy: 'root@example.com' }]
    store.blockedUsersError = 'offline'
    store.$reset()
    expect(store.seatBlocked).toBe(false)
    expect(store.seatBlockReason).toBeNull()
    expect(store.blockedUsers).toEqual([])
    expect(store.blockedUsersError).toBeNull()
  })

  test('fetchBlockedUsers populates blockedUsers as BlockedUserInfo[]', async () => {
    const store = useSeatStore()
    await store.fetchBlockedUsers(adapterWith(vi.fn().mockResolvedValue([
      { email: 'blocked@example.com', blockedAtUnix: 1000, blockedBy: 'root@example.com' },
    ])))
    expect(store.blockedUsers).toEqual([
      { email: 'blocked@example.com', blockedAtUnix: 1000, blockedBy: 'root@example.com' },
    ])
  })

  test('a failed fetchBlockedUsers keeps the list and says why, until one succeeds', async () => {
    const store = useSeatStore()
    const eve = { email: 'eve@example.com', blockedAtUnix: 1000, blockedBy: '' }
    store.blockedUsers = [eve]
    await store.fetchBlockedUsers(adapterWith(vi.fn().mockRejectedValue(new ConnectError('the policy is not loaded yet', Code.Unavailable))))
    expect(store.blockedUsers).toEqual([eve])
    expect(store.blockedUsersError).toBe('The policy is not loaded yet')
    await store.fetchBlockedUsers(adapterWith(vi.fn().mockResolvedValue([])))
    expect(store.blockedUsers).toEqual([])
    expect(store.blockedUsersError).toBeNull()
  })

  test('fetchBlockedUsers returns early if adapter.listBlockedUsers is undefined', async () => {
    const store = useSeatStore()
    store.blockedUsers = [{ email: 'existing@example.com', blockedAtUnix: 100, blockedBy: '' }]
    await store.fetchBlockedUsers(adapterWith(undefined))
    expect(store.blockedUsers).toEqual([
      { email: 'existing@example.com', blockedAtUnix: 100, blockedBy: '' },
    ])
  })
})
