/**
 * seatStore.ts — the hub's seats as the UI sees them: who holds one and with
 * what (ListSeats), users an admin has blocked
 * (ListBlockedUsers), and whether this browser lost its seat.
 *
 * The seat guard interceptor (services/adapters/grpcWeb-guards.ts) calls
 * handleSeatBlocked when GetSession reports no free seat, any call says that an
 * administrator freed theirs or blocked them, or the guard refuses the user over
 * UserGroups (no object where one is required, or an invalid
 * one); SeatBlockedOverlay shows it. The seat counts stay in sessionStore: they
 * are GetSession's answer.
 */
import { defineStore } from 'pinia'
import { ref } from 'vue'
import type { ScoutClientAdapter } from '@/services/adapters/types'
import { hubErrorText } from '@/enterprise/lib/hubError'
import type { BlockedUserInfo, HeldUserInfo, SeatInfo } from '@/enterprise/services/adapters/types-licensing'

/**
 * Why this browser is kept out: no free seat, an administrator freed this
 * person's seat (for a few minutes), an admin's block, no UserGroups object
 * where the hub requires one, or an invalid one.
 */
export type SeatBlockReason = 'exhausted' | 'released' | 'blocked' | 'no-groups' | 'invalid-groups'

export const useSeatStore = defineStore('seat', () => {
  /** Who holds a seat (ListSeats); null before the first answer. */
  const seats = ref<SeatInfo[] | null>(null)
  /** Seats allowed, of the same answer; 0 = unlimited. */
  const seatLimit = ref(0)
  /** Whose seat was freed and who cannot take one again yet, of the same answer. */
  const heldUsers = ref<HeldUserInfo[]>([])
  const seatsError = ref<string | null>(null)
  /** Blocked users from ListBlockedUsers RPC (NOT from GetSessionResponse) */
  const blockedUsers = ref<BlockedUserInfo[]>([])
  /** Why the last read of blockedUsers failed; null when it did not. */
  const blockedUsersError = ref<string | null>(null)
  /** Set by the seat guard interceptor on GetSession seat exhaustion or admin block. */
  const seatBlocked = ref(false)
  /** Why the browser is kept out (SeatBlockReason). */
  const seatBlockReason = ref<SeatBlockReason | null>(null)
  /** How many seats were taken when there was none free; null when the hub did not say. */
  const seatsTaken = ref<{ occupied: number; limit: number } | null>(null)

  /** Read who holds a seat. Admin-only. A failure keeps the last list and says why. */
  async function fetchSeats(adapter: ScoutClientAdapter): Promise<void> {
    if (!adapter.listSeats) return
    try {
      const list = await adapter.listSeats()
      seats.value = list.seats
      seatLimit.value = list.maxSeats
      heldUsers.value = list.held
      seatsError.value = null
    } catch (err) {
      seatsError.value = hubErrorText(err)
    }
  }

  /**
   * Fetch blocked users via ListBlockedUsers RPC.
   * Admin-only: non-admin calls return PermissionDenied from the server. A
   * failure keeps the last list and says why.
   */
  async function fetchBlockedUsers(adapter: ScoutClientAdapter): Promise<void> {
    if (!adapter.listBlockedUsers) return
    try {
      blockedUsers.value = await adapter.listBlockedUsers()
      blockedUsersError.value = null
    } catch (err) {
      blockedUsersError.value = hubErrorText(err)
    }
  }

  /**
   * Called by the seat guard interceptor; drives SeatBlockedOverlay. message is
   * the hub's own: "no available seats (10/10 active) …" (VorPilot Server
   * oidc/seats.go, SeatError).
   */
  function handleSeatBlocked(reason: SeatBlockReason, message = ''): void {
    const taken = /\((\d+)\/(\d+) active\)/.exec(message)
    seatsTaken.value = taken ? { occupied: Number(taken[1]), limit: Number(taken[2]) } : null
    seatBlocked.value = true
    seatBlockReason.value = reason
  }

  /** Clear seat block state (the hub lets this person in again). */
  function clearSeatBlock(): void {
    seatBlocked.value = false
    seatBlockReason.value = null
    seatsTaken.value = null
  }

  function $reset(): void {
    seats.value = null
    seatLimit.value = 0
    heldUsers.value = []
    seatsError.value = null
    blockedUsers.value = []
    blockedUsersError.value = null
    clearSeatBlock()
  }

  return {
    seats, seatLimit, heldUsers, seatsError,
    blockedUsers, blockedUsersError, seatBlocked, seatBlockReason, seatsTaken,
    fetchSeats, fetchBlockedUsers, handleSeatBlocked, clearSeatBlock,
    $reset,
  }
})
