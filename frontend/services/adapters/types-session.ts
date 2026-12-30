/**
 * types-session.ts — the caller's session as Scout's
 * scout.v1.HubSessionService.GetSession answers it. The gRPC-Web adapter has `getSession` only as an
 * adapter part of this extension (adapterParts.ts); Desktop has no sign-in.
 */

declare module '@/services/adapters/types' {
  interface ScoutClientAdapter {
    /** HubSessionService.GetSession — who is signed in, their groups, admin, seats. */
    getSession?(): Promise<SessionInfo>
  }
}

/** The session from HubSessionService.GetSession. */
export interface SessionInfo {
  user: string
  groups: string[]
  isAdmin: boolean
  groupsHash: string
  /**
   * The groups (and so isAdmin) come from the user's UserGroups object,
   * not from the identity provider.
   */
  groupsFromObject: boolean
  /** Current number of active seats (occupied). */
  currentSeats?: number
  /** Seats allowed now, by the license or free without one. 0 = unlimited. */
  maxSeats?: number
  /**
   * An administrator without a seat: every seat is taken, or
   * theirs was freed. For the seat list and the license only.
   */
  management?: boolean
  /**
   * Why `management`, when it is not for want of a free seat: another
   * administrator freed this one's.
   */
  seatHold?: SeatHold
  /** Lines for the top of the page, the first one first. Administrators only. */
  announcements?: Announcement[]
}

/** One line for administrators: a newer version, an announcement. The hub has checked its text and link. */
export interface Announcement {
  id: string
  text: string
  link: { text: string; url: string } | null
  /** It goes before the license warning. */
  important: boolean
}

/** A freed seat that its holder cannot take again yet. */
export interface SeatHold {
  /** When they can (seconds). */
  untilUnix: number
  /** The administrator who freed it; empty when the hub does not know. */
  freedBy: string
}
