/**
 * grpcWeb-session.ts — HubSessionService.GetSession over gRPC-Web: who
 * is signed in, their groups, whether they are an admin, and the hub's seats.
 */
import type { Client } from '@connectrpc/connect'
import type { HubSessionService } from '@/enterprise/gen/scout/v1/hub_session_pb.js'
import type { SessionInfo } from './types-session'

/** Fetch the current session via gRPC-Web -> Scout HubSessionService. */
export async function getSession(
  client: Client<typeof HubSessionService>,
): Promise<SessionInfo> {
  const resp = await client.getSession({})
  return {
    user: resp.user,
    groups: [...resp.groups],
    isAdmin: resp.isAdmin,
    groupsHash: resp.groupsHash,
    groupsFromObject: resp.groupsFromObject,
    // int32 fields default to 0 (no conversion needed).
    currentSeats: resp.currentSeats,
    maxSeats: resp.maxSeats,
    management: resp.management,
    seatHold: resp.seatHold && { untilUnix: Number(resp.seatHold.untilUnix), freedBy: resp.seatHold.freedBy },
    announcements: resp.announcements.map((a) => ({
      id: a.id, text: a.text, important: a.important,
      link: a.linkUrl ? { text: a.linkText, url: a.linkUrl } : null,
    })),
  }
}
