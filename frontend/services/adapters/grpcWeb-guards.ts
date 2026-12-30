/**
 * grpcWeb-guards.ts — the hub's seat guard, a Connect-ES interceptor.
 *
 * It follows the core's auth-failure interceptor, before this extension's
 * replica affinity (adapterParts.ts seInterceptors, extensions/types.ts
 * transportInterceptors):
 *   auth (core) → seat guard → cluster affinity (grpcWeb-affinity.ts)
 * There is no license guard: a hub without a license works too, for up to 10
 * people at a time.
 */

import { Code, ConnectError } from '@connectrpc/connect'
import type { Interceptor } from '@connectrpc/connect'
import { methodNameOf } from '@/services/adapters/grpcWeb-interceptors'
import type { GetSessionResponse } from '@/enterprise/gen/scout/v1/hub_session_pb.js'
import type { SeatBlockReason } from '@/enterprise/stores/seatStore'

const GET_SESSION = 'scout.v1.HubSessionService/GetSession'

/**
 * gRPC method paths that bypass the seat guard: what tells a user without a
 * seat where they stand, and what an administrator without one makes room with —
 * the seats and the license.
 */
const SEAT_BYPASS_METHODS = new Set([
  'scout.v1.HubAdminService/ListSeats',
  'scout.v1.HubAdminService/ReleaseSeat',
  'scout.v1.MetaService/SyncDiagnostics',
  GET_SESSION,
  'scout.v1.SystemService/GetVersion',
  'scout.v1.SystemService/GetConfig',
  'scout.v1.LicenseService/Activate',
  'scout.v1.LicenseService/Deactivate',
  'scout.v1.LicenseService/GetStatus',
  'scout.v1.LicenseService/RequestFreeKey',
  'scout.v1.LicenseService/ImportLicense',
])

/**
 * True only for Scout's admin block: its PermissionDenied message is exactly
 * "blocked by admin" (VorPilot Server oidc session.go and stream_gate.go). Kubernetes
 * 403s also arrive as PermissionDenied, and a policy message may contain the
 * same phrase ("Privileged pods are blocked by admin policy"), so the whole
 * message must match.
 */
function isAdminBlock(err: ConnectError): boolean {
  return err.rawMessage.trim().toLowerCase() === 'blocked by admin'
}

/**
 * True for the refusal of a person whose seat an administrator freed (VorPilot
 * Server oidc/access.go, SeatError), matched whole like the admin block. Every call
 * of theirs gets it, so the page need not wait for the next GetSession to say
 * why nothing answers. Not from kubectl access's own calls: those refuse an
 * administrator too, who goes on without a seat (GetSession's `management`).
 */
function isFreedSeat(err: ConnectError, method: string): boolean {
  return !method.startsWith('scout.v1.KubeAccessService/') &&
    /^no available seats: an administrator freed yours; try again in \d+ min$/.test(err.rawMessage.trim())
}

/**
 * The guard's refusals over UserGroups (VorPilot Server oidc/groups_source.go),
 * matched whole like the admin block: no object where the
 * hub requires one, or an invalid one. Every call of the user gets them.
 */
const GROUPS_REFUSALS: Record<string, 'no-groups' | 'invalid-groups'> = {
  'you can sign in once an administrator has set your groups; ask an administrator': 'no-groups',
  'the groups an administrator set for you are invalid; ask an administrator': 'invalid-groups',
}

function groupsRefusal(err: ConnectError): 'no-groups' | 'invalid-groups' | undefined {
  return GROUPS_REFUSALS[err.rawMessage.trim()]
}

/**
 * Creates an interceptor that detects seat-related errors:
 * - GetSession ResourceExhausted("no available seats"): all seats are taken
 *   ('exhausted')
 * - ResourceExhausted that says an administrator freed theirs ('released',
 *   isFreedSeat)
 * - PermissionDenied whose whole message is "blocked by admin": an admin has
 *   blocked this user
 * - PermissionDenied whose whole message is one of the guard's UserGroups
 *   refusals (GROUPS_REFUSALS)
 *
 * Each of them ends without this person's doing — a seat gets free, a block ends,
 * an administrator fixes the object — so the session poll goes on, and the next
 * GetSession that passes lifts the block (onSeatCleared), with no reload. A
 * refusal that comes meanwhile with other words replaces the reason.
 *
 * An administrator without a seat passes GetSession with `management`.
 * No callback: sessionStore holds it and
 * SeatManagementOverlay shows it. The guard only refuses the app's other calls,
 * until a GetSession says they have a seat.
 *
 * @param onSeatBlocked - Called with the reason and the hub's own words.
 * @param onSeatError   - Optional callback for logging/diagnostics.
 * @param onSeatCleared - Optional callback when a block is lifted.
 */
export function createSeatGuardInterceptor(
  onSeatBlocked: (reason: SeatBlockReason, message: string) => void,
  onSeatError?: (code: number, message: string) => void,
  onSeatCleared?: () => void,
): Interceptor {
  /** The hub's words for the block that stands; null without one. */
  let blockedWith: string | null = null
  let managing = false

  const block = (reason: SeatBlockReason, err: ConnectError) => {
    if (blockedWith === err.rawMessage) return
    blockedWith = err.rawMessage
    onSeatBlocked(reason, err.rawMessage)
    onSeatError?.(err.code, err.message)
  }

  return (next) => async (req) => {
    // If already blocked, fast-fail all non-bypass RPCs
    const method = methodNameOf(req.url)
    if ((blockedWith !== null || managing) && !SEAT_BYPASS_METHODS.has(method)) {
      throw new ConnectError('seat blocked', Code.ResourceExhausted)
    }

    try {
      const response = await next(req)
      if (method === GET_SESSION && !response.stream) {
        managing = (response.message as Partial<GetSessionResponse>).management === true
        if (blockedWith !== null) {
          blockedWith = null
          onSeatCleared?.()
        }
      }
      return response
    } catch (err) {
      if (err instanceof ConnectError) {
        // Only an explicit seat denial blocks the whole UI. Other
        // ResourceExhausted errors are operation-local (PF capacity, catalog
        // overflow, upload limits, etc.) and must not sign out the user.
        // See Scout's HandleGetSession in VorPilot Server oidc/session.go.
        if (err.code === Code.ResourceExhausted) {
          if (isFreedSeat(err, method)) block('released', err)
          else if (method === GET_SESSION && err.message.toLowerCase().includes('no available seats')) block('exhausted', err)
        }

        // Admin-blocked user: Scout's PermissionDenied "blocked by admin"
        // (VorPilot Server oidc). Detect from ALL methods including GetSession — that's
        // the primary source (periodic fetchSession). Match the whole message:
        // Scout also returns Kubernetes 403s as PermissionDenied, and a policy
        // denial must stay operation-local instead of locking the whole UI.
        if (err.code === Code.PermissionDenied && isAdminBlock(err)) block('blocked', err)

        // The guard refused the user over UserGroups.
        const refusal = err.code === Code.PermissionDenied ? groupsRefusal(err) : undefined
        if (refusal) block(refusal, err)
      }
      throw err
    }
  }
}
