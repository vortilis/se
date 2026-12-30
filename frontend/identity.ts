/**
 * identity.ts — who uses the app, as this extension knows it: the source
 * behind the open core's useIdentity (extensions/types.ts IdentityFacts).
 *
 * - perUser: Scout runs its own sessions (edition.ts oidcManaged: a
 *   VorPilot Server deployment whose license payload says licensing is
 *   required), known before the user is; null while the deployment is not
 *   known, false where the hub runs no sessions.
 * - user, groups, isAdmin, known: the session store's GetSession answer
 *   (isAdmin is the setAnonymousAdmin stand-in until it comes).
 * - groupsNote: says the groups were set by an administrator when they come
 *   from the user's UserGroups object.
 *
 * Read inside the core's computed refs: reactive through the license and the
 * session stores, which are resolved on each read (the active Pinia at that
 * moment — a cached store would keep a previous app's or test's).
 */
import type { IdentityFacts } from '@/extensions/types'
import { serverEditionFacts } from '@/enterprise/edition'
import { useSessionStore } from '@/enterprise/stores/sessionStore'

/** The user menu's note when the groups come from a UserGroups object. */
export const GROUPS_FROM_OBJECT_NOTE = 'Set by an administrator'

export function seIdentity(): IdentityFacts {
  const { deployment, oidcManaged } = serverEditionFacts()
  const session = useSessionStore()
  return {
    perUser: deployment === null ? null : oidcManaged,
    user: session.user,
    groups: session.groups,
    groupsNote: session.groupsFromObject ? GROUPS_FROM_OBJECT_NOTE : '',
    isAdmin: session.isAdmin,
    known: session.serverSessionKnown,
  }
}
