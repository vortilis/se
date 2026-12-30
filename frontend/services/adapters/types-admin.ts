/**
 * types-admin.ts — Admins area settings.
 *
 * Mirrors scout.v1.HubAdminService.ListGlobalVariables: an allowlist of typed
 * environment variables of the hub Scout replica that answered, with the
 * effective value and the Scout default. Admins only, VorPilot Server:
 * the adapter has `admin` only as an adapter part of a Server extension.
 */

declare module '@/services/adapters/types' {
  interface ScoutClientAdapter {
    /** HubAdminService.ListGlobalVariables — Admins area settings. */
    readonly admin?: AdminSettingsAdapter
  }
}

/** What a value may look like; Scout never shows a free-form string. */
export type GlobalVariableKind = 'duration' | 'int' | 'bool' | 'enum' | 'group-list' | 'identifier'

export interface GlobalVariable {
  name: string
  group: string
  description: string
  /** A kind newer than this client arrives as its raw string. */
  kind: GlobalVariableKind | string
  important: boolean
  /** Allowed values of an enum. */
  allowedValues: string[]
  /** As the loader reads it ("5m0s", "50", "admins,devops"); may be empty. */
  value: string
  /** Scout's value when the variable is not set; empty if unknown. */
  defaultValue: string
  inEnvironment: boolean
  /** Set, but the effective value differs: clamped or not parsed. */
  adjusted: boolean
}

export interface GlobalVariables {
  variables: GlobalVariable[]
  /** Pod name of the replica that answered. */
  replica: string
}

/** Whether a user needs a UserGroups object to sign in. */
export type UserGroupsSignInMode = 'any' | 'object-required'

/** Who may sign in on a hub with UserGroups: a default and per-user entries. */
export interface UserGroupsSignIn {
  defaultMode: UserGroupsSignInMode
  /** Keyed by user name, trimmed and lower case. */
  users: Record<string, UserGroupsSignInMode>
}

export interface UserGroupsSignInState {
  /** UserGroups are on (scout.userGroups.enabled); off, the policy has no effect. */
  userGroupsEnabled: boolean
  /** The policy document's revision, for the next write. */
  revision: string
  signIn: UserGroupsSignIn
  /** The signed-in admin has a UserGroups object of their own. */
  callerHasObject: boolean
  /**
   * Why the stored section is refused, empty when it reads. Meanwhile everyone
   * without an object is kept out, and signIn is the default to save over it.
   */
  invalidSection: string
}

/** Errors propagate as ConnectError (PermissionDenied for a non-admin). */
export interface AdminSettingsAdapter {
  listGlobalVariables(): Promise<GlobalVariables>
  /** HubAdminService.GetUserGroupsSignIn. */
  getUserGroupsSignIn(): Promise<UserGroupsSignInState>
  /**
   * HubAdminService.SetUserGroupsSignIn: Aborted when the policy moved,
   * FailedPrecondition when it would keep the caller out or UserGroups are off.
   * Resolves to the new revision.
   */
  setUserGroupsSignIn(signIn: UserGroupsSignIn, expectedRevision: string): Promise<string>
}
