/**
 * grpcWeb-admin.ts — Admins area settings over gRPC-Web.
 *
 * Wraps scout.v1.HubAdminService.ListGlobalVariables (leader route,
 * OIDC admin only) and Get/SetUserGroupsSignIn (who may sign
 * in with UserGroups). Errors propagate unchanged as ConnectError so the page
 * can tell PermissionDenied, Aborted and FailedPrecondition from the rest.
 */
import type { Client } from '@connectrpc/connect'
import {
  UserGroupsSignInMode as ProtoSignInMode,
  type GlobalVariable as ProtoVariable,
  type HubAdminService,
  type UserGroupsSignIn as ProtoSignIn,
} from '@/enterprise/gen/scout/v1/hub_admin_pb.js'
import type { AdminSettingsAdapter, GlobalVariable, UserGroupsSignIn, UserGroupsSignInMode } from './types-admin'

export function mapGlobalVariable(v: ProtoVariable): GlobalVariable {
  return {
    name: v.name,
    group: v.group,
    description: v.description,
    kind: v.kind,
    important: v.important,
    allowedValues: [...v.allowedValues],
    value: v.value,
    defaultValue: v.defaultValue,
    inEnvironment: v.inEnvironment,
    adjusted: v.adjusted,
  }
}

export function mapSignInMode(mode: ProtoSignInMode): UserGroupsSignInMode {
  return mode === ProtoSignInMode.OBJECT_REQUIRED ? 'object-required' : 'any'
}

export function toProtoSignInMode(mode: UserGroupsSignInMode): ProtoSignInMode {
  return mode === 'object-required' ? ProtoSignInMode.OBJECT_REQUIRED : ProtoSignInMode.ANY
}

export function mapSignIn(signIn: ProtoSignIn | undefined): UserGroupsSignIn {
  const users: Record<string, UserGroupsSignInMode> = {}
  for (const [user, mode] of Object.entries(signIn?.users ?? {})) users[user] = mapSignInMode(mode)
  return { defaultMode: mapSignInMode(signIn?.defaultMode ?? ProtoSignInMode.ANY), users }
}

/** Build the adapter block; the client resolves lazily per call. */
export function createGrpcWebAdmin(client: () => Client<typeof HubAdminService>): AdminSettingsAdapter {
  return {
    async listGlobalVariables() {
      const r = await client().listGlobalVariables({})
      return { variables: r.variables.map(mapGlobalVariable), replica: r.replica }
    },
    async getUserGroupsSignIn() {
      const r = await client().getUserGroupsSignIn({})
      return {
        userGroupsEnabled: r.userGroupsEnabled, revision: r.revision, signIn: mapSignIn(r.signIn),
        callerHasObject: r.callerHasObject, invalidSection: r.invalidSection,
      }
    },
    async setUserGroupsSignIn(signIn, expectedRevision) {
      const users: Record<string, ProtoSignInMode> = {}
      for (const [user, mode] of Object.entries(signIn.users)) users[user] = toProtoSignInMode(mode)
      const r = await client().setUserGroupsSignIn({
        expectedRevision,
        signIn: { defaultMode: toProtoSignInMode(signIn.defaultMode), users },
      })
      return r.revision
    },
  }
}
