/**
 * grpcWeb-kube-access.ts — kubectl access through the hub over gRPC-Web.
 *
 * Wraps scout.v1.KubeAccessService (leader route) and maps it to
 * types-kube-access.ts. Errors propagate unchanged as ConnectError: callers
 * tell Unimplemented (no kubectl access on this hub), Aborted (the policy
 * revision moved) and the rest apart by code.
 */
import type { Client } from '@connectrpc/connect'
import { timestampDate, type Timestamp } from '@bufbuild/protobuf/wkt'
import {
  KubectlMode as ProtoMode,
  LeaseRenewalMode as ProtoRenewal,
  type KubeAccessService,
  type KubeToken as ProtoToken,
  type KubectlPolicy as ProtoPolicy,
  type KubectlRule as ProtoRule,
} from '@/enterprise/gen/scout/v1/kube_access_pb.js'
import { mapClusterProvider } from '@/services/adapters/grpcWeb-mappers-core'
import type {
  KubeAccessAdapter,
  KubeLeaseRenewal,
  KubeToken,
  KubectlMode,
  KubectlPolicy,
  KubectlRule,
} from './types-kube-access'

function millis(timestamp: Timestamp | undefined): number {
  return timestamp ? timestampDate(timestamp).getTime() : 0
}

/** Unknown (newer than this client) → `unknown`. */
export function mapKubectlMode(mode: number): KubectlMode {
  switch (mode) {
    case ProtoMode.OFF:
      return 'off'
    case ProtoMode.ADMIN_ONLY:
      return 'admin-only'
    case ProtoMode.GROUPS:
      return 'groups'
    case ProtoMode.ALL_AUTHENTICATED:
      return 'all-authenticated'
    default:
      return 'unknown'
  }
}

/** `unknown` goes out as UNSPECIFIED, which Scout rejects with InvalidArgument. */
export function toProtoKubectlMode(mode: KubectlMode): ProtoMode {
  switch (mode) {
    case 'off':
      return ProtoMode.OFF
    case 'admin-only':
      return ProtoMode.ADMIN_ONLY
    case 'groups':
      return ProtoMode.GROUPS
    case 'all-authenticated':
      return ProtoMode.ALL_AUTHENTICATED
    default:
      return ProtoMode.UNSPECIFIED
  }
}

export function mapKubectlRule(rule: ProtoRule | undefined): KubectlRule {
  return { mode: mapKubectlMode(rule?.mode ?? ProtoMode.UNSPECIFIED), groups: [...(rule?.groups ?? [])] }
}

/** Groups go out only for `groups`: Scout rejects groups with any other mode. */
export function toProtoRule(rule: KubectlRule): { mode: ProtoMode; groups: string[] } {
  return { mode: toProtoKubectlMode(rule.mode), groups: rule.mode === 'groups' ? [...rule.groups] : [] }
}

export function mapKubeToken(token: ProtoToken | undefined): KubeToken {
  return {
    id: token?.id ?? '',
    user: token?.user ?? '',
    label: token?.label ?? '',
    createdAt: millis(token?.createdAt),
    expiresAt: millis(token?.expiresAt),
    lastUsedAt: millis(token?.lastUsedAt),
    lastUsedIp: token?.lastUsedIp ?? '',
    lastUsedUserAgent: token?.lastUsedUserAgent ?? '',
    leaseExpiresAt: millis(token?.leaseExpiresAt),
    groupsFromObject: token?.groupsFromObject ?? false,
    kubectlDisabled: token?.kubectlDisabled ?? false,
  }
}

export function mapKubectlPolicy(policy: ProtoPolicy | undefined): KubectlPolicy {
  const overrides: Record<string, KubectlRule> = {}
  for (const [id, rule] of Object.entries(policy?.overrides ?? {})) overrides[id] = mapKubectlRule(rule)
  return {
    directDefault: mapKubectlRule(policy?.directDefault),
    agentDefault: mapKubectlRule(policy?.agentDefault),
    overrides,
    leaseHours: policy?.leaseHours ?? 0,
    idleDays: policy?.idleDays ?? 0,
    maxLifetimeDays: policy?.maxLifetimeDays ?? 0,
    contextPrefix: policy?.contextPrefix ?? '',
    leaseRenewalDefault: mapLeaseRenewal(policy?.leaseRenewalDefault ?? ProtoRenewal.UNSPECIFIED),
    leaseRenewalUsers: Object.fromEntries(
      Object.entries(policy?.leaseRenewalUsers ?? {}).map(([user, mode]) => [user, mapLeaseRenewal(mode)]),
    ),
  }
}

/** Anything but KUBECTL_USE (UNSPECIFIED, a newer mode) reads as `sign-in`. */
export function mapLeaseRenewal(mode: number): KubeLeaseRenewal {
  return mode === ProtoRenewal.KUBECTL_USE ? 'kubectl-use' : 'sign-in'
}

export function toProtoLeaseRenewal(mode: KubeLeaseRenewal): ProtoRenewal {
  return mode === 'kubectl-use' ? ProtoRenewal.KUBECTL_USE : ProtoRenewal.SIGN_IN
}

/** Build the adapter block; the client resolves lazily per call. */
export function createGrpcWebKubeAccess(client: () => Client<typeof KubeAccessService>): KubeAccessAdapter {
  return {
    async issueToken(label) {
      const r = await client().issueKubeToken({ label })
      return { token: r.token, info: mapKubeToken(r.info) }
    },

    async listKubeconfigClusters() {
      const r = await client().listKubeconfigClusters({})
      return {
        clusters: r.clusters.map(c => ({
          clusterId: c.clusterId,
          cid: c.cid,
          displayName: c.displayName,
          provider: mapClusterProvider(c.provider),
        })),
        unsupported: r.unsupported.map(u => ({ clusterId: u.clusterId, displayName: u.displayName, reason: u.reason })),
        caBundle: r.caBundle,
        contextPrefix: r.contextPrefix,
      }
    },

    async listMyTokens() {
      const r = await client().listMyKubeTokens({})
      return { tokens: r.tokens.map(mapKubeToken), leaseExpiresAt: millis(r.leaseExpiresAt) }
    },

    async revokeMyToken(id) {
      await client().revokeMyKubeToken({ id })
    },

    async listTokens() {
      const r = await client().listKubeTokens({})
      return r.tokens.map(mapKubeToken)
    },

    async revokeUserTokens(user) {
      const r = await client().revokeUserKubeTokens({ user })
      return r.revoked
    },

    async resetLeases(target) {
      await client().resetKubeLeases('all' in target ? { all: true } : { user: target.user })
    },

    async extendLease(user) {
      const r = await client().extendKubeLease({ user })
      return millis(r.leaseExpiresAt)
    },

    async getPolicy() {
      const r = await client().getKubectlPolicy({})
      return {
        revision: r.revision,
        policy: mapKubectlPolicy(r.policy),
        leaseCapHours: r.leaseCapHours,
        unreadable: r.unreadable,
        clusters: r.clusters.map(row => ({
          clusterId: row.clusterId,
          displayName: row.displayName,
          provider: mapClusterProvider(row.provider),
          rule: mapKubectlRule(row.rule),
          explicit: row.explicit,
          unsupported: row.unsupported,
          unsupportedReason: row.unsupportedReason,
        })),
      }
    },

    async setPolicy(policy, expectedRevision) {
      const overrides: Record<string, { mode: ProtoMode; groups: string[] }> = {}
      for (const [id, rule] of Object.entries(policy.overrides)) overrides[id] = toProtoRule(rule)
      const r = await client().setKubectlPolicy({
        policy: {
          directDefault: toProtoRule(policy.directDefault),
          agentDefault: toProtoRule(policy.agentDefault),
          overrides,
          leaseHours: policy.leaseHours,
          idleDays: policy.idleDays,
          maxLifetimeDays: policy.maxLifetimeDays,
          contextPrefix: policy.contextPrefix,
          leaseRenewalDefault: toProtoLeaseRenewal(policy.leaseRenewalDefault),
          leaseRenewalUsers: Object.fromEntries(
            Object.entries(policy.leaseRenewalUsers).map(([user, mode]) => [user, toProtoLeaseRenewal(mode)]),
          ),
        },
        expectedRevision,
      })
      return r.revision
    },
  }
}
