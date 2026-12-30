/**
 * grpcWeb-visibility.ts — cluster visibility policy over gRPC-Web.
 *
 * Wraps scout.v1.ClusterVisibilityService (leader route, OIDC admin only) and
 * maps its rows to types-visibility.ts. Errors propagate unchanged as
 * ConnectError: the store tells PermissionDenied, Aborted (revision moved),
 * Unavailable and the rest apart by code.
 */
import type { Client } from '@connectrpc/connect'
import {
  ClusterVisibilityMode as ProtoMode,
  type ClusterVisibilityDefault as ProtoDefault,
  type ClusterVisibilityEntry as ProtoEntry,
  type ClusterVisibilityPolicy as ProtoPolicy,
  type ClusterVisibilityService,
} from '@/enterprise/gen/scout/v1/cluster_visibility_pb.js'
import { mapClusterProvider } from '@/services/adapters/grpcWeb-mappers-core'
import { mapKubectlRule, toProtoRule } from './grpcWeb-kube-access'
import type {
  ClusterVisibilityAdapter,
  ClusterVisibilityDefault,
  ClusterVisibilityEntry,
  ClusterVisibilityMode,
  ClusterVisibilityPolicy,
} from './types-visibility'

/** Unknown (newer than this client) → UNSPECIFIED, shown as an unknown mode. */
export function mapVisibilityMode(mode: number): ClusterVisibilityMode {
  switch (mode) {
    case ProtoMode.ALL_AUTHENTICATED:
      return 'CLUSTER_VISIBILITY_MODE_ALL_AUTHENTICATED'
    case ProtoMode.GROUPS:
      return 'CLUSTER_VISIBILITY_MODE_GROUPS'
    case ProtoMode.ADMIN_ONLY:
      return 'CLUSTER_VISIBILITY_MODE_ADMIN_ONLY'
    default:
      return 'CLUSTER_VISIBILITY_MODE_UNSPECIFIED'
  }
}

/** UNSPECIFIED goes out as 0, which Scout rejects with InvalidArgument. */
export function toProtoVisibilityMode(mode: ClusterVisibilityMode): ProtoMode {
  switch (mode) {
    case 'CLUSTER_VISIBILITY_MODE_ALL_AUTHENTICATED':
      return ProtoMode.ALL_AUTHENTICATED
    case 'CLUSTER_VISIBILITY_MODE_GROUPS':
      return ProtoMode.GROUPS
    case 'CLUSTER_VISIBILITY_MODE_ADMIN_ONLY':
      return ProtoMode.ADMIN_ONLY
    default:
      return ProtoMode.UNSPECIFIED
  }
}

/** A row without a policy message reads as an unknown mode with no groups. */
function mapPolicy(policy: ProtoPolicy | undefined): ClusterVisibilityPolicy {
  return {
    mode: mapVisibilityMode(policy?.mode ?? ProtoMode.UNSPECIFIED),
    groups: [...(policy?.groups ?? [])],
  }
}

export function mapVisibilityEntry(entry: ProtoEntry): ClusterVisibilityEntry {
  return {
    clusterId: entry.clusterId,
    displayName: entry.displayName,
    provider: mapClusterProvider(entry.provider),
    policy: mapPolicy(entry.policy),
    explicit: entry.explicit,
    orphan: entry.orphan,
    invalid: entry.invalid,
    ...(entry.kubectlRule ? { kubectlRule: mapKubectlRule(entry.kubectlRule) } : {}),
  }
}

/** A default that says it is set but carries no policy is one nobody can read: closed, never "not set". */
export function mapVisibilityDefault(value: ProtoDefault | undefined): ClusterVisibilityDefault | undefined {
  if (!value) return undefined
  if (!value.configured) return { policy: null, invalid: false }
  return value.invalid || !value.policy ? { policy: null, invalid: true } : { policy: mapPolicy(value.policy), invalid: false }
}

/** Build the adapter block; the client resolves lazily per call. */
export function createGrpcWebVisibility(
  client: () => Client<typeof ClusterVisibilityService>,
): ClusterVisibilityAdapter {
  return {
    async get() {
      const r = await client().getClusterVisibility({})
      return {
        revision: r.revision, clusters: r.clusters.map(mapVisibilityEntry), defaultPolicy: mapVisibilityDefault(r.defaultPolicy),
      }
    },

    async set(clusterId, policy, expectedRevision) {
      const r = await client().setClusterVisibility({ clusterId, policy: toProtoPolicy(policy), expectedRevision })
      return r.revision
    },

    async reset(clusterId, expectedRevision, gone = false) {
      const r = await client().setClusterVisibility({ clusterId, resetToDefault: true, expectedRevision, clusterGone: gone })
      return r.revision
    },

    async setMany(clusterIds, policy, expectedRevision) {
      const r = await client().bulkSetClusterVisibility({
        clusterIds: [...clusterIds], policy: toProtoPolicy(policy), expectedRevision,
      })
      return r.revision
    },

    async resetMany(clusterIds, expectedRevision, goneIds = []) {
      const r = await client().bulkSetClusterVisibility({
        clusterIds: [...clusterIds], resetToDefault: true, expectedRevision, goneClusterIds: [...goneIds],
      })
      return r.revision
    },

    async setDefault(policy, kubectlRule, expectedRevision) {
      const r = await client().setDefaultClusterVisibility({
        ...(policy ? { policy: toProtoPolicy(policy) } : { resetToBuiltIn: true }),
        ...(kubectlRule ? { kubectlRule: toProtoRule(kubectlRule) } : {}),
        expectedRevision,
      })
      return r.revision
    },
  }
}

/**
 * Groups go out only for GROUPS: Scout rejects groups with any other mode
 * rather than ignoring them.
 */
function toProtoPolicy(policy: ClusterVisibilityPolicy): { mode: ProtoMode; groups: string[] } {
  const groups = policy.mode === 'CLUSTER_VISIBILITY_MODE_GROUPS' ? [...policy.groups] : []
  return { mode: toProtoVisibilityMode(policy.mode), groups }
}
