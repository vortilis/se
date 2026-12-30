/**
 * types-visibility.ts — cluster visibility policy types.
 *
 * Mirrors scout.v1.ClusterVisibilityService: which catalog
 * members a non-admin session sees and may reach through Scout, decided by
 * the groups of the verified OIDC ID token. Visibility is an extra refusal
 * inside Scout, not Kubernetes permissions. Every method requires an OIDC
 * admin, and the service exists only where the catalog runs (every
 * VorPilot Server). The adapter has `visibility` only as an adapter part of a
 * Server extension.
 */
import type { ClusterProvider } from '@/services/adapters/types-core'
import type { KubectlRule } from './types-kube-access'

declare module '@/services/adapters/types' {
  interface ScoutClientAdapter {
    /** ClusterVisibilityService — admin visibility policy. */
    readonly visibility?: ClusterVisibilityAdapter
  }
}

/**
 * Who sees a cluster; admins always see every one. UNSPECIFIED never comes from
 * a current Scout (an invalid entry reads as ADMIN_ONLY with `invalid`) — it
 * stands for a mode newer than this client.
 */
export type ClusterVisibilityMode =
  | 'CLUSTER_VISIBILITY_MODE_UNSPECIFIED'
  | 'CLUSTER_VISIBILITY_MODE_ALL_AUTHENTICATED'
  | 'CLUSTER_VISIBILITY_MODE_GROUPS'
  | 'CLUSTER_VISIBILITY_MODE_ADMIN_ONLY'

/** A mode and, for GROUPS only, 1–64 unique group names (exact match). */
export interface ClusterVisibilityPolicy {
  mode: ClusterVisibilityMode
  groups: string[]
}

/**
 * One row of the admin view. A catalog member carries its display name and
 * the policy that applies now (`explicit` = from a valid document entry, else
 * the default). An orphan is a document entry that applies to no member: no
 * display name, the provider it was written for, its recorded policy; it
 * follows the member with the same id, so `clusterId` alone does not identify
 * a row. Only a reset applies to an orphan. One whose cluster is gone carries
 * the kubectl rule it left, which may be all there is (`explicit` false).
 */
export interface ClusterVisibilityEntry {
  clusterId: string
  displayName: string
  provider: ClusterProvider
  policy: ClusterVisibilityPolicy
  explicit: boolean
  orphan: boolean
  invalid: boolean
  /** Orphans only. */
  kubectlRule?: KubectlRule
}

/**
 * The hub-wide default of clusters without a policy of their own.
 * `policy` is null while none is set (the built-in ones
 * apply) and when the stored one cannot be read (`invalid`: admins only).
 */
export interface ClusterVisibilityDefault {
  policy: ClusterVisibilityPolicy | null
  invalid: boolean
}

/** GetClusterVisibility: the rows and the opaque revision of the stored document. */
export interface ClusterVisibilityView {
  /** Empty while the policy Secret does not exist yet. */
  revision: string
  clusters: ClusterVisibilityEntry[]
  /** Absent: an older Scout answered, which has no hub-wide default. */
  defaultPolicy?: ClusterVisibilityDefault
}

/**
 * Admin API of the visibility policy. Writes are compare-and-swap on the
 * revision the change was based on; each returns the stored revision after the
 * call. Errors propagate as ConnectError so callers can tell the codes apart
 * (Aborted = the revision moved).
 */
export interface ClusterVisibilityAdapter {
  get(): Promise<ClusterVisibilityView>
  set(clusterId: string, policy: ClusterVisibilityPolicy, expectedRevision: string): Promise<string>
  /**
   * Removes the cluster's entry (also an invalid one or an orphan): back to the
   * default. `gone`: the admin saw that the cluster is not in the catalog, so
   * its kubectl rule goes too; Aborted when it is back.
   */
  reset(clusterId: string, expectedRevision: string, gone?: boolean): Promise<string>
  /**
   * One policy for many catalog members in one write: all or nothing, one new
   * revision. NotFound names the ids that are no longer members.
   */
  setMany(clusterIds: string[], policy: ClusterVisibilityPolicy, expectedRevision: string): Promise<string>
  /** Resets many clusters (members, invalid entries, orphans) in one write; `goneIds` as in reset. */
  resetMany(clusterIds: string[], expectedRevision: string, goneIds?: string[]): Promise<string>
  /**
   * The hub-wide default (null: back to the built-in ones) and, when given,
   * the kubectl rule of every cluster without one of its own, in one write.
   */
  setDefault(policy: ClusterVisibilityPolicy | null, kubectlRule: KubectlRule | undefined, expectedRevision: string): Promise<string>
}
