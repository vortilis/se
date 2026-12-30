/**
 * types-kube-access.ts — kubectl access through the hub.
 *
 * Mirrors scout.v1.KubeAccessService: personal hub tokens for kubectl, the
 * clusters a user's kubeconfig carries, the lease that keeps the token's group
 * snapshot fresh, and the admin side (every user's tokens and lease, lease
 * resets and extensions, the kubectl policy). The service exists only on VorPilot Server with
 * kubectl access on; elsewhere Scout answers Unimplemented and the UI hides
 * the feature. The adapter has `kubeAccess` only as an adapter part of a Server
 * extension.
 *
 * Times are epoch milliseconds, 0 when unset.
 */
import type { ClusterProvider } from '@/services/adapters/types-core'

declare module '@/services/adapters/types' {
  interface ScoutClientAdapter {
    /** KubeAccessService — kubectl access through the hub. */
    readonly kubeAccess?: KubeAccessAdapter
  }
}

/**
 * Who may use kubectl on a cluster, on top of cluster visibility. `off` refuses
 * everyone, admins included; the other modes let admins through. `unknown` is
 * a mode newer than this client.
 */
export type KubectlMode = 'off' | 'admin-only' | 'groups' | 'all-authenticated' | 'unknown'

/** A mode and, for `groups` only, the group names (exact match). */
export interface KubectlRule {
  mode: KubectlMode
  groups: string[]
}

/** One personal token; never carries the secret. */
export interface KubeToken {
  id: string
  user: string
  label: string
  createdAt: number
  /** The absolute end of the token, 0 when it has none. */
  expiresAt: number
  lastUsedAt: number
  lastUsedIp: string
  lastUsedUserAgent: string
  /**
   * Admin listings only: the end of the user's live lease (the same on every
   * token of the user), 0 when the user has none.
   */
  leaseExpiresAt: number
  /**
   * Admin listings only: the user's groups come from a UserGroups
   * object written by the admin's reconciler, not from sign-ins.
   */
  groupsFromObject: boolean
  /** Admin listings only: the user's UserGroups object turned kubectl off. */
  kubectlDisabled: boolean
}

/** IssueKubeToken: the secret, shown once and put into the kubeconfig only. */
export interface IssuedKubeToken {
  token: string
  info: KubeToken
}

/** A cluster the caller's kubeconfig carries. `cid` is the URL segment. */
export interface KubeconfigCluster {
  clusterId: string
  cid: string
  displayName: string
  provider: ClusterProvider
}

/** A cluster the caller may see but kubectl cannot reach, with the reason. */
export interface UnsupportedKubeconfigCluster {
  clusterId: string
  displayName: string
  reason: string
}

export interface KubeconfigClusters {
  clusters: KubeconfigCluster[]
  unsupported: UnsupportedKubeconfigCluster[]
  /** PEM CA of the hub's edge certificate when it is not publicly trusted. */
  caBundle: string
  /** Starts every context, cluster and user name; empty for none. */
  contextPrefix: string
}

export interface MyKubeTokens {
  tokens: KubeToken[]
  /** The end of the caller's lease, 0 when there is no live lease. */
  leaseExpiresAt: number
}

/** One row of the admin policy view. */
export interface KubectlClusterRow {
  clusterId: string
  displayName: string
  provider: ClusterProvider
  /** The rule that applies now. */
  rule: KubectlRule
  /** The cluster's own override, else the provider's default. */
  explicit: boolean
  /** A direct cluster kubectl cannot serve (exec plugin, auth-provider, basic auth). */
  unsupported: boolean
  unsupportedReason: string
}

export interface KubectlPolicy {
  directDefault: KubectlRule
  agentDefault: KubectlRule
  /** Per-cluster overrides by cluster id. */
  overrides: Record<string, KubectlRule>
  /** 1..720 */
  leaseHours: number
  /** 0 (off)..365 */
  idleDays: number
  /** 0 (off)..3650 */
  maxLifetimeDays: number
  /** At most 16 of a-z, 0-9, '.', '_', '-'; empty for none. */
  contextPrefix: string
  /** How a lease is renewed for a user without an entry in leaseRenewalUsers. */
  leaseRenewalDefault: KubeLeaseRenewal
  /** Per-user modes by user name (trimmed, lower case); an entry stays when the tokens go. */
  leaseRenewalUsers: Record<string, KubeLeaseRenewal>
}

/**
 * How a user's lease is renewed: `sign-in` — only a sign-in, with fresh
 * groups; `kubectl-use` — kubectl use renews a live lease with the groups it
 * has (trust within the company).
 */
export type KubeLeaseRenewal = 'sign-in' | 'kubectl-use'

export interface KubectlPolicyView {
  /** Shared with the visibility policy: both live in one document. */
  revision: string
  policy: KubectlPolicy
  clusters: KubectlClusterRow[]
  /** The longest lease a hub without a license gives; 0 = the policy's. */
  leaseCapHours?: number
  /** The stored rules cannot be read: `policy` holds the defaults, and kubectl reaches no
   *  cluster until setPolicy replaces the rules. */
  unreadable?: boolean
}

/** Who a lease reset ends: one user or everyone. */
export type KubeLeaseResetTarget = { user: string } | { all: true }

/**
 * KubeAccessService. Errors propagate as ConnectError so callers can tell the
 * codes apart (Unimplemented = no kubectl access on this hub, Aborted = the
 * policy revision moved, ResourceExhausted = token limit or no seat, PermissionDenied).
 */
export interface KubeAccessAdapter {
  issueToken(label: string): Promise<IssuedKubeToken>
  listKubeconfigClusters(): Promise<KubeconfigClusters>
  listMyTokens(): Promise<MyKubeTokens>
  revokeMyToken(id: string): Promise<void>
  // Admin.
  listTokens(): Promise<KubeToken[]>
  /** How many tokens were revoked. */
  revokeUserTokens(user: string): Promise<number>
  resetLeases(target: KubeLeaseResetTarget): Promise<void>
  /**
   * Gives the user's lease the policy's full length from now with the groups
   * it has (no sign-in of the user); the new end. NotFound without tokens.
   */
  extendLease(user: string): Promise<number>
  getPolicy(): Promise<KubectlPolicyView>
  /** Replaces the whole policy; returns the stored revision. */
  setPolicy(policy: KubectlPolicy, expectedRevision: string): Promise<string>
}
