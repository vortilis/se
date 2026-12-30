/**
 * types-agents.ts — admin agent onboarding types.
 *
 * Mirrors scout.v1.AgentEnrollmentAdminService plus the agent branch of
 * ClusterService.ProbeCluster. gRPC-Web only: agent clusters exist only in
 * Server deployments, so the adapter has `agents` only as an adapter part of a
 * Server extension and the UI hides onboarding without it. Times are
 * unix ms. Nothing here is a credential except CreatedEnrollmentToken.token,
 * which scout returns exactly once.
 */
import type { ClusterPhase, ClusterStatus } from '@/services/adapters/types-core'

declare module '@/services/adapters/types' {
  interface ScoutClientAdapter {
    /** AgentEnrollmentAdminService + agent ProbeCluster. */
    readonly agents?: AgentAdminAdapter
  }
}

/** Public values of a spoke's first Helm install; `ready=false` explains itself. */
export interface AgentInstallParameters {
  ready: boolean
  unavailableReason: string
  controlAddress: string
  controlServerName: string
  tunnelAddress: string
  tunnelServerName: string
  /** PEM CERTIFICATE blocks of the agent CA — public, never a key. */
  caBundlePem: string
  namespace: string
  chartRef: string
  imageRepository: string
  imageTag: string
  imageDigest: string
  tokenDefaultTtlSeconds: number
  tokenMaxTtlSeconds: number
  tokenDefaultInstallations: number
  tokenMaxInstallations: number
  /**
   * The hub's impersonation settings for the agent's default group bindings:
   * the prefix on every group (empty = none), admin groups → cluster-admin,
   * viewer groups → view. adminGroups is empty only from a hub too old to
   * send them.
   */
  groupPrefix: string
  adminGroups: string[]
  viewerGroups: string[]
  /** Names of the pull Secrets the agent's pod uses on its cluster (created there first). */
  imagePullSecrets: string[]
  /**
   * The hub takes tokens a pipeline makes, as Secrets in registryNamespace on
   * its own cluster. False and '' from a hub that predates it.
   */
  enrollmentRequestsEnabled: boolean
  registryNamespace: string
}

/** A token as created: the only time its value exists outside the gateway. */
export interface CreatedEnrollmentToken {
  tokenId: string
  /** The secret. Show once, never persist, never log. */
  token: string
  expiresAt: number
  maxInstallations: number
  recovery: boolean
  recoveryClusterId?: string
}

/** Inventory view of a token — no secret, only how much of it is used. */
export interface EnrollmentTokenInfo {
  tokenId: string
  recovery: boolean
  recoveryClusterId?: string
  createdBy: string
  createdAt: number
  /** May be in the past: expired tokens stay listed until scout cleans them up. */
  expiresAt: number
  maxInstallations: number
  usedInstallations: number
}

/** Admin view of one registration: what the catalog withholds (route host). */
export interface AgentRegistration {
  clusterId: string
  /** The published name: the hub's rename when there is one, else the agent's. */
  displayName: string
  /**
   * The name the agent reports (its agent.displayName). Empty from a hub that
   * predates the rename.
   */
  agentDisplayName: string
  /** displayName is the hub's rename, not the agent's own name. */
  displayNameOverridden: boolean
  phase: ClusterPhase
  /** Server-issued route host: an identifier of the cluster in its certificate. */
  routeHost: string
  createdAt?: number
  /**
   * Latest expiry of the agent's current certificates (ms). In the
   * past while the agent could not reach the hub to renew; absent when it has
   * none (not enrolled yet, revoked) or the hub predates the field.
   */
  certificateExpiresAt?: number
  /**
   * Until when such an expired agent still renews on its own once it reaches
   * the hub (ms); absent when the hub's grace is off. Past it, the agent needs
   * Recover.
   */
  certificateRenewableUntil?: number
  /**
   * The agent runs a version that predates this hub's tunnel, so
   * the cluster stays unreachable until the agent is upgraded. False from a
   * hub that predates the field.
   */
  agentUpgradeRequired: boolean
}

/** ProbeCluster of an agent cluster: the published status and this check's text. */
export interface AgentProbeResult {
  status: ClusterStatus
  /** Failure text of this check, even below the debounce threshold. */
  errorMessage?: string
}

export interface CreateEnrollmentTokenOptions {
  /** 0/absent → server default; above the server maximum → rejected. */
  ttlSeconds?: number
  maxInstallations?: number
}

/** Every method requires an OIDC admin on the server side, reads included. */
export interface AgentAdminAdapter {
  getInstallParameters(): Promise<AgentInstallParameters>
  /** All pages of the token inventory, bounded. */
  listEnrollmentTokens(): Promise<EnrollmentTokenInfo[]>
  createEnrollmentToken(options: CreateEnrollmentTokenOptions): Promise<CreatedEnrollmentToken>
  createRecoveryToken(clusterId: string, ttlSeconds?: number): Promise<CreatedEnrollmentToken>
  revokeEnrollmentToken(tokenId: string): Promise<void>
  revokeAgentAccess(clusterId: string): Promise<void>
  /** Deletes a REVOKED registration for good; FailedPrecondition otherwise. */
  removeRegistration(clusterId: string): Promise<void>
  getRegistration(clusterId: string): Promise<AgentRegistration>
  /**
   * Renames the cluster on the hub; an empty name drops the rename so the
   * agent's own name shows again. Returns the registration as stored.
   */
  setDisplayName(clusterId: string, displayName: string): Promise<AgentRegistration>
  /** Runs (or reuses, within 5 s) one leader check; never throws on a failing check. */
  probeCluster(clusterId: string): Promise<AgentProbeResult>
}
