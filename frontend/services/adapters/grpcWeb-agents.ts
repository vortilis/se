/**
 * grpcWeb-agents.ts — admin agent onboarding over gRPC-Web.
 *
 * Wraps scout.v1.AgentEnrollmentAdminService (leader route, OIDC admin only)
 * and the agent branch of ClusterService.ProbeCluster. Errors propagate as
 * ConnectError so the store can tell PermissionDenied / Unimplemented apart;
 * nothing here logs a request or a response, because CreateEnrollmentToken and
 * CreateAgentRecoveryToken return a bearer secret.
 */
import type { Client } from '@connectrpc/connect'
import { timestampDate, type Timestamp } from '@bufbuild/protobuf/wkt'
import type {
  AgentEnrollmentAdminService,
  AgentRegistration as AgentRegistrationMessage,
} from '@/enterprise/gen/scout/v1/agent_enrollment_pb.js'
import type { ClusterService } from '@/gen/scout/v1/cluster_pb.js'
import { mapClusterPhase, mapClusterStatus, optionalTimestampMillis } from '@/services/adapters/grpcWeb-mappers-core'
import type {
  AgentAdminAdapter,
  AgentInstallParameters,
  AgentRegistration,
  CreatedEnrollmentToken,
  EnrollmentTokenInfo,
} from './types-agents'

/** Page size of the inventory walk; scout's maximum. */
const TOKEN_PAGE_SIZE = 100
/** Upper bound of the walk (10 000 tokens): a misbehaving cursor cannot loop forever. */
const MAX_TOKEN_PAGES = 100

function millis(timestamp: Timestamp | undefined): number {
  return timestamp ? timestampDate(timestamp).getTime() : 0
}

function createdToken(response: {
  tokenId: string
  token: string
  expiresAt?: Timestamp
  maxInstallations: number
  recovery: boolean
  recoveryClusterId: string
}): CreatedEnrollmentToken {
  return {
    tokenId: response.tokenId,
    token: response.token,
    expiresAt: millis(response.expiresAt),
    maxInstallations: response.maxInstallations,
    recovery: response.recovery,
    recoveryClusterId: response.recoveryClusterId || undefined,
  }
}

function agentRegistration(registration: AgentRegistrationMessage | undefined): AgentRegistration {
  if (!registration) throw new Error('agent registration not found')
  return {
    clusterId: registration.clusterId,
    displayName: registration.displayName,
    agentDisplayName: registration.agentDisplayName,
    displayNameOverridden: registration.displayNameOverridden,
    phase: mapClusterPhase(registration.phase),
    routeHost: registration.routeHost,
    createdAt: optionalTimestampMillis(registration.createdAt),
    certificateExpiresAt: optionalTimestampMillis(registration.certificateExpiresAt),
    certificateRenewableUntil: optionalTimestampMillis(registration.certificateRenewableUntil),
    agentUpgradeRequired: registration.agentUpgradeRequired,
  }
}

/**
 * Build the adapter block. Clients are resolved lazily per call so the block
 * can be created with the adapter, before its transport is first used.
 */
export function createGrpcWebAgentAdmin(
  agentClient: () => Client<typeof AgentEnrollmentAdminService>,
  clusterClient: () => Client<typeof ClusterService>,
): AgentAdminAdapter {
  return {
    async getInstallParameters(): Promise<AgentInstallParameters> {
      const r = await agentClient().getAgentInstallParameters({})
      return {
        ready: r.ready,
        unavailableReason: r.unavailableReason,
        controlAddress: r.controlAddress,
        controlServerName: r.controlServerName,
        tunnelAddress: r.tunnelAddress,
        tunnelServerName: r.tunnelServerName,
        caBundlePem: r.caBundlePem,
        namespace: r.namespace,
        chartRef: r.chartRef,
        imageRepository: r.imageRepository,
        imageTag: r.imageTag,
        imageDigest: r.imageDigest,
        tokenDefaultTtlSeconds: Number(r.tokenDefaultTtlSeconds),
        tokenMaxTtlSeconds: Number(r.tokenMaxTtlSeconds),
        tokenDefaultInstallations: r.tokenDefaultInstallations,
        tokenMaxInstallations: r.tokenMaxInstallations,
        groupPrefix: r.groupPrefix,
        adminGroups: [...r.adminGroups],
        viewerGroups: [...r.viewerGroups],
        imagePullSecrets: [...r.imagePullSecrets],
        enrollmentRequestsEnabled: r.enrollmentRequestsEnabled,
        registryNamespace: r.registryNamespace,
      }
    },

    async listEnrollmentTokens(): Promise<EnrollmentTokenInfo[]> {
      const tokens: EnrollmentTokenInfo[] = []
      const seenCursors = new Set<string>()
      let pageToken = ''
      for (let page = 0; page < MAX_TOKEN_PAGES; page++) {
        const r = await agentClient().listEnrollmentTokens({ pageSize: TOKEN_PAGE_SIZE, pageToken })
        for (const t of r.tokens) {
          tokens.push({
            tokenId: t.tokenId,
            recovery: t.recovery,
            recoveryClusterId: t.recoveryClusterId || undefined,
            createdBy: t.createdBy,
            createdAt: millis(t.createdAt),
            expiresAt: millis(t.expiresAt),
            maxInstallations: t.maxInstallations,
            usedInstallations: t.usedInstallations,
          })
        }
        if (!r.nextPageToken || seenCursors.has(r.nextPageToken)) return tokens
        seenCursors.add(r.nextPageToken)
        pageToken = r.nextPageToken
      }
      return tokens
    },

    async createEnrollmentToken(options): Promise<CreatedEnrollmentToken> {
      const r = await agentClient().createEnrollmentToken({
        ttlSeconds: BigInt(Math.max(0, Math.floor(options.ttlSeconds ?? 0))),
        maxInstallations: Math.max(0, Math.floor(options.maxInstallations ?? 0)),
      })
      return createdToken(r)
    },

    async createRecoveryToken(clusterId, ttlSeconds): Promise<CreatedEnrollmentToken> {
      const r = await agentClient().createAgentRecoveryToken({
        clusterId,
        ttlSeconds: BigInt(Math.max(0, Math.floor(ttlSeconds ?? 0))),
      })
      return createdToken(r)
    },

    async revokeEnrollmentToken(tokenId): Promise<void> {
      await agentClient().revokeEnrollmentToken({ tokenId })
    },

    async revokeAgentAccess(clusterId): Promise<void> {
      await agentClient().revokeAgentAccess({ clusterId })
    },

    async removeRegistration(clusterId): Promise<void> {
      await agentClient().removeAgentRegistration({ clusterId })
    },

    async getRegistration(clusterId) {
      const r = await agentClient().getAgentRegistration({ clusterId })
      return agentRegistration(r.registration)
    },

    async setDisplayName(clusterId, displayName) {
      const r = await agentClient().setAgentDisplayName({ clusterId, displayName })
      return agentRegistration(r.registration)
    },

    async probeCluster(clusterId) {
      const r = await clusterClient().probeCluster({ clusterName: clusterId })
      return { status: mapClusterStatus(r.status), errorMessage: r.errorMessage || undefined }
    },
  }
}
