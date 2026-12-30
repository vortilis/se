/**
 * grpcWeb-agents.test.ts — the gRPC-Web agent admin block: int64/bigint
 * conversion, the bounded token inventory walk, the registration projection and
 * the agent ProbeCluster result that does not throw on a failing check.
 */
import { describe, it, expect, vi } from 'vitest'
import type { Client } from '@connectrpc/connect'
import type { AgentEnrollmentAdminService } from '@/enterprise/gen/scout/v1/agent_enrollment_pb.js'
import type { ClusterService } from '@/gen/scout/v1/cluster_pb.js'
import { ClusterStatus as ProtoClusterStatus } from '@/gen/scout/v1/common_pb.js'
import { createGrpcWebAgentAdmin } from '../grpcWeb-agents'

const ts = (ms: number) => ({ seconds: BigInt(Math.floor(ms / 1000)), nanos: 0 })
const T0 = Date.UTC(2026, 9, 1, 12, 0, 0)

function setup(agent: Record<string, unknown>, cluster: Record<string, unknown> = {}) {
  return createGrpcWebAgentAdmin(
    () => agent as unknown as Client<typeof AgentEnrollmentAdminService>,
    () => cluster as unknown as Client<typeof ClusterService>,
  )
}

describe('grpcWeb agent admin', () => {
  it('converts install parameters int64 to numbers and carries the hub groups', async () => {
    const adminGroups = ['cluster-admins', 'admins']
    const admin = setup({
      getAgentInstallParameters: vi.fn().mockResolvedValue({
        ready: true, unavailableReason: '', controlAddress: 'a:443', controlServerName: 'a', tunnelAddress: 't:443',
        tunnelServerName: 't', caBundlePem: 'pem', namespace: 'vorp-agent', clusterDomain: '',
        chartRef: 'oci://ghcr.io/vortilis/charts/vorpilot-agent:0.5.5', imageRepository: 'ghcr.io/vortilis/vorpilot-scout',
        imageTag: '0.5.5', imageDigest: '',
        tokenDefaultTtlSeconds: 86400n, tokenMaxTtlSeconds: 2592000n, tokenDefaultInstallations: 100, tokenMaxInstallations: 4096,
        groupPrefix: 'vorpilot:', adminGroups, viewerGroups: ['viewers'], imagePullSecrets: ['reg'],
        enrollmentRequestsEnabled: true, registryNamespace: 'hub-registry',
      }),
    })
    const params = await admin.getInstallParameters()
    expect(params.tokenDefaultTtlSeconds).toBe(86400)
    expect(params.tokenMaxTtlSeconds).toBe(2592000)
    expect(params.namespace).toBe('vorp-agent')
    expect(params.groupPrefix).toBe('vorpilot:')
    expect(params.adminGroups).toEqual(['cluster-admins', 'admins'])
    // A copy: the response message stays untouched.
    expect(params.adminGroups).not.toBe(adminGroups)
    expect(params.viewerGroups).toEqual(['viewers'])
    expect(params.imagePullSecrets).toEqual(['reg'])
    expect([params.enrollmentRequestsEnabled, params.registryNamespace]).toEqual([true, 'hub-registry'])
    // The deprecated cluster domain is not carried any more.
    expect(params).not.toHaveProperty('clusterDomain')
  })

  it('sends token options as bigint/int and returns the secret once', async () => {
    const create = vi.fn().mockResolvedValue({
      tokenId: 'id', token: 'v1.id.secret', expiresAt: ts(T0), maxInstallations: 2, recovery: false, recoveryClusterId: '',
    })
    const admin = setup({ createEnrollmentToken: create })
    const token = await admin.createEnrollmentToken({ ttlSeconds: 3600.7, maxInstallations: 2 })
    expect(create).toHaveBeenCalledWith({ ttlSeconds: 3600n, maxInstallations: 2 })
    expect(token).toEqual({
      tokenId: 'id', token: 'v1.id.secret', expiresAt: T0, maxInstallations: 2, recovery: false, recoveryClusterId: undefined,
    })
    await admin.createEnrollmentToken({})
    expect(create).toHaveBeenLastCalledWith({ ttlSeconds: 0n, maxInstallations: 0 })
  })

  it('walks token pages and stops on a repeated cursor', async () => {
    const token = (id: string) => ({
      tokenId: id, recovery: false, recoveryClusterId: '', createdBy: 'admin', createdAt: ts(T0), expiresAt: ts(T0 + 3_600_000),
      maxInstallations: 3, usedInstallations: 1,
    })
    const list = vi.fn()
      .mockResolvedValueOnce({ tokens: [token('a')], nextPageToken: 'p2' })
      .mockResolvedValueOnce({ tokens: [token('b')], nextPageToken: 'p2' })
    const admin = setup({ listEnrollmentTokens: list })
    const tokens = await admin.listEnrollmentTokens()
    expect(tokens.map(t => t.tokenId)).toEqual(['a', 'b'])
    expect(list).toHaveBeenNthCalledWith(1, { pageSize: 100, pageToken: '' })
    expect(list).toHaveBeenNthCalledWith(2, { pageSize: 100, pageToken: 'p2' })
    expect(tokens[0]).toMatchObject({ createdAt: T0, expiresAt: T0 + 3_600_000, usedInstallations: 1, recoveryClusterId: undefined })
  })

  it('maps a registration and rejects an empty response', async () => {
    const get = vi.fn().mockResolvedValueOnce({
      registration: {
        clusterId: 'rc-1', displayName: 'spoke', phase: 1, routeHost: 'r.vorp-agent.svc.cluster.local',
        createdAt: ts(T0), agentUpgradeRequired: false,
      },
    }).mockResolvedValueOnce({})
    const admin = setup({ getAgentRegistration: get })
    expect(await admin.getRegistration('rc-1')).toEqual({
      clusterId: 'rc-1', displayName: 'spoke', phase: 'CLUSTER_PHASE_PENDING',
      routeHost: 'r.vorp-agent.svc.cluster.local', createdAt: T0, agentUpgradeRequired: false,
    })
    await expect(admin.getRegistration('rc-1')).rejects.toThrow('not found')
  })

  it('renames on the hub and maps where the name comes from', async () => {
    const set = vi.fn().mockResolvedValueOnce({
      registration: {
        clusterId: 'rc-1', displayName: 'prod-east', agentDisplayName: 'spoke', displayNameOverridden: true,
        phase: 2, routeHost: 'r', agentUpgradeRequired: false,
      },
    }).mockResolvedValueOnce({})
    const admin = setup({ setAgentDisplayName: set })
    expect(await admin.setDisplayName('rc-1', 'prod-east')).toMatchObject({
      clusterId: 'rc-1', displayName: 'prod-east', agentDisplayName: 'spoke', displayNameOverridden: true,
    })
    expect(set).toHaveBeenCalledWith({ clusterId: 'rc-1', displayName: 'prod-east' })
    await expect(admin.setDisplayName('rc-1', '')).rejects.toThrow('not found')
  })

  // An agent older than the hub's tunnel cannot connect.
  it('maps the agent upgrade mark', async () => {
    const get = vi.fn().mockResolvedValueOnce({
      registration: { clusterId: 'rc-1', displayName: 'spoke', phase: 2, routeHost: 'r', agentUpgradeRequired: true },
    })
    const admin = setup({ getAgentRegistration: get })
    expect((await admin.getRegistration('rc-1')).agentUpgradeRequired).toBe(true)
  })

  // The agent certificate's expiry and until when an expired agent
  // still renews on its own; an older hub sends neither.
  it('maps the agent certificate expiry and the renewal grace end', async () => {
    const get = vi.fn().mockResolvedValueOnce({
      registration: {
        clusterId: 'rc-1', displayName: 'spoke', phase: 2, routeHost: 'r.vorp-agent.svc.cluster.local',
        certificateExpiresAt: ts(T0 + 1000), certificateRenewableUntil: ts(T0 + 2000),
      },
    })
    const admin = setup({ getAgentRegistration: get })
    const registration = await admin.getRegistration('rc-1')
    expect(registration.certificateExpiresAt).toBe(T0 + 1000)
    expect(registration.certificateRenewableUntil).toBe(T0 + 2000)
  })

  it('returns a failing probe as a result, not an exception', async () => {
    const probe = vi.fn().mockResolvedValue({ status: ProtoClusterStatus.UNHEALTHY, errorMessage: 'dial timeout' })
    const admin = setup({}, { probeCluster: probe })
    expect(await admin.probeCluster('rc-1')).toEqual({ status: 'CLUSTER_STATUS_UNHEALTHY', errorMessage: 'dial timeout' })
    expect(probe).toHaveBeenCalledWith({ clusterName: 'rc-1' })
  })
})
