/**
 * grpcWeb-kube-access.test.ts — the gRPC-Web kubectl access block:
 * mode mapping, timestamps, the kubeconfig cluster list with its prefix, the
 * policy round trip (groups only for `groups`, the prefix always sent), the
 * lease reset target and ConnectError pass-through. Desktop has no kubectl
 * access API at all.
 */
import { describe, it, expect, vi } from 'vitest'
import { Code, ConnectError, type Client } from '@connectrpc/connect'
import { timestampFromDate } from '@bufbuild/protobuf/wkt'
import { KubectlMode as ProtoMode, LeaseRenewalMode as ProtoRenewal, type KubeAccessService } from '@/enterprise/gen/scout/v1/kube_access_pb.js'
import { ClusterProvider as ProtoProvider } from '@/gen/scout/v1/common_pb.js'
import { createGrpcWebKubeAccess, mapKubectlMode, toProtoKubectlMode } from '../grpcWeb-kube-access'
import type { KubectlMode, KubectlPolicy } from '../types-kube-access'

function setup(client: Record<string, unknown>) {
  return createGrpcWebKubeAccess(() => client as unknown as Client<typeof KubeAccessService>)
}

const at = new Date('2026-11-09T10:00:00Z')

describe('kubectl mode mapping', () => {
  it('round-trips every known mode', () => {
    const modes: KubectlMode[] = ['off', 'admin-only', 'groups', 'all-authenticated']
    for (const mode of modes) expect(mapKubectlMode(toProtoKubectlMode(mode))).toBe(mode)
  })

  it('maps a newer mode to unknown and sends unknown as UNSPECIFIED', () => {
    expect(mapKubectlMode(42)).toBe('unknown')
    expect(toProtoKubectlMode('unknown')).toBe(ProtoMode.UNSPECIFIED)
  })
})

describe('grpcWeb kube access', () => {
  it('maps the kubeconfig clusters, the CA and the prefix', async () => {
    const access = setup({
      listKubeconfigClusters: vi.fn().mockResolvedValue({
        clusters: [{ clusterId: 'rc-1', cid: 'cmMtMQ', displayName: 'spoke', provider: ProtoProvider.REMOTE }],
        unsupported: [{ clusterId: 'eks', displayName: 'eks', reason: 'exec plugin' }],
        caBundle: 'PEM',
        contextPrefix: 'vp-',
      }),
    })
    const view = await access.listKubeconfigClusters()
    expect(view.clusters).toEqual([{ clusterId: 'rc-1', cid: 'cmMtMQ', displayName: 'spoke', provider: 'CLUSTER_PROVIDER_REMOTE' }])
    expect(view.unsupported[0].reason).toBe('exec plugin')
    expect(view).toMatchObject({ caBundle: 'PEM', contextPrefix: 'vp-' })
  })

  it('maps tokens with their times; unset times read as 0', async () => {
    const access = setup({
      listMyKubeTokens: vi.fn().mockResolvedValue({
        tokens: [{ id: 'a1', user: 'u@x', label: 'laptop', createdAt: timestampFromDate(at), lastUsedIp: '10.0.0.1' }],
        leaseExpiresAt: timestampFromDate(at),
      }),
    })
    const mine = await access.listMyTokens()
    expect(mine.leaseExpiresAt).toBe(at.getTime())
    expect(mine.tokens[0]).toMatchObject({ id: 'a1', label: 'laptop', createdAt: at.getTime(), expiresAt: 0, lastUsedAt: 0, lastUsedIp: '10.0.0.1' })
  })

  it('returns the issued secret', async () => {
    const access = setup({ issueKubeToken: vi.fn().mockResolvedValue({ token: 'vpt_x', info: { id: 'x', label: 'l' } }) })
    expect((await access.issueToken('l')).token).toBe('vpt_x')
  })

  it('tells rules that cannot be read from the defaults shown in their place', async () => {
    const access = setup({ getKubectlPolicy: vi.fn().mockResolvedValue({ revision: '5', clusters: [], unreadable: true }) })
    expect((await access.getPolicy()).unreadable).toBe(true)
  })

  it('sends the whole policy: groups only for groups, the prefix even when empty', async () => {
    const setKubectlPolicy = vi.fn().mockResolvedValue({ revision: '8' })
    const access = setup({ setKubectlPolicy })
    const policy: KubectlPolicy = {
      directDefault: { mode: 'admin-only', groups: ['stale'] },
      agentDefault: { mode: 'groups', groups: ['ops'] },
      overrides: { prod: { mode: 'off', groups: ['stale'] } },
      leaseHours: 24,
      idleDays: 30,
      maxLifetimeDays: 0,
      contextPrefix: '',
      leaseRenewalDefault: 'kubectl-use',
      leaseRenewalUsers: { 'bob@x': 'sign-in' },
    }
    expect(await access.setPolicy(policy, '7')).toBe('8')
    expect(setKubectlPolicy).toHaveBeenCalledWith({
      policy: {
        directDefault: { mode: ProtoMode.ADMIN_ONLY, groups: [] },
        agentDefault: { mode: ProtoMode.GROUPS, groups: ['ops'] },
        overrides: { prod: { mode: ProtoMode.OFF, groups: [] } },
        leaseHours: 24,
        idleDays: 30,
        maxLifetimeDays: 0,
        contextPrefix: '',
        leaseRenewalDefault: ProtoRenewal.KUBECTL_USE,
        leaseRenewalUsers: { 'bob@x': ProtoRenewal.SIGN_IN },
      },
      expectedRevision: '7',
    })
  })

  it('maps the admin policy view with its rows', async () => {
    const access = setup({
      getKubectlPolicy: vi.fn().mockResolvedValue({
        revision: '5',
        policy: {
          directDefault: { mode: ProtoMode.ADMIN_ONLY, groups: [] },
          agentDefault: { mode: ProtoMode.ALL_AUTHENTICATED, groups: [] },
          overrides: { 'rc-1': { mode: ProtoMode.GROUPS, groups: ['qa'] } },
          leaseHours: 24, idleDays: 30, maxLifetimeDays: 0, contextPrefix: 'vp-',
          leaseRenewalDefault: ProtoRenewal.UNSPECIFIED, leaseRenewalUsers: { 'a@x': ProtoRenewal.KUBECTL_USE, 'b@x': 99 },
        },
        clusters: [{
          clusterId: 'eks', displayName: 'eks', provider: ProtoProvider.DIRECT,
          rule: { mode: ProtoMode.ADMIN_ONLY, groups: [] }, explicit: false, unsupported: true, unsupportedReason: 'exec plugin',
        }],
      }),
    })
    const view = await access.getPolicy()
    expect(view.revision).toBe('5')
    expect(view.policy.overrides['rc-1']).toEqual({ mode: 'groups', groups: ['qa'] })
    expect(view.policy.contextPrefix).toBe('vp-')
    // UNSPECIFIED and a mode newer than this client read as sign-in.
    expect(view.policy.leaseRenewalDefault).toBe('sign-in')
    expect(view.policy.leaseRenewalUsers).toEqual({ 'a@x': 'kubectl-use', 'b@x': 'sign-in' })
    expect(view.clusters[0]).toMatchObject({ provider: 'CLUSTER_PROVIDER_DIRECT', unsupported: true, unsupportedReason: 'exec plugin' })
  })

  it('resets one user or everyone, never both', async () => {
    const resetKubeLeases = vi.fn().mockResolvedValue({})
    const access = setup({ resetKubeLeases })
    await access.resetLeases({ user: 'u@x' })
    await access.resetLeases({ all: true })
    expect(resetKubeLeases.mock.calls).toEqual([[{ user: 'u@x' }], [{ all: true }]])
  })

  it('maps each admin token\'s lease end and extends one user\'s lease', async () => {
    const end = { seconds: 1_800_000_000n, nanos: 0 }
    const extendKubeLease = vi.fn().mockResolvedValue({ leaseExpiresAt: end })
    const access = setup({
      listKubeTokens: vi.fn().mockResolvedValue({ tokens: [{ id: 'a', user: 'u@x', leaseExpiresAt: end }, { id: 'b', user: 'v@x' }] }),
      extendKubeLease,
    })
    const tokens = await access.listTokens()
    expect(tokens.map(t => t.leaseExpiresAt)).toEqual([1_800_000_000_000, 0])
    expect(await access.extendLease('u@x')).toBe(1_800_000_000_000)
    expect(extendKubeLease).toHaveBeenCalledWith({ user: 'u@x' })
  })

  it('passes ConnectError through unchanged', async () => {
    const access = setup({ listKubeconfigClusters: vi.fn().mockRejectedValue(new ConnectError('nope', Code.Unimplemented)) })
    await expect(access.listKubeconfigClusters()).rejects.toMatchObject({ code: Code.Unimplemented })
  })
})
