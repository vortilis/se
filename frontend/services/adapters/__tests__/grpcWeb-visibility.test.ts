/**
 * grpcWeb-visibility.test.ts — the gRPC-Web visibility block: mode and
 * provider mapping, orphan rows that share a member's id, the groups-only-for-
 * GROUPS rule on writes, the reset request, the bulk request and ConnectError
 * pass-through.
 * Desktop has no visibility API at all.
 */
import { describe, it, expect, vi } from 'vitest'
import { Code, ConnectError, type Client } from '@connectrpc/connect'
import {
  ClusterVisibilityMode as ProtoMode,
  type ClusterVisibilityService,
} from '@/enterprise/gen/scout/v1/cluster_visibility_pb.js'
import { KubectlMode } from '@/enterprise/gen/scout/v1/kube_access_pb.js'
import { ClusterProvider as ProtoProvider } from '@/gen/scout/v1/common_pb.js'
import { createGrpcWebVisibility, mapVisibilityMode, toProtoVisibilityMode } from '../grpcWeb-visibility'
import type { ClusterVisibilityMode } from '../types-visibility'

function setup(client: Record<string, unknown>) {
  return createGrpcWebVisibility(() => client as unknown as Client<typeof ClusterVisibilityService>)
}

describe('visibility mode mapping', () => {
  it('round-trips every known mode', () => {
    const modes: ClusterVisibilityMode[] = [
      'CLUSTER_VISIBILITY_MODE_ALL_AUTHENTICATED',
      'CLUSTER_VISIBILITY_MODE_GROUPS',
      'CLUSTER_VISIBILITY_MODE_ADMIN_ONLY',
    ]
    for (const mode of modes) expect(mapVisibilityMode(toProtoVisibilityMode(mode))).toBe(mode)
  })

  it('maps an unknown mode to UNSPECIFIED and sends UNSPECIFIED as 0', () => {
    expect(mapVisibilityMode(42)).toBe('CLUSTER_VISIBILITY_MODE_UNSPECIFIED')
    expect(toProtoVisibilityMode('CLUSTER_VISIBILITY_MODE_UNSPECIFIED')).toBe(ProtoMode.UNSPECIFIED)
  })
})

describe('grpcWeb visibility', () => {
  it('maps rows, keeps an orphan next to its member and copies groups', async () => {
    const groups = ['qa', 'dev']
    const admin = setup({
      getClusterVisibility: vi.fn().mockResolvedValue({
        revision: '42',
        clusters: [
          {
            clusterId: 'rc-1', displayName: 'spoke', provider: ProtoProvider.REMOTE,
            policy: { mode: ProtoMode.GROUPS, groups }, explicit: true, orphan: false, invalid: false,
          },
          {
            clusterId: 'rc-1', displayName: '', provider: ProtoProvider.DIRECT,
            policy: { mode: ProtoMode.ADMIN_ONLY, groups: [] }, explicit: false, orphan: true, invalid: true,
          },
          { clusterId: 'k3d', displayName: 'k3d', provider: ProtoProvider.UNSPECIFIED, explicit: false, orphan: false, invalid: false },
        ],
      }),
    })

    const view = await admin.get()

    expect(view.revision).toBe('42')
    expect(view.clusters).toEqual([
      {
        clusterId: 'rc-1', displayName: 'spoke', provider: 'CLUSTER_PROVIDER_REMOTE',
        policy: { mode: 'CLUSTER_VISIBILITY_MODE_GROUPS', groups: ['qa', 'dev'] },
        explicit: true, orphan: false, invalid: false,
      },
      {
        clusterId: 'rc-1', displayName: '', provider: 'CLUSTER_PROVIDER_DIRECT',
        policy: { mode: 'CLUSTER_VISIBILITY_MODE_ADMIN_ONLY', groups: [] },
        explicit: false, orphan: true, invalid: true,
      },
      // No policy message: an unknown mode, never a guessed default.
      {
        clusterId: 'k3d', displayName: 'k3d', provider: 'CLUSTER_PROVIDER_DIRECT',
        policy: { mode: 'CLUSTER_VISIBILITY_MODE_UNSPECIFIED', groups: [] },
        explicit: false, orphan: false, invalid: false,
      },
    ])
    // A copy: mutating the row must not reach the response object.
    view.clusters[0].policy.groups.push('x')
    expect(groups).toEqual(['qa', 'dev'])
  })

  it('reads an empty revision while the policy Secret does not exist', async () => {
    const admin = setup({ getClusterVisibility: vi.fn().mockResolvedValue({ revision: '', clusters: [] }) })
    expect(await admin.get()).toEqual({ revision: '', clusters: [] })
  })

  it('sends groups only with GROUPS and returns the stored revision', async () => {
    const set = vi.fn().mockResolvedValue({ revision: '43', entry: { clusterId: 'k3d' } })
    const admin = setup({ setClusterVisibility: set })

    expect(await admin.set('k3d', { mode: 'CLUSTER_VISIBILITY_MODE_GROUPS', groups: ['qa'] }, '42')).toBe('43')
    expect(set).toHaveBeenLastCalledWith({
      clusterId: 'k3d', policy: { mode: ProtoMode.GROUPS, groups: ['qa'] }, expectedRevision: '42',
    })

    // Leftover groups from an earlier GROUPS edit must not reach Scout, which
    // rejects groups with any other mode.
    await admin.set('k3d', { mode: 'CLUSTER_VISIBILITY_MODE_ADMIN_ONLY', groups: ['qa'] }, '43')
    expect(set).toHaveBeenLastCalledWith({
      clusterId: 'k3d', policy: { mode: ProtoMode.ADMIN_ONLY, groups: [] }, expectedRevision: '43',
    })
  })

  it('resets with reset_to_default and no policy', async () => {
    const set = vi.fn().mockResolvedValue({ revision: '44', entry: { clusterId: 'gone' } })
    const admin = setup({ setClusterVisibility: set })
    expect(await admin.reset('gone', '43')).toBe('44')
    expect(set).toHaveBeenLastCalledWith({ clusterId: 'gone', resetToDefault: true, expectedRevision: '43', clusterGone: false })
    await admin.reset('gone', '44', true)
    expect(set).toHaveBeenLastCalledWith({ clusterId: 'gone', resetToDefault: true, expectedRevision: '44', clusterGone: true })
  })

  it('sends a bulk change as one request, groups only with GROUPS', async () => {
    const bulk = vi.fn().mockResolvedValue({ revision: '45', entries: [] })
    const admin = setup({ bulkSetClusterVisibility: bulk })
    const ids = ['k3d', 'rc-1']
    expect(await admin.setMany(ids, { mode: 'CLUSTER_VISIBILITY_MODE_GROUPS', groups: ['qa'] }, '44')).toBe('45')
    expect(bulk).toHaveBeenLastCalledWith({
      clusterIds: ['k3d', 'rc-1'], policy: { mode: ProtoMode.GROUPS, groups: ['qa'] }, expectedRevision: '44',
    })
    await admin.setMany(ids, { mode: 'CLUSTER_VISIBILITY_MODE_ALL_AUTHENTICATED', groups: ['qa'] }, '45')
    expect(bulk).toHaveBeenLastCalledWith({
      clusterIds: ['k3d', 'rc-1'], policy: { mode: ProtoMode.ALL_AUTHENTICATED, groups: [] }, expectedRevision: '45',
    })
    expect(await admin.resetMany(['gone'], '45')).toBe('45')
    expect(bulk).toHaveBeenLastCalledWith({ clusterIds: ['gone'], resetToDefault: true, expectedRevision: '45', goneClusterIds: [] })
    await admin.resetMany(['k3d', 'gone'], '46', ['gone'])
    expect(bulk).toHaveBeenLastCalledWith({
      clusterIds: ['k3d', 'gone'], resetToDefault: true, expectedRevision: '46', goneClusterIds: ['gone'],
    })
  })

  it('tells no default, a default nobody can read and an older Scout apart', async () => {
    const read = async (defaultPolicy: unknown) =>
      (await setup({ getClusterVisibility: vi.fn().mockResolvedValue({ revision: '1', clusters: [], defaultPolicy }) }).get()).defaultPolicy
    expect(await read(undefined)).toBeUndefined()
    expect(await read({ configured: false, invalid: false })).toEqual({ policy: null, invalid: false })
    expect(await read({ configured: true, invalid: false, policy: { mode: ProtoMode.GROUPS, groups: ['dev'] } }))
      .toEqual({ policy: { mode: 'CLUSTER_VISIBILITY_MODE_GROUPS', groups: ['dev'] }, invalid: false })
    expect(await read({ configured: true, invalid: true })).toEqual({ policy: null, invalid: true })
    expect(await read({ configured: true, invalid: false })).toEqual({ policy: null, invalid: true })
  })

  it('keeps the kubectl rule of an orphan', async () => {
    const orphan = { clusterId: 'away', displayName: '', provider: ProtoProvider.DIRECT, explicit: false, orphan: true, invalid: false }
    const { clusters } = await setup({ getClusterVisibility: vi.fn().mockResolvedValue({
      revision: '1', clusters: [{ ...orphan, kubectlRule: { mode: KubectlMode.OFF, groups: [] } }, orphan],
    }) }).get()
    expect(clusters[0].kubectlRule).toEqual({ mode: 'off', groups: [] })
    expect(clusters[1]).not.toHaveProperty('kubectlRule')
  })

  it('sends the default and the kubectl rule in one request, and a reset without a policy', async () => {
    const setDefaultClusterVisibility = vi.fn().mockResolvedValue({ revision: '8' })
    const admin = setup({ setDefaultClusterVisibility })
    expect(await admin.setDefault({ mode: 'CLUSTER_VISIBILITY_MODE_ADMIN_ONLY', groups: ['left'] }, { mode: 'groups', groups: ['ops'] }, '7')).toBe('8')
    expect(setDefaultClusterVisibility).toHaveBeenLastCalledWith({
      policy: { mode: ProtoMode.ADMIN_ONLY, groups: [] }, kubectlRule: { mode: KubectlMode.GROUPS, groups: ['ops'] }, expectedRevision: '7',
    })
    await admin.setDefault(null, undefined, '8')
    expect(setDefaultClusterVisibility).toHaveBeenLastCalledWith({ resetToBuiltIn: true, expectedRevision: '8' })
  })

  it('passes ConnectError through unchanged', async () => {
    const aborted = new ConnectError('revision moved', Code.Aborted)
    const admin = setup({ setClusterVisibility: vi.fn().mockRejectedValue(aborted) })
    await expect(admin.reset('k3d', '1')).rejects.toBe(aborted)
  })
})
