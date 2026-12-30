/**
 * adapterParts.test.ts — what a VorPilot Server hub adds to the gRPC-Web
 * adapter: the seat guard feeds the seat store, the replica affinity
 * comes last and fresh per adapter, and every part is present and
 * calls its own service.
 */
import { describe, test, expect, vi, beforeEach } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'

const guards = vi.hoisted(() => ({ seat: vi.fn() }))
vi.mock('@/enterprise/services/adapters/grpcWeb-guards', () => ({
  createSeatGuardInterceptor: (onSeatBlocked: unknown) => { guards.seat(onSeatBlocked); return 'seat' },
}))
const affinity = vi.hoisted(() => ({ created: 0 }))
vi.mock('@/enterprise/services/adapters/grpcWeb-affinity', () => ({
  createClusterAffinityInterceptor: () => `affinity-${++affinity.created}`,
}))

const calls = vi.hoisted(() => ({ list: [] as { service: string; method: string; input: unknown }[] }))
vi.mock('@connectrpc/connect', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@connectrpc/connect')>()),
  createClient: (service: { typeName: string }) => new Proxy({}, {
    get: (_target, method: string) => async (input: unknown) => {
      calls.list.push({ service: service.typeName, method, input })
      return {}
    },
  }),
}))

import { seAdapterParts, seInterceptors } from '../adapterParts'
import { useSeatStore } from '@/enterprise/stores/seatStore'
import type { Transport } from '@connectrpc/connect'

beforeEach(() => {
  setActivePinia(createPinia())
  guards.seat.mockClear()
  calls.list = []
})

describe('seInterceptors', () => {
  test('a fresh replica affinity per adapter, closest to the transport', () => {
    const first = seInterceptors()
    const second = seInterceptors()
    expect(first.at(-1)).not.toBe(second.at(-1))
    expect(String(first.at(-1))).toMatch(/^affinity-/)
  })

  test('seat guard first, wired to its store, then affinity', () => {
    const chain = seInterceptors()
    expect(chain).toHaveLength(2)
    expect(chain[0]).toBe('seat')

    const onSeatBlocked = guards.seat.mock.calls[0][0] as (reason: 'blocked') => void
    onSeatBlocked('blocked')
    expect(useSeatStore().seatBlockReason).toBe('blocked')
  })
})

describe('seAdapterParts', () => {
  test('every part is there', () => {
    const parts = seAdapterParts({} as Transport, 'https://vorp.example.test')
    expect(Object.keys(parts).sort()).toEqual([
      'activateLicense', 'admin', 'agents', 'createPortForward', 'deactivateLicense', 'getLicenseStatus', 'getSession', 'helmSources',
      'importLicense', 'kickUser', 'kubeAccess', 'listBlockedUsers', 'listSeats', 'releaseSeat', 'requestFreeKey', 'syncDiagnostics',
      'unblockUser', 'visibility',
    ])
  })

  test('kickUser calls HubAdminService.KickUser', async () => {
    const parts = seAdapterParts({} as Transport, 'https://vorp.example.test')
    await parts.kickUser!('a@b.c')
    expect(calls.list).toContainEqual({
      service: 'scout.v1.HubAdminService', method: 'kickUser', input: { email: 'a@b.c' },
    })
  })

  test('the session comes from HubSessionService', async () => {
    const parts = seAdapterParts({} as Transport, 'https://vorp.example.test')
    await parts.getSession!().catch(() => undefined)
    expect(calls.list).toContainEqual(expect.objectContaining({ service: 'scout.v1.HubSessionService', method: 'getSession' }))
  })

  test('the Admins area settings come from HubAdminService', async () => {
    const parts = seAdapterParts({} as Transport, 'https://vorp.example.test')
    await parts.admin!.listGlobalVariables().catch(() => undefined)
    expect(calls.list).toContainEqual(expect.objectContaining({ service: 'scout.v1.HubAdminService', method: 'listGlobalVariables' }))
  })
})
