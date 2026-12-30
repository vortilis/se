/**
 * interceptorChain.test.ts — this extension's interceptors and parts on the
 * core's real gRPC-Web adapter: the adapter
 * built as scoutClient.ts builds it (auth, then seInterceptors; the adapter
 * parts), with the real license and seat stores and only fetch replaced. A data
 * call reaches the network with its cluster's x-cluster-id, with a license and
 * without one.
 */
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
import { GrpcWebAdapter } from '@/services/adapters/grpcWeb'
import type { ScoutClientAdapter } from '@/services/adapters/types'
import { seAdapterParts, seInterceptors } from '../adapterParts'
import { Code, ConnectError } from '@connectrpc/connect'
import { useLicenseStore } from '@/enterprise/stores/licenseStore'
import { useSeatStore } from '@/enterprise/stores/seatStore'

const HUB = { plan: 'none', mode: 'standalone', licensingRequired: true, oidc: true, daysUntilExpiry: 0, checkoutStale: false }

let sent: { path: string; key: string | null }[]

beforeEach(() => {
  setActivePinia(createPinia())
  sent = []
  vi.spyOn(console, 'error').mockImplementation(() => {})
  vi.stubGlobal('fetch', vi.fn(async (url: string, init: RequestInit) => {
    sent.push({ path: new URL(url).pathname, key: new Headers(init.headers).get('x-cluster-id') })
    throw new TypeError('offline in test')
  }))
})

afterEach(() => {
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
})

/** The adapter as scoutClient.ts builds it; typed as the adapter interface the parts augment. */
function hub(state: string): ScoutClientAdapter {
  ;(useLicenseStore() as unknown as { payload: unknown }).payload = { ...HUB, state }
  return new GrpcWebAdapter('http://scout.test', { interceptors: seInterceptors(), parts: seAdapterParts })
}

describe('the Server interceptor chain on the core adapter', () => {
  test.each(['free', 'active'])('license state %s: a data call reaches the network with its cluster key', async (state) => {
    const adapter = hub(state)
    await expect(adapter.listResources!({ clusterId: 'spoke', namespace: '', resourceType: 'pods' })).rejects.toThrow()
    expect(sent).toEqual([{ path: '/scout.v1.ApiService/ListResources', key: 'spoke' }])
  })

  test('once the hub lets the person in again, the block goes and the streams reopen', async () => {
    vi.useFakeTimers()
    const recovered: unknown[] = []
    const onRecover = (e: Event) => recovered.push((e as CustomEvent).detail)
    window.addEventListener('vorp:connection-recover', onRecover)
    try {
      const answer = vi.fn()
        .mockRejectedValueOnce(new ConnectError('no available seats (10/10 active)', Code.ResourceExhausted))
        .mockResolvedValue({ stream: false, message: { management: false } })
      const call = seInterceptors()[0]!(answer)
      const getSession = { url: 'http://scout.test/scout.v1.HubSessionService/GetSession' } as never
      await expect(call(getSession)).rejects.toThrow()
      expect(useSeatStore().seatBlocked).toBe(true)

      await call(getSession)
      await call(getSession)
      vi.runAllTimers()
      expect(useSeatStore().seatBlocked).toBe(false)
      expect(recovered).toEqual([{ reason: 'identity' }])
    } finally {
      window.removeEventListener('vorp:connection-recover', onRecover)
      vi.useRealTimers()
    }
  })
})
