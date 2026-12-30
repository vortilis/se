// grpcWeb-licensing syncDiagnostics: the nonce goes out, the response comes back normalized.
import { beforeEach, describe, expect, test, vi } from 'vitest'

import { syncDiagnostics as grpcSyncDiagnostics } from '../grpcWeb-licensing'

function makeGrpcClient(response: {
  payload: Uint8Array
  sig: Uint8Array
  ts: bigint
}) {
  const syncDiagnostics = vi.fn().mockResolvedValue(response)
  const client = { syncDiagnostics } as unknown as Parameters<typeof grpcSyncDiagnostics>[0]
  return { client, syncDiagnostics }
}

describe('licensing diagnostics transport boundaries', () => {
  beforeEach(() => {
    vi.clearAllMocks()
  })

  // Wails transport: none — Desktop has no licensing.
  describe('gRPC-Web transport', () => {
    test('sends the nonce and normalizes the proto response, an older hub\'s signature left out', async () => {
      const nonce = new Uint8Array([9, 0, 255])
      const payload = new Uint8Array([0, 127, 255])
      const { client, syncDiagnostics } = makeGrpcClient({
        payload,
        sig: new Uint8Array([255, 16, 1]),
        ts: 1_789_012_345n,
      })

      const response = await grpcSyncDiagnostics(client, nonce)

      expect(syncDiagnostics).toHaveBeenCalledOnce()
      expect(syncDiagnostics).toHaveBeenCalledWith({ nonce })
      expect(response).toEqual({ payload, ts: 1_789_012_345 })
      expect(response.ts).toEqual(expect.any(Number))
    })
  })
})
