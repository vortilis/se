/**
 * grpcWeb-licensing.test.ts — the free key request: the
 * version of the accepted terms goes to the hub; and every operation of an
 * administrator that fails comes back as the hub's own sentence, never as a
 * thrown error or with a "ConnectError: [code]" in front.
 */
import { describe, test, expect, vi } from 'vitest'
import { Code, ConnectError } from '@connectrpc/connect'
import {
  activateLicense, deactivateLicense, importLicense, kickUser, releaseSeat, requestFreeKey, unblockUser,
} from '../grpcWeb-licensing'

/** A client whose every method answers with `answer`. */
function fakeClient(answer: () => Promise<unknown>) {
  const rpc = vi.fn(answer)
  return { rpc, client: new Proxy({}, { get: () => rpc }) as never }
}

describe('requestFreeKey', () => {
  test('sends the version of the accepted terms', async () => {
    const { rpc, client } = fakeClient(async () => ({}))
    expect(await requestFreeKey(client, '3.0')).toEqual({ ok: true })
    expect(rpc).toHaveBeenCalledWith({ termsVersion: '3.0' })
  })

  test('any other error is a message too', async () => {
    const { client } = fakeClient(() => Promise.reject(new Error('network down')))
    expect((await requestFreeKey(client, '3.0')).message).toContain('network down')
  })
})

describe("a failure keeps the hub's words", () => {
  const text = 'The licensing service did not answer (no route to host).'
  const refused = () => fakeClient(() => Promise.reject(new ConnectError(text, Code.Unavailable))).client

  test('license operations', async () => {
    expect(await requestFreeKey(refused(), '3.0')).toEqual({ error: 'free_key_failed', message: text })
    expect(await activateLicense(refused(), 'key')).toEqual({ error: 'activation_failed', message: text })
    expect(await deactivateLicense(refused())).toEqual({ error: 'deactivation_failed', message: text })
    expect(await importLicense(refused(), new Uint8Array())).toEqual({ error: 'import_failed', message: text })
  })

  test('seat operations', async () => {
    expect(await releaseSeat(refused(), 'a@b.c')).toEqual({ success: false, error: text })
    expect(await kickUser(refused(), 'a@b.c')).toEqual({ success: false, error: text })
    expect(await unblockUser(refused(), 'a@b.c')).toEqual({ success: false, error: text })
  })

  test('a refusal inside the answer', async () => {
    const { client } = fakeClient(async () => ({ success: false, errorMessage: text }))
    expect(await activateLicense(client, 'key')).toEqual({ error: 'activation_failed', message: text })
    expect(await deactivateLicense(client)).toEqual({ error: 'deactivation_failed', message: text })
  })
})
