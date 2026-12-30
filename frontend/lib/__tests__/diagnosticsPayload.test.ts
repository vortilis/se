/**
 * diagnosticsPayload.test.ts — which SyncDiagnostics answers are read: a hub's, whatever
 * time it carries; not the open core's, not a broken one.
 */

import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { readDiagnostics } from '../diagnosticsPayload'

beforeEach(() => {
  vi.spyOn(console, 'warn').mockImplementation(() => {})
  vi.spyOn(console, 'error').mockImplementation(() => {})
})
afterEach(() => vi.restoreAllMocks())

describe('readDiagnostics', () => {
  const answer = (payload: string, ts = Math.floor(Date.now() / 1000)) => ({ payload: new TextEncoder().encode(payload), ts })
  const hub = { state: 'active', plan: 'server-std', mode: 'standalone', daysUntilExpiry: 280, checkoutStale: false }

  test('reads a hub\'s answer', () => {
    expect(readDiagnostics(answer(JSON.stringify(hub)))).toEqual(hub)
  })

  // A computer whose clock is wrong is told the same as any other.
  test.each([-86_400, -31, 31, 86_400])('reads it %i seconds away from the browser\'s clock', (seconds) => {
    expect(readDiagnostics(answer(JSON.stringify(hub), Math.floor(Date.now() / 1000) + seconds))).toEqual(hub)
  })

  // The open core's Scout states its mode only: taken as a payload, it would give the
  // store a state that does not exist.
  test('refuses an answer without a license state', () => {
    expect(readDiagnostics(answer(JSON.stringify({ mode: 'standalone', ce: true })))).toBeNull()
    expect(readDiagnostics(answer('null'))).toBeNull()
  })

  test('refuses what is not JSON', () => {
    expect(readDiagnostics(answer('{{'))).toBeNull()
    expect(readDiagnostics(answer(''))).toBeNull()
  })
})
