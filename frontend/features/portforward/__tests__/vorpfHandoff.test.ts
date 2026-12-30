// vorpfHandoff.test.ts — the handoff of a remote session to vorpf:
// the token stays private and reaches
// vorpf only through the launched vorpf://attach link; the link is forgotten
// when settled, at its advertised expiry, and all at once on dispose.
import { afterEach, describe, expect, test, vi } from 'vitest'
import type { PortForwardCreateResult } from '@/services/adapters/types'
import {
  canOpenInVorpf,
  forgetAllHandoffs,
  forgetHandoff,
  handoffExpiresAt,
  openInVorpf,
  rememberHandoff,
} from '../vorpfHandoff'

function remote(sessionId: string, expiresIn = 300): Extract<PortForwardCreateResult, { mode: 'remote' }> {
  return {
    sessionId,
    mode: 'remote',
    localPort: 18080,
    token: 'temporary.jwt.token',
    serverAddress: 'grpcs://vorp.example.test:443',
    expiresIn,
  }
}

function captureLaunch(): { url: () => URL; click: ReturnType<typeof vi.spyOn> } {
  let launched = ''
  const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
    launched = this.href
  })
  return { url: () => new URL(launched), click }
}

describe('vorpfHandoff', () => {
  afterEach(() => {
    forgetAllHandoffs()
    vi.restoreAllMocks()
    vi.useRealTimers()
  })

  test('delivers the capability to vorpf only through the launched link', () => {
    rememberHandoff(remote('remote-session'), 80)
    expect(canOpenInVorpf('remote-session')).toBe(true)
    expect(handoffExpiresAt('remote-session')).toBeInstanceOf(Date)

    const launch = captureLaunch()
    expect(openInVorpf('remote-session')).toBe(true)
    expect(launch.click).toHaveBeenCalledOnce()
    const url = launch.url()
    expect(url.protocol).toBe('vorpf:')
    expect(url.hostname).toBe('attach')
    expect(url.searchParams.get('session')).toBe('remote-session')
    expect(url.searchParams.get('token')).toBe('temporary.jwt.token')
    expect(url.searchParams.get('targetPort')).toBe('80')

    // Nothing the module hands out besides carries the token, and nothing is stored.
    const seen = [canOpenInVorpf('remote-session'), handoffExpiresAt('remote-session'), { ...localStorage }, { ...sessionStorage }]
    expect(JSON.stringify(seen)).not.toContain('temporary.jwt.token')
  })

  test('a settled session can no longer be opened', () => {
    rememberHandoff(remote('remote-session'), 80)
    forgetHandoff('remote-session')
    expect(canOpenInVorpf('remote-session')).toBe(false)
    expect(handoffExpiresAt('remote-session')).toBeUndefined()
    expect(openInVorpf('remote-session')).toBe(false)
  })

  test('forgets a link at its advertised expiry', async () => {
    vi.useFakeTimers()
    vi.setSystemTime(new Date('2026-09-20T12:00:00Z'))
    rememberHandoff(remote('short-session', 1), 80)
    expect(canOpenInVorpf('short-session')).toBe(true)

    await vi.advanceTimersByTimeAsync(1000)
    expect(canOpenInVorpf('short-session')).toBe(false)
    expect(openInVorpf('short-session')).toBe(false)
  })

  test('dispose forgets every link', () => {
    rememberHandoff(remote('a'), 80)
    rememberHandoff(remote('b'), 443)
    forgetAllHandoffs()
    expect(canOpenInVorpf('a')).toBe(false)
    expect(canOpenInVorpf('b')).toBe(false)
  })
})
