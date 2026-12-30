/**
 * page.test.ts — /kubectl-renew.html as the user sees it:
 * once renewed, only a small link for a kubectl that works as another user is
 * left; with nothing to renew, the switch is a button again.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { Code, ConnectError } from '@connectrpc/connect'
import html from '../../kubectl-renew.html?raw'
import { readLicenseKeyCache, writeLicenseKeyCache } from '@/enterprise/lib/licensing/licenseKeyCache'
import { openPage, press, pressable, screen, signIn } from '../../__tests__/pageHarness'

const { renewKubeLease } = vi.hoisted(() => ({ renewKubeLease: vi.fn() }))
vi.mock('@connectrpc/connect', async (original) => ({
  ...await original<typeof import('@connectrpc/connect')>(),
  createClient: () => ({ renewKubeLease }),
}))

const lease = { leaseExpiresAt: { seconds: 1_800_000_000n, nanos: 0 } }

async function open(): Promise<void> {
  openPage(html, '/kubectl-renew.html')
  await import('../main')
}
const switchClasses = () => document.getElementById('switch')?.className

beforeEach(() => {
  sessionStorage.clear()
  renewKubeLease.mockReset().mockResolvedValue(lease)
  signIn('dev@example.com')
})
afterEach(() => {
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
})

describe('the renewal page', () => {
  it('is done once renewed: only a small link for another user is left', async () => {
    await open()
    await vi.waitFor(() => expect(screen()[0]).toBe('kubectl access renewed'))
    expect(pressable()).toEqual(['kubectl works as another user?'])
    expect(switchClasses()).toBe('quiet')
    expect(document.getElementById('status')?.className).toBe('done')
  })

  it('switches the user from that link, and can again when the browser brings the page back', async () => {
    const assign = vi.spyOn(window.location, 'assign').mockImplementation(() => {})
    writeLicenseKeyCache('vorp.pd.abc123xyz', 'dev@example.com')
    await open()
    await vi.waitFor(() => expect(pressable()).toEqual(['kubectl works as another user?']))
    press('kubectl works as another user?')
    expect(assign).toHaveBeenCalledWith(expect.stringContaining('/oauth2/sign_out?rd='))
    // It signs out without the app, whose sign-out would forget this (index.ts).
    expect(readLicenseKeyCache()).toBeNull()
    expect(pressable()).toEqual([])
    window.dispatchEvent(Object.assign(new Event('pageshow'), { persisted: true }))
    expect(pressable()).toEqual(['kubectl works as another user?'])
    expect(sessionStorage.length).toBe(0)
    expect(renewKubeLease).toHaveBeenCalledTimes(1)
  })

  it('offers a sign-in when this one is too old', async () => {
    renewKubeLease.mockRejectedValue(new ConnectError('your sign-in is too old for kubectl access; sign in to VorPilot again', Code.FailedPrecondition))
    await open()
    await vi.waitFor(() => expect(pressable()).toEqual(['Sign in as another user', 'Sign in']))
    expect(document.getElementById('status')?.className).toBe('')
  })

  it('offers the switch as a button when this user has nothing to renew', async () => {
    renewKubeLease.mockResolvedValue({})
    await open()
    await vi.waitFor(() => expect(pressable()).toEqual(['Sign in as another user', 'Open VorPilot']))
    expect(switchClasses()).toBe('')
  })

  it('goes from a failure to the renewed screen on Try again', async () => {
    renewKubeLease.mockRejectedValueOnce(new ConnectError('the visibility policy is not loaded yet', Code.Unavailable))
    await open()
    await vi.waitFor(() => expect(pressable()).toEqual(['Sign in as another user', 'Try again']))
    press('Try again')
    await vi.waitFor(() => expect(screen()[0]).toBe('kubectl access renewed'))
    expect(pressable()).toEqual(['kubectl works as another user?'])
  })

  it('leaves nothing to press when it does not know who is signed in', async () => {
    signIn(null)
    await open()
    await vi.waitFor(() => expect(screen()[0]).toBe('kubectl access renewed'))
    expect(pressable()).toEqual([])
  })
})
