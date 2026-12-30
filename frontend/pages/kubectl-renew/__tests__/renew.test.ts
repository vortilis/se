/**
 * renew.test.ts — the kubectl lease renewal page: only
 * RenewKubeLease is called, never GetSession or ListClusters (the page must
 * work while the UI is blocked); each outcome; the sign-in link comes back
 * to the page.
 */
import { describe, it, expect, vi } from 'vitest'
import { Code, ConnectError } from '@connectrpc/connect'
import { describe as describeOutcome, renewLease, signInUrl, type LeaseRenewer } from '../renew'

/** A client that records every method name it is asked for. */
function recordingClient(renew: LeaseRenewer['renewKubeLease']) {
  const touched: string[] = []
  const client = new Proxy({} as LeaseRenewer, {
    get(_, name: string) {
      touched.push(name)
      return name === 'renewKubeLease' ? renew : vi.fn()
    },
  })
  return { client, touched }
}

describe('renewLease', () => {
  it('calls RenewKubeLease and nothing else', async () => {
    const { client, touched } = recordingClient(async () => ({ leaseExpiresAt: { seconds: 1_800_000_000n, nanos: 500_000_000 } }))
    const outcome = await renewLease(client)
    expect(touched).toEqual(['renewKubeLease'])
    expect(outcome).toEqual({ kind: 'renewed', until: new Date(1_800_000_000_500) })
  })

  it('reports a user without tokens', async () => {
    const { client } = recordingClient(async () => ({}))
    expect(await renewLease(client)).toEqual({ kind: 'no-tokens' })
  })

  it('asks to sign in again for an old sign-in or none', async () => {
    for (const err of [
      new ConnectError('your sign-in is too old for kubectl access; sign in to VorPilot again', Code.FailedPrecondition),
      new ConnectError('a signed-in user is required', Code.Unauthenticated),
    ]) {
      const { client } = recordingClient(async () => { throw err })
      expect((await renewLease(client)).kind).toBe('sign-in')
    }
  })

  it('says kubectl access is off rather than asking to sign in', async () => {
    const { client } = recordingClient(async () => {
      throw new ConnectError('kubectl access is not enabled on this deployment', Code.FailedPrecondition)
    })
    expect(await renewLease(client)).toEqual({ kind: 'error', message: 'kubectl access is not enabled on this VorPilot.' })
  })

  it("keeps an administrator's refusal, which no sign-in helps", async () => {
    for (const message of [
      'kubectl access is turned off for you by an administrator',
      'kubectl access is not available: the groups an administrator set for you are invalid; ask an administrator',
    ]) {
      const { client } = recordingClient(async () => { throw new ConnectError(message, Code.FailedPrecondition) })
      expect(await renewLease(client)).toEqual({ kind: 'error', message })
    }
  })

  it.each([
    [new ConnectError('the visibility policy is not loaded yet', Code.Unavailable), 'The visibility policy is not loaded yet'],
    [new ConnectError('blocked by admin', Code.PermissionDenied), 'An administrator has blocked your access.'],
    [new ConnectError('no healthy upstream', Code.Unavailable), 'VorPilot did not answer. Try again in a moment.'],
    [ConnectError.from(new TypeError('Failed to fetch')), 'VorPilot did not answer. Try again in a moment.'],
  ])('says what the hub said, or that nothing answered: %s', async (err, message) => {
    const { client } = recordingClient(async () => { throw err })
    expect(await renewLease(client)).toEqual({ kind: 'error', message })
  })
})

describe('what the page says', () => {
  it('names the user signed in here: kubectl may work as another', () => {
    const none = describeOutcome({ kind: 'no-tokens' }, 'backup@example.com')
    expect(none.detail).toContain('backup@example.com has no kubectl tokens. If your kubectl works as another user, sign in as that user.')
    expect(describeOutcome({ kind: 'renewed', until: new Date(0) }, 'dev@example.com').detail).toContain('The kubectl tokens of dev@example.com work until')
  })

  it('works without the name', () => {
    expect(describeOutcome({ kind: 'no-tokens' }, null).detail).toMatch(/^The user signed in here has no kubectl tokens/)
    expect(describeOutcome({ kind: 'renewed', until: new Date(0) }, null).detail).toContain('The kubectl tokens of your user work until')
  })

  it("keeps the hub's words", () => {
    expect(describeOutcome({ kind: 'error', message: 'no available seats' }, 'dev@example.com')).toEqual({ status: 'Renewal failed', detail: 'no available seats' })
    expect(describeOutcome({ kind: 'sign-in', message: 'too old' }, null)).toEqual({ status: 'Sign in again', detail: 'too old' })
  })
})

describe('signInUrl', () => {
  it('signs in through oauth2-proxy and returns to the page', () => {
    expect(signInUrl('https://hub')).toBe('https://hub/oauth2/start?rd=%2Fkubectl-renew.html')
  })
})
