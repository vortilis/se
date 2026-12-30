/**
 * renew.ts — the logic of /kubectl-renew.html: renew the caller's
 * kubectl lease and say what happened. A page of its own, not a route of the
 * app: the app starts session polling, cluster loading and the seat overlay on
 * every route, and this page needs none of it. The renewal takes a seat like the
 * UI: with none free, or for a blocked user, the hub's refusal
 * is shown as it is.
 *
 * Only RenewKubeLease is called; nothing else of Scout is touched.
 */
import { dateTimeText } from '@/enterprise/lib/dates'
import { hubWords } from '@/enterprise/lib/hubError'
import { isKubeAccessAbsent, needsSignIn } from '@/enterprise/lib/kubectlPolicy'

/** The one call this page makes. */
export interface LeaseRenewer {
  renewKubeLease(request: Record<string, never>): Promise<{ leaseExpiresAt?: { seconds: bigint; nanos: number } }>
}

export type RenewOutcome =
  | { kind: 'renewed'; until: Date }
  | { kind: 'no-tokens' }
  | { kind: 'sign-in'; message: string }
  | { kind: 'error'; message: string }

export async function renewLease(client: LeaseRenewer): Promise<RenewOutcome> {
  try {
    const response = await client.renewKubeLease({})
    const end = response.leaseExpiresAt
    if (!end) return { kind: 'no-tokens' }
    return { kind: 'renewed', until: new Date(Number(end.seconds) * 1000 + Math.floor(end.nanos / 1e6)) }
  } catch (err) {
    if (isKubeAccessAbsent(err)) return { kind: 'error', message: 'kubectl access is not enabled on this VorPilot.' }
    const words = hubWords(err)
    if (needsSignIn(err)) return { kind: 'sign-in', message: words ?? 'Sign in again to renew kubectl access.' }
    return { kind: 'error', message: words ?? 'VorPilot did not answer. Try again in a moment.' }
  }
}

/**
 * What the page says. It renews the access of whoever is signed in in this
 * browser, and the link comes from a terminal whose kubectl may act as another
 * user: so it names the user where that is known.
 */
export function describe(outcome: RenewOutcome, name: string | null): { status: string; detail: string } {
  switch (outcome.kind) {
    case 'renewed':
      return {
        status: 'kubectl access renewed',
        detail: `The kubectl tokens of ${name ?? 'your user'} work until ${dateTimeText(outcome.until)}. You can close this tab.`,
      }
    case 'no-tokens':
      return {
        status: 'Nothing to renew',
        detail: `${name ?? 'The user signed in here'} has no kubectl tokens. If your kubectl works as another user, sign in as that user. To get a token for this one, open VorPilot: Settings, kubectl access.`,
      }
    case 'sign-in':
      return { status: 'Sign in again', detail: outcome.message }
    case 'error':
      return { status: 'Renewal failed', detail: outcome.message }
  }
}

/** Where oauth2-proxy signs the user in again and comes back here. */
export function signInUrl(origin: string): string {
  return `${origin}/oauth2/start?rd=${encodeURIComponent('/kubectl-renew.html')}`
}
