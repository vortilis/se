/**
 * approve.ts — the logic of /kubectl-approve.html: approve the
 * token a one-command setup made on the user's machine. The setup script
 * opens this page (behind a fresh sign-in) with the token's id, the hex
 * SHA-256 of its secret and the machine's name; the secret itself never comes
 * to the browser.
 *
 * The code shown is the first eight hex digits of the hash, the same the
 * script prints: it cannot be shown for another request without that
 * request's hash, so a user comparing it knows the page belongs to their
 * terminal. Only ApproveKubeToken is called; nothing else of Scout is touched.
 *
 * Who is signed in comes from oauth2-proxy's /oauth2/userinfo (same origin,
 * same cookie), so the user sees whom the token would act as and can switch.
 * The page leaves for a sign-in on its own at most once per request:
 * a one-shot mark in sessionStorage says it already did, so a sign-in the hub
 * still finds too old shows a link instead of looping.
 */
import { Code, ConnectError } from '@connectrpc/connect'
import { APPROVED_REQUESTS_KEY } from '@/enterprise/lib/forgetUser'
import { hubWords } from '@/enterprise/lib/hubError'
import { isKubeAccessAbsent, isTokenLimit, needsSignIn } from '@/enterprise/lib/kubectlPolicy'

export interface ApproveRequest {
  id: string
  hash: string
  /** The machine's name as the script sent it, made safe for display. */
  host: string
}

/** The one call this page makes. */
export interface TokenApprover {
  approveKubeToken(request: { id: string; secretHash: string; label: string }, options: { timeoutMs: number }): Promise<unknown>
}

/** Above the hub proxy's own 30 s, which answers first where it can. */
const approveTimeoutMs = 40_000

export type ApproveOutcome =
  | { kind: 'approved' }
  | { kind: 'already' }
  | { kind: 'sign-in'; message: string }
  | { kind: 'limit'; message: string }
  /** The hub refused: there is no token. */
  | { kind: 'error'; message: string }
  /** No clear answer: the hub may have made the token before it was lost. */
  | { kind: 'unclear'; message: string }

const unclearCodes = [Code.Unavailable, Code.DeadlineExceeded, Code.Unknown, Code.Canceled, Code.Internal]

/** The machine's name when it has none; the scripts send the same word. */
const unknownHost = 'unknown'

/** The request in the page's query, or null when it is not one a script makes. */
export function parseRequest(search: string): ApproveRequest | null {
  const params = new URLSearchParams(search)
  const id = params.get('id') ?? ''
  const hash = params.get('hash') ?? ''
  if (!/^[0-9a-f]{20}$/.test(id) || !/^[0-9a-f]{64}$/.test(hash)) return null
  const host = (params.get('host') ?? '').replace(/[^A-Za-z0-9.-]/g, '-').slice(0, 40) || unknownHost
  return { id, hash, host }
}

/** "ABCD-EF12": the code the script printed. */
export function codeOf(hash: string): string {
  const head = hash.slice(0, 8).toUpperCase()
  return `${head.slice(0, 4)}-${head.slice(4)}`
}

export async function approve(client: TokenApprover, request: ApproveRequest): Promise<ApproveOutcome> {
  try {
    await client.approveKubeToken({ id: request.id, secretHash: request.hash, label: `setup on ${request.host}` }, { timeoutMs: approveTimeoutMs })
    return { kind: 'approved' }
  } catch (err) {
    if (err instanceof ConnectError) {
      if (err.code === Code.AlreadyExists) return { kind: 'already' }
      if (isKubeAccessAbsent(err)) return { kind: 'error', message: 'kubectl access is not enabled on this VorPilot.' }
      const words = hubWords(err)
      if (needsSignIn(err)) return { kind: 'sign-in', message: words ?? 'Sign in again to approve kubectl access.' }
      // Its other ResourceExhausted is no free seat, which revoking a token does not help.
      if (words && isTokenLimit(err)) return { kind: 'limit', message: words }
      if (words) return { kind: unclearCodes.includes(err.code) ? 'unclear' : 'error', message: words }
    }
    return { kind: 'unclear', message: 'VorPilot did not answer. Try again in a moment.' }
  }
}

/**
 * This browser's memory of approved requests: a link opened again after the
 * approval (the terminal's link clicked twice, the browser's history) says so
 * at once instead of offering to approve again. A request's token waits for
 * the script ten minutes at most, so a day is far beyond any revisit. Per
 * browser only, and best effort: without storage the page just offers the
 * button, and Scout answers "already approved". Who approved is kept too: the
 * browser may hold another user's session by the time the link is opened again. A
 * sign-out here forgets them all (lib/forgetUser.ts).
 */
export interface ApprovalMemory {
  getItem(key: string): string | null
  setItem(key: string, value: string): void
}

const approvedTTL = 24 * 60 * 60 * 1000

/** An approval this browser made: when (ms), and as whom where that was known. */
interface Approval {
  at: number
  user: string | null
}

function approvals(memory: ApprovalMemory, now: number): Record<string, Approval> {
  const kept: Record<string, Approval> = {}
  try {
    const stored: unknown = JSON.parse(memory.getItem(APPROVED_REQUESTS_KEY) ?? '{}')
    if (stored && typeof stored === 'object') {
      for (const [id, entry] of Object.entries(stored as Record<string, unknown>)) {
        // Earlier versions kept the time alone.
        const { at, user } = (typeof entry === 'number' ? { at: entry } : entry ?? {}) as Record<string, unknown>
        if (typeof at === 'number' && now - at >= 0 && now - at < approvedTTL) kept[id] = { at, user: typeof user === 'string' ? user : null }
      }
    }
  } catch {
    // A broken entry is forgotten, not fatal.
  }
  return kept
}

/** Remembers that request id was approved at now (ms) as user, forgetting old ones. */
export function rememberApproved(memory: ApprovalMemory | null, id: string, user: string | null, now: number): void {
  if (!memory) return
  try {
    const kept = approvals(memory, now)
    kept[id] = { at: now, user }
    memory.setItem(APPROVED_REQUESTS_KEY, JSON.stringify(kept))
  } catch {
    // Storage full or blocked: the page works without it.
  }
}

/**
 * This browser's approval of request id within the last day, or null. Older
 * ones are cleared on the way: they name users.
 */
export function approvalOf(memory: ApprovalMemory | null, id: string, now: number): { user: string | null } | null {
  if (!memory) return null
  const kept = approvals(memory, now)
  try {
    const stored = memory.getItem(APPROVED_REQUESTS_KEY)
    if (stored !== null && stored !== JSON.stringify(kept)) memory.setItem(APPROVED_REQUESTS_KEY, JSON.stringify(kept))
  } catch {
    // Storage full or blocked: they are only not read.
  }
  return Object.hasOwn(kept, id) ? { user: kept[id].user } : null
}

/**
 * What the page says once the request is approved, the same right after the
 * click and when the link is opened again. It speaks of the approval, not of
 * kubectl: whether the terminal still waited for it, or the token was revoked
 * or replaced since, the page cannot know.
 */
export function approvedText(host: string, user: string | null): string {
  const kubectl = host === unknownHost ? 'kubectl' : `kubectl on ${host}`
  const what = user ? `${kubectl} was allowed to act as ${user}` : `Access for ${kubectl} was approved`
  return `${what}. Go back to the terminal: the setup finishes on its own. If it stopped waiting, run the command again. You can close this tab.`
}

/** Signs in again and comes back to this very request. */
export function signInUrl(origin: string, pathAndQuery: string): string {
  return `${origin}/oauth2/start?rd=${encodeURIComponent(pathAndQuery)}`
}

/**
 * Signs out of VorPilot and straight into a new sign-in that comes back to
 * this very request. oauth2-proxy accepts a same-origin path as rd.
 */
export function switchUserUrl(origin: string, pathAndQuery: string): string {
  return `${origin}/oauth2/sign_out?rd=${encodeURIComponent(`/oauth2/start?rd=${encodeURIComponent(pathAndQuery)}`)}`
}

const nameMax = 100

/**
 * The name to show from an /oauth2/userinfo answer: the email, which is the
 * claim the hub identifies the user by, else the preferred username. The
 * "user" field is not shown: some providers (Dex) put an opaque subject there.
 */
export function nameOf(info: unknown): string | null {
  if (!info || typeof info !== 'object') return null
  const { email, preferredUsername } = info as Record<string, unknown>
  for (const value of [email, preferredUsername]) {
    if (typeof value === 'string' && value.trim()) return value.trim().slice(0, nameMax)
  }
  return null
}

/** The fetch this page needs, narrowed for tests. */
export type UserInfoFetch = (url: string, init: RequestInit) => Promise<Pick<Response, 'ok' | 'json'>>

/** How long the page waits for the name before it goes on without one. */
export const userInfoTimeoutMs = 3000

/**
 * Who is signed in in this browser, or null when that is not known (no
 * answer in time, an error, not JSON): the page then works without a name.
 */
export async function signedInAs(fetchUserInfo: UserInfoFetch): Promise<string | null> {
  try {
    const response = await fetchUserInfo('/oauth2/userinfo', {
      credentials: 'same-origin',
      cache: 'no-store',
      headers: { Accept: 'application/json' },
      signal: AbortSignal.timeout(userInfoTimeoutMs),
    })
    if (!response.ok) return null
    return nameOf(await response.json())
  } catch {
    return null
  }
}

/**
 * Why the page left for a sign-in: "fresh" when the hub found the sign-in too
 * old, "switch" when the user asked for another one (from: the name before).
 */
export interface RedirectMark {
  id: string
  reason: 'fresh' | 'switch'
  from: string | null
}

export interface RedirectMemory extends ApprovalMemory {
  removeItem(key: string): void
}

const redirectKey = 'vorpilot.kubectl-approve.redirect'
/** As long as the script waits for its request. */
const redirectTTL = 10 * 60 * 1000

/** Records why the page leaves; false when it could not be recorded. */
export function markRedirect(memory: RedirectMemory | null, mark: RedirectMark, now: number): boolean {
  if (!memory) return false
  try {
    memory.setItem(redirectKey, JSON.stringify({ ...mark, at: now }))
    return true
  } catch {
    return false
  }
}

/**
 * The mark for request id, read once: it is removed whatever it holds, so a
 * later load of the page does not take it for a fresh return.
 */
export function takeRedirect(memory: RedirectMemory | null, id: string, now: number): RedirectMark | null {
  if (!memory) return null
  try {
    const raw = memory.getItem(redirectKey)
    if (raw === null) return null
    memory.removeItem(redirectKey)
    const stored: unknown = JSON.parse(raw)
    if (!stored || typeof stored !== 'object') return null
    const { id: markId, reason, from, at } = stored as Record<string, unknown>
    if (markId !== id || (reason !== 'fresh' && reason !== 'switch') || typeof at !== 'number') return null
    if (now - at < 0 || now - at >= redirectTTL) return null
    return { id, reason, from: typeof from === 'string' ? from : null }
  } catch {
    return null
  }
}

const unclearKey = 'vorpilot.kubectl-approve.unclear'

/** Records that an attempt for request id got no clear answer, for this tab's later loads of the page. */
export function markUnclear(memory: ApprovalMemory | null, id: string): void {
  try {
    memory?.setItem(unclearKey, id)
  } catch {
    // Storage full or blocked: known until the page is loaded again.
  }
}

/** Whether an attempt for request id in this tab got no clear answer. */
export function wasUnclear(memory: ApprovalMemory | null, id: string): boolean {
  try {
    return memory?.getItem(unclearKey) === id
  } catch {
    return false
  }
}

/**
 * What to do when the hub asks for a new sign-in: leave for it on its own
 * once, only when that was recorded. Right after a sign-in this page asked
 * for (either reason), or without storage, show a link and let the user
 * decide: another automatic one could only repeat.
 */
export function onSignInNeeded(justSignedIn: boolean, marked: () => boolean): 'redirect' | 'link' {
  if (justSignedIn) return 'link'
  return marked() ? 'redirect' : 'link'
}
