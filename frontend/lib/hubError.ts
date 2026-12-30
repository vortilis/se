/**
 * hubError.ts — what a failed call to the hub says to a person.
 *
 * The hub's own sentence is shown. Two others may stand in its place and help nobody:
 * the browser's words for a broken connection ("Failed to fetch", "Load failed"), which
 * Connect keeps as the cause of its error, and the proxy's when no Scout is behind it.
 * Both mean the same: the hub did not answer.
 *
 * Free of Vue and Pinia: the kubectl pages, which are not part of the app, use it too.
 */
import { ConnectError } from '@connectrpc/connect'

export const NO_ANSWER_TEXT = 'The hub did not answer. Try again in a moment.'

/** The hub's refusal of a blocked person, in its words (VorPilot Server oidc/access.go). */
const BLOCKED = 'blocked by admin'

/**
 * Not the hub's words: Envoy's answers in its place, Connect's when the answer is not a
 * hub's or did not come in time, and what Go calls a request that ran out of time.
 */
const NOT_THE_HUBS = /^(upstream |no healthy upstream|stream timeout|HTTP \d{3}$|missing (trailer|message)$|the operation timed out|context (deadline exceeded|canceled)$)/i

/** The hub's own words in a failed call, as a sentence begins; null when it said nothing. */
export function hubWords(err: unknown): string | null {
  if (!(err instanceof ConnectError) || err.cause !== undefined) return null
  const words = err.rawMessage.trim()
  if (!words || NOT_THE_HUBS.test(words)) return null
  if (words.toLowerCase() === BLOCKED) return 'An administrator has blocked your access.'
  // A name keeps its case: kubectl, a field like ttl_seconds.
  return /^(?!kubectl\b)[a-z]+(?=[\s,:;.]|$)/.test(words) ? words.charAt(0).toUpperCase() + words.slice(1) : words
}

/** English text of a failed call. An error that is not of a call is this app's own: its message. */
export function hubErrorText(err: unknown): string {
  if (err instanceof ConnectError) return hubWords(err) ?? NO_ANSWER_TEXT
  return err instanceof Error ? err.message : String(err)
}
