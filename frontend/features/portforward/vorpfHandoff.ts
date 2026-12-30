/**
 * vorpfHandoff.ts — the capability that hands a just-created remote session
 * to vorpf.
 *
 * The attach link carries the session token, so it stays in this module's
 * private, non-reactive map: nothing outside sees it, nothing persists it, a
 * page reload loses it. What the UI may know is reactive — which sessions can
 * still be opened, and until when. A link is forgotten at its advertised
 * expiry, and when the core reports the session settled (attached, closing,
 * closed, removed, no longer listed).
 *
 * Module state, not a Pinia store: the extension wires these functions in
 * before Pinia exists (extensions/types.ts contract).
 */
import { shallowRef, triggerRef } from 'vue'
import type { PortForwardCreateResult } from '@/services/adapters/types'
import { buildVorpfAttachUrl, launchVorpfUrl } from '@/enterprise/lib/vorpf'

type RemoteResult = Extract<PortForwardCreateResult, { mode: 'remote' }>

interface Handoff {
  url: string
  expiresAt: Date
}

const handoffs = new Map<string, Handoff>()
const timers = new Map<string, ReturnType<typeof setTimeout>>()
/** The sessions with a live handoff, with their expiry — what the UI may read. */
const live = shallowRef<Map<string, Date>>(new Map())

/** Keep the link for a just-created remote session until it expires. */
export function rememberHandoff(result: RemoteResult, targetPort: number): void {
  forgetHandoff(result.sessionId)
  const expiresAt = new Date(Date.now() + result.expiresIn * 1000)
  handoffs.set(result.sessionId, { url: buildVorpfAttachUrl(result, targetPort), expiresAt })
  live.value.set(result.sessionId, expiresAt)
  triggerRef(live)
  timers.set(result.sessionId, setTimeout(
    () => forgetHandoff(result.sessionId),
    Math.max(0, expiresAt.getTime() - Date.now()),
  ))
}

export function forgetHandoff(sessionId: string): void {
  const timer = timers.get(sessionId)
  if (timer) clearTimeout(timer)
  timers.delete(sessionId)
  handoffs.delete(sessionId)
  if (live.value.delete(sessionId)) triggerRef(live)
}

export function forgetAllHandoffs(): void {
  for (const sessionId of [...handoffs.keys()]) forgetHandoff(sessionId)
}

/** Whether the session can still be opened in vorpf from this page (reactive). */
export function canOpenInVorpf(sessionId: string): boolean {
  return live.value.has(sessionId)
}

/** When the session's handoff expires; undefined without one (reactive). */
export function handoffExpiresAt(sessionId: string): Date | undefined {
  return live.value.get(sessionId)
}

/** Deliver a still-live link to vorpf. The token never leaves this module. */
export function openInVorpf(sessionId: string): boolean {
  const handoff = handoffs.get(sessionId)
  if (!handoff) return false
  if (handoff.expiresAt.getTime() <= Date.now()) {
    forgetHandoff(sessionId)
    return false
  }
  launchVorpfUrl(handoff.url)
  return true
}
