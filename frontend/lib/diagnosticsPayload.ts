/**
 * diagnosticsPayload.ts — the SyncDiagnostics payload and how it is read.
 *
 * The payload only informs the page; the hub itself counts the seats and refuses, so
 * the answer is not signed (a hub of 0.19 or older still signs it; nobody checks), and
 * the time in it is not compared with the browser's clock: a computer whose clock is
 * wrong would refuse every answer. The open core reads no payload at all: alone it is
 * Desktop or Server CE, decided without a license.
 */

import type { DiagnosticsResponse } from '@/enterprise/services/adapters/types-licensing'

/** Parsed license payload from SyncDiagnostics (matches scout diagnosticsPayload struct) */
export interface LicensePayload {
  /** 'free': a hub without a license in force, whatever the reason; it works for up to
   *  10 people at a time. 'no-license': no licensing at all. */
  state: 'no-license' | 'free' | 'active' | 'expiring-soon' | 'expired'
  plan: 'none' | 'server-std' | 'server-pro'
      | 'server-beta'                                      // a free key
  /** Scout operating mode. Reported even with no license, so an SPA in
   *  front of an embedded Scout still reads as Desktop. */
  mode?: 'embedded' | 'standalone'
  /** Where the license in force came from; one value on the wire, which the page does
   *  not read. Absent: no license, or an older Scout. */
  provider?: string
  /** True when this deployment has licensing (every VorPilot Server hub). False for a
   *  standalone Scout without it. Absent only on a pre-mode-field Scout. The
   *  payload has no Server CE key: Server CE runs the open
   *  core's own Scout and web UI. */
  licensingRequired?: boolean
  /** An OIDC perimeter (oauth2-proxy) fronts this Scout — the ONLY precondition for
   *  the Sign out redirect. Independent of the licensing axis. Absent on an older
   *  Scout → treated as false (no dead Sign out button). */
  oidc?: boolean
  expiry?: string          // RFC3339
  daysUntilExpiry: number
  checkoutStale: boolean
  graceDaysRemaining?: number  // days left in grace period (only when state === 'expired', omitempty from Scout)
  fingerprint?: string  // Cluster HWID from Scout (format: HWID-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX)
  /** True when the license in force is an air-gapped one (TTL=0 LicenseData). */
  isAirgapped?: boolean
  /** The deployment keeps licensing out of the UI (SCOUT_LICENSE_UI_HIDDEN): no
   *  License tab, no warnings about the license. Beside the state, so both are
   *  known at once. Absent = false. Presentation only. */
  uiHidden?: boolean
  // NOTE: statusMessage is deliberately NOT here. It belongs to LicenseStatus (proto
  // field 17), not to the certificate — a refusal produces no certificate at all.
}

/**
 * The payload of a SyncDiagnostics answer, or null when it is not a hub's: the open
 * core's own Scout names no license state, and taking its answer would leave the store
 * with a state that does not exist.
 */
export function readDiagnostics(response: DiagnosticsResponse): LicensePayload | null {
  try {
    const parsed = JSON.parse(new TextDecoder().decode(response.payload)) as LicensePayload | null
    if (typeof parsed?.state !== 'string') {
      console.warn('[diagnostics] Not a hub\'s answer: no license state in it')
      return null
    }
    return parsed
  } catch (err) {
    console.error('[diagnostics] Unreadable answer:', err)
    return null
  }
}
