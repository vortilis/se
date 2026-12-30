/**
 * types-licensing.ts — TypeScript interfaces for licensing responses, and the
 * license and seat members they add to ScoutClientAdapter (declared
 * here by module augmentation, provided by the licensing adapter part,
 * grpcWeb-licensing.ts; the core's adapter interface knows nothing of them).
 * DiagnosticsResponse is read by lib/diagnosticsPayload.ts.
 * LicenseOperationResult is the response shape for activate/deactivate.
 * LicenseStatusResponse is the rich status from Scout's LicenseService.
 */

import type { SeatHold } from './types-session'

declare module '@/services/adapters/types' {
  interface ScoutClientAdapter {
    // MetaService - License Diagnostics (a pure read of Scout's license state)
    syncDiagnostics?(nonce: Uint8Array): Promise<DiagnosticsResponse>
    // LicenseService - activation, the air-gapped file, status
    activateLicense?(key: string): Promise<LicenseOperationResult>
    deactivateLicense?(): Promise<LicenseOperationResult>
    importLicense?(file: Uint8Array): Promise<LicenseOperationResult>
    getLicenseStatus?(): Promise<LicenseStatusResponse>
    /** The hub's free key; termsVersion is of the License Key Terms shown to the administrator. */
    requestFreeKey?(termsVersion: string): Promise<LicenseOperationResult>
    /** Who holds a seat now and with what. Admin-only. */
    listSeats?(): Promise<SeatList>
    /** Free one person's seat. Admin-only. */
    releaseSeat?(email: string): Promise<{ success: boolean; error?: string }>
    /** Block a user until unblockUser: the UI, port-forwards and kubectl close on every replica
     *  of the hub. Admin-only. Proto: KickUserRequest.email */
    kickUser?(email: string): Promise<{ success: boolean; error?: string }>
    /** Unblock a previously kicked user. Admin-only. */
    unblockUser?(email: string): Promise<{ success: boolean; error?: string }>
    /** List the blocked users. Admin-only. */
    listBlockedUsers?(): Promise<BlockedUserInfo[]>
  }
}

/** HubAdminService.ListSeats. */
export interface SeatList {
  seats: SeatInfo[]
  /** Seats allowed now; 0 = unlimited. */
  maxSeats: number
  /** Whose seat was freed and who cannot take one again yet. */
  held: HeldUserInfo[]
}

/** A person whose seat an administrator freed a moment ago; they hold none. */
export interface HeldUserInfo extends SeatHold {
  email: string
}

/** One person holding a seat; at least one of ui, portForward and kubectl holds it. */
export interface SeatInfo {
  email: string
  ui: boolean
  portForward: boolean
  kubectl: boolean
  /** Unix seconds of the latest use of the UI or kubectl; 0 when only a port-forward holds it. */
  lastSeenUnix: number
}

/** Raw response from SyncDiagnostics */
export interface DiagnosticsResponse {
  /** Plaintext JSON payload bytes */
  payload: Uint8Array
  /** When the hub answered, by its clock (Unix seconds). */
  ts: number
}

/** Outcome of a license operation; `message` is a sentence for the administrator. */
export interface LicenseOperationResult {
  ok?: boolean
  error?: string
  message?: string
}

/** Response from GetLicenseStatus -- matches LicenseStatus proto message. In state 'free'
 *  the rest describes the license that is not in force, if the hub holds one. */
export interface LicenseStatusResponse {
  state: string
  plan: string
  provider: string
  mode: string
  expiry: string
  daysUntilExpiry: number
  graceDaysRemaining: number
  hwid: string
  orderId: string
  licenseKey: string       // masked: "vorp.pd.ab***xyz"
  customerEmail: string
  lastValidated: string    // RFC3339
  isAirgapped: boolean
  /** Why the license is not in force and what to do about it: the platform's own sentence,
   *  or the hub's (proto field 17). '' when there is nothing to explain. */
  statusMessage: string
}

/**
 * Blocked user info from HubAdminService.ListBlockedUsers RPC.
 * Note: the timestamp is `number` (not `bigint`) because the gRPC-Web mapper
 * converts proto int64 (bigint) to number via Number().
 */
export interface BlockedUserInfo {
  /** Email of the blocked user */
  email: string
  /** Unix timestamp (seconds) when the user was blocked; 0 when the record does not say. */
  blockedAtUnix: number
  /** The administrator who did it; empty when the record does not say. */
  blockedBy: string
}
