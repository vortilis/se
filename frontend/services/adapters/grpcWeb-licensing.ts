/**
 * grpcWeb-licensing.ts — Licensing operations of a licensed hub over gRPC-Web,
 * and the adapter part that puts them on the GrpcWebAdapter
 * (createGrpcWebLicensing, built over the adapter's transport). Includes:
 *   - SyncDiagnostics (unary, Connect-ES via Envoy proxy)
 *   - ActivateLicense / DeactivateLicense / GetLicenseStatus / ImportLicense
 *     and the free key (Scout LicenseService)
 *   - seat management: ListSeats / ReleaseSeat / KickUser / UnblockUser /
 *     ListBlockedUsers (HubAdminService)
 */
import { createClient, type Client, type Transport } from '@connectrpc/connect'
import { MetaService } from '@/gen/scout/v1/meta_pb.js'
import { HubAdminService } from '@/enterprise/gen/scout/v1/hub_admin_pb.js'
import { LicenseService } from '@/enterprise/gen/scout/v1/license_pb.js'
import { hubErrorText } from '@/enterprise/lib/hubError'
import type { ScoutClientAdapter } from '@/services/adapters/types'
import type { DiagnosticsResponse, LicenseOperationResult, LicenseStatusResponse, BlockedUserInfo, SeatList } from './types-licensing'

/** The license and seat members of ScoutClientAdapter (types-licensing.ts) over `transport`. */
export function createGrpcWebLicensing(transport: Transport): Partial<ScoutClientAdapter> {
  const meta = createClient(MetaService, transport)
  const license = createClient(LicenseService, transport)
  const hubAdmin = createClient(HubAdminService, transport)
  return {
    syncDiagnostics: (nonce) => syncDiagnostics(meta, nonce),
    activateLicense: (key) => activateLicense(license, key),
    importLicense: (file) => importLicense(license, file),
    deactivateLicense: () => deactivateLicense(license),
    getLicenseStatus: () => getLicenseStatus(license),
    requestFreeKey: (termsVersion) => requestFreeKey(license, termsVersion),
    listSeats: () => listSeats(hubAdmin),
    releaseSeat: (email) => releaseSeat(hubAdmin, email),
    kickUser: (email) => kickUser(hubAdmin, email),
    unblockUser: (email) => unblockUser(hubAdmin, email),
    listBlockedUsers: () => listBlockedUsers(hubAdmin),
  }
}

/**
 * Call MetaService.SyncDiagnostics via gRPC-Web.
 * Connect-ES v2: proto bytes fields map to Uint8Array natively.
 * Proto int64 maps to bigint — convert to number for our interface.
 */
export async function syncDiagnostics(
  client: Client<typeof MetaService>,
  nonce: Uint8Array,
): Promise<DiagnosticsResponse> {
  const resp = await client.syncDiagnostics({ nonce })
  return {
    payload: resp.payload,
    ts: Number(resp.ts),
  }
}

/** Activate license via gRPC-Web -> Scout LicenseService. */
export async function activateLicense(
  client: Client<typeof LicenseService>,
  key: string,
): Promise<LicenseOperationResult> {
  try {
    const resp = await client.activate({ licenseKey: key })
    return resp.success ? { ok: true } : { error: 'activation_failed', message: resp.errorMessage }
  } catch (err) {
    return { error: 'activation_failed', message: hubErrorText(err) }
  }
}

/**
 * Install an air-gapped license file (.lic) via Scout LicenseService.ImportLicense.
 * Scout verifies everything before writing, and refuses with a code and a
 * sentence meant for the user (wrong cluster, expired, not a license file…), so a
 * ConnectError is returned as a message rather than thrown.
 */
export async function importLicense(
  client: Client<typeof LicenseService>,
  file: Uint8Array,
): Promise<LicenseOperationResult> {
  try {
    const resp = await client.importLicense({ licenseFile: file })
    return resp.success ? { ok: true } : { error: 'import_failed' }
  } catch (err) {
    return { error: 'import_failed', message: hubErrorText(err) }
  }
}

/** Deactivate license via gRPC-Web -> Scout LicenseService. */
export async function deactivateLicense(
  client: Client<typeof LicenseService>,
): Promise<LicenseOperationResult> {
  try {
    const resp = await client.deactivate({})
    return resp.success ? { ok: true } : { error: 'deactivation_failed', message: resp.errorMessage }
  } catch (err) {
    return { error: 'deactivation_failed', message: hubErrorText(err) }
  }
}

/** Get license status via gRPC-Web -> Scout LicenseService. */
export async function getLicenseStatus(
  client: Client<typeof LicenseService>,
): Promise<LicenseStatusResponse> {
  const resp = await client.getStatus({})
  const s = resp.status!
  return {
    state: s.state,
    plan: s.plan,
    provider: s.provider,
    mode: s.mode,
    expiry: s.expiry,
    daysUntilExpiry: s.daysUntilExpiry,
    graceDaysRemaining: s.graceDaysRemaining,
    hwid: s.hwid,
    orderId: s.orderId,
    licenseKey: s.licenseKey,
    customerEmail: s.customerEmail,
    lastValidated: s.lastValidated,
    isAirgapped: s.isAirgapped,
    statusMessage: s.statusMessage, // proto field 17; the reason shown to the user
  }
}

/** List who holds a seat via gRPC-Web -> Scout HubAdminService. Admin-only; errors propagate. */
export async function listSeats(client: Client<typeof HubAdminService>): Promise<SeatList> {
  const resp = await client.listSeats({})
  return {
    maxSeats: resp.maxSeats,
    seats: resp.seats.map(s => ({
      email: s.email, ui: s.ui, portForward: s.portForward, kubectl: s.kubectl, lastSeenUnix: Number(s.lastSeenUnix),
    })),
    held: resp.held.map(h => ({ email: h.email, untilUnix: Number(h.untilUnix), freedBy: h.freedBy })),
  }
}

/** Free a seat via gRPC-Web -> Scout HubAdminService. Admin-only. */
export async function releaseSeat(
  client: Client<typeof HubAdminService>,
  email: string,
): Promise<{ success: boolean; error?: string }> {
  try {
    await client.releaseSeat({ email })
    return { success: true }
  } catch (error) {
    return { success: false, error: hubErrorText(error) }
  }
}

/** Block a user via gRPC-Web -> Scout HubAdminService. Admin-only. */
export async function kickUser(
  client: Client<typeof HubAdminService>,
  email: string,
): Promise<{ success: boolean; error?: string }> {
  try {
    await client.kickUser({ email })
    return { success: true }
  } catch (error) {
    return { success: false, error: hubErrorText(error) }
  }
}

/** Unblock user via gRPC-Web -> Scout HubAdminService. Admin-only. */
export async function unblockUser(
  client: Client<typeof HubAdminService>,
  email: string,
): Promise<{ success: boolean; error?: string }> {
  try {
    await client.unblockUser({ email })
    return { success: true }
  } catch (error) {
    return { success: false, error: hubErrorText(error) }
  }
}

/**
 * List blocked users via gRPC-Web -> Scout HubAdminService. Admin-only.
 * Note: no try/catch here — errors propagate to the caller (seatStore), which
 * shows them. This matches the pattern of getLicenseStatus, etc. in this file
 * which also let errors propagate.
 */
export async function listBlockedUsers(
  client: Client<typeof HubAdminService>,
): Promise<BlockedUserInfo[]> {
  const resp = await client.listBlockedUsers({})
  return resp.users.map(u => ({
    email: u.email,
    blockedAtUnix: Number(u.blockedAtUnix),
    blockedBy: u.blockedBy,
  }))
}

/**
 * Get the hub's free key via gRPC-Web -> Scout LicenseService.RequestFreeKey.
 * Every failure comes with a sentence meant for the administrator — the
 * platform's refusal, or the hub's advice when nothing answered — so it is returned as is.
 */
export async function requestFreeKey(
  client: Client<typeof LicenseService>,
  termsVersion: string,
): Promise<LicenseOperationResult> {
  try {
    await client.requestFreeKey({ termsVersion })
    return { ok: true }
  } catch (err) {
    return { error: 'free_key_failed', message: hubErrorText(err) }
  }
}
