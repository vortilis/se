/**
 * licenseKeyCache.ts — localStorage persistence for the license key an administrator
 * activated with, plus the masking rule that decides whether it may be shown.
 *
 * Why this exists. Entering a key again needs the key, and Scout only ever sends a
 * MASKED one to the frontend: it belongs to the organization, not to the person
 * looking at the screen. The one moment the frontend legitimately holds it in full is
 * activation, when the user typed it. That is what this captures; writes are scoped to
 * activation, and it is cleared with the license, on sign-out and as soon as the browser
 * has another user than the one who typed it: localStorage belongs to the browser
 * profile, and a session may end while no page is open.
 *
 * ⚠️ Storage does NOT prove the stored key is the current one. It outlives a
 * license change and a recovery under a different key, so every read that reaches
 * the user must first agree with the mask Scout reports (see maskLicenseKey).
 *
 * Pure functions, no side effects beyond localStorage. Vue/Pinia-free.
 */

const STORAGE_KEY = 'vorp.licenseKey.cache'
/** 2: the entry names its user; an entry of version 1 is dropped. */
const SCHEMA_VERSION = 2

interface CacheEnvelope {
  schemaVersion: number
  /** When the key was captured (Unix ms). Informational; not a TTL. */
  cachedAt: number
  licenseKey: string
  /** Who typed the key. */
  user: string
}

function read(): CacheEnvelope | null {
  if (typeof localStorage === 'undefined') return null
  try {
    const raw = localStorage.getItem(STORAGE_KEY)
    if (!raw) return null
    const parsed = JSON.parse(raw) as Partial<CacheEnvelope>
    if (parsed.schemaVersion !== SCHEMA_VERSION) return null
    if (typeof parsed.licenseKey !== 'string' || parsed.licenseKey === '') return null
    if (typeof parsed.user !== 'string' || parsed.user === '') return null
    return parsed as CacheEnvelope
  } catch {
    return null
  }
}

/**
 * Read the stored license key, or null when there is none / it is unreadable.
 * Safe in environments without localStorage.
 */
export function readLicenseKeyCache(): string | null {
  return read()?.licenseKey ?? null
}

/**
 * Persist the key `user` just activated with. Silent no-op when storage is unavailable
 * or full: the activation itself has already succeeded, and failing to remember the
 * key must not turn a success into an error the user sees.
 */
export function writeLicenseKeyCache(licenseKey: string, user: string): void {
  if (typeof localStorage === 'undefined') return
  const trimmed = licenseKey.trim()
  if (!trimmed || !user) return
  try {
    const envelope: CacheEnvelope = {
      schemaVersion: SCHEMA_VERSION,
      cachedAt: Date.now(),
      licenseKey: trimmed,
      user,
    }
    localStorage.setItem(STORAGE_KEY, JSON.stringify(envelope))
  } catch {
    // Quota, private mode, disabled storage — all mean "cannot remember", none
    // mean "activation failed".
  }
}

/** Forget the stored key unless `user` typed it. Reports whether it is still there. */
export function keepLicenseKeyCacheOf(user: string): boolean {
  if (user && read()?.user === user) return true
  clearLicenseKeyCache()
  return false
}

/** Forget the stored key. Called when the license provably no longer applies. */
export function clearLicenseKeyCache(): void {
  if (typeof localStorage === 'undefined') return
  try {
    localStorage.removeItem(STORAGE_KEY)
  } catch {
    // Nothing to do and nothing to report.
  }
}

/**
 * The masking rule Scout applies before a license key crosses the wire, restated
 * here so the frontend can decide whether a stored key belongs to the license
 * currently in force: mask(stored) === status.licenseKey.
 *
 * Duplicating a rule in a second language is normally how two sides drift apart
 * silently. This one fails in the safe direction: if the Go side changes, the
 * comparison simply stops matching, the card falls back to showing the mask, and
 * the wrong key is never displayed. The cost of drift is a missing convenience,
 * not a lie.
 *
 * Mirrors maskLicenseKey in scout/licenseservice — the test uses the
 * same fixtures as its Go twin.
 */
export function maskLicenseKey(key: string): string {
  if (key.length <= 13) return '*'.repeat(key.length)
  return key.slice(0, 10) + '***' + key.slice(-3)
}
