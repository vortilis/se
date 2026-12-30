/**
 * licenseStore.ts — License state management via Scout MetaService.
 *
 * Calls SyncDiagnostics through ScoutClientAdapter and stores the parsed license
 * payload (lib/diagnosticsPayload.ts). Provides reactive getters for plan, state and
 * the deployment signals (oidc, mode, uiHidden). Licensing exists only on Server: on
 * Desktop nothing starts the periodic check, so the store stays empty.
 *
 * Licensing operations (activate, import, remove, free key) are thin proxies to
 * Scout's LicenseService via the adapter layer. Scout talks to the licensing
 * platform, stores the file, and validates internally.
 *
 * A hub works without a license (state 'free'): no state here
 * blocks anything, it only says how many people may work and why.
 *
 * Lifecycle (the license lifecycle the extension runs in App.vue's setup,
 * licenseLifecycle.ts):
 * - startPeriodicCheck() on mount (captures adapter ref)
 * - re-checks every LICENSE_CHECK_INTERVAL_MS
 * - stopPeriodicCheck() on unmount (cleanup)
 */
import { defineStore } from 'pinia'
import { ref, computed } from 'vue'
import type { ScoutClientAdapter } from '@/services/adapters/types'
import type {
  LicenseOperationResult,
  LicenseStatusResponse,
} from '@/enterprise/services/adapters/types-licensing'
import { readDiagnostics, type LicensePayload } from '@/enterprise/lib/diagnosticsPayload'
import { hubErrorText } from '@/enterprise/lib/hubError'
import {
  readLicenseKeyCache,
  writeLicenseKeyCache,
  clearLicenseKeyCache,
  keepLicenseKeyCacheOf,
  maskLicenseKey,
} from '@/enterprise/lib/licensing/licenseKeyCache'
import { useSessionStore } from '@/enterprise/stores/sessionStore'

/** License states for UI display: 'unknown' before the first payload, then the
 *  payload's own ('free' = a hub without a license in force, 'no-license' = licensing off). */
export type LicenseState = 'unknown' | LicensePayload['state']

/** Re-check interval: 5 minutes (app may run for hours/days) */
export const LICENSE_CHECK_INTERVAL_MS = 5 * 60 * 1000

/**
 * Re-check interval while the verdict is still moving on Scout's side.
 *
 * Scout asks about a refused license again after two minutes, then less and less often,
 * so the steady 5-minute poll could leave the card contradicting Scout for longer than
 * Scout takes to change its mind. The check only reads the hub's own state — it never
 * reaches the platform — so a faster cadence costs one small request and nothing else.
 */
export const LICENSE_CHECK_INTERVAL_UNSETTLED_MS = 60 * 1000

/**
 * Delay before the follow-up check that catches Scout's STARTUP validation.
 *
 * Scout takes the license from the certificate the moment it loads it, then asks the
 * platform about a second later. The first check() races that answer and reliably loses,
 * so without this the card would show "Active" for a full poll interval after the platform
 * had already refused — at exactly the moment an administrator opens the License tab to
 * see why something is wrong. Five seconds clears the round-trip with room to spare.
 */
export const LICENSE_BOOT_RECHECK_MS = 5 * 1000

/**
 * States whose outcome Scout may still change on its own, without any user action:
 * `free` (a refused license may recover, a key may be entered elsewhere) and `unknown`
 * (the payload has not resolved yet). Everything else moves only through an explicit
 * action, and those paths call check() themselves.
 */
const UNSETTLED_STATES: ReadonlySet<LicenseState> = new Set<LicenseState>(['unknown', 'free'])

/** localStorage key older builds kept their per-feature entitlements under. */
export const LEGACY_ENTITLEMENT_CACHE_KEY = 'vorp.featureEntitlements.cache'

export const useLicenseStore = defineStore('license', () => {
  // --- State ---
  const payload = ref<LicensePayload | null>(null)
  /** The rest of what the hub says about its license (LicenseStatus), refreshed by
   *  check(). Views read it from here: a view that asks on mount asks before the
   *  adapter is there, and gets nothing. */
  const statusDetails = ref<LicenseStatusResponse | null>(null)
  const checking = ref(false)
  const activating = ref(false)
  const requestingFreeKey = ref(false)
  const showActivateDialog = ref(false)

  // Drop the key older builds left behind. Storage may be unavailable — then
  // there is nothing to drop either.
  try {
    localStorage.removeItem(LEGACY_ENTITLEMENT_CACHE_KEY)
  } catch {
    // ignore
  }

  /**
   * The full license key entered in this browser, or null.
   *
   * A ref rather than a computed over storage: a computed has no reactive
   * dependency on localStorage, so it would resolve once and never move — "Show"
   * would stay hidden after an activation and stay visible after a clear.
   */
  const storedLicenseKey = ref<string | null>(readLicenseKeyCache())

  // --- Internal ---
  // Adapter reference captured by startPeriodicCheck (avoids inject() outside setup)
  let adapterRef: ScoutClientAdapter | null = null
  // A self-rescheduling timeout, not an interval: the cadence depends on the state the
  // previous check produced, so the next delay can only be chosen once it has resolved.
  let checkTimer: ReturnType<typeof setTimeout> | null = null
  // Bumped by every start and stop: an answer to an older lifecycle is not applied.
  let lifecycleGeneration = 0

  // --- Getters ---
  const state = computed<LicenseState>(() => payload.value?.state ?? 'unknown')
  const plan = computed(() => payload.value?.plan ?? 'none')
  /** The platform's own words for why licensing is in this state (proto
   *  field 17). Empty when there is nothing to explain.
   *
   *  Scout forwards the platform's `message` verbatim — no wrapper, no translation —
   *  including on BACKGROUND revalidation, which is where the cases that need
   *  explaining actually surface, while the user is doing nothing at all. It clears it
   *  on a successful validation and on no-license.
   *
   *  From the status response and not from `payload`: the payload carries no reason. */
  const statusMessage = computed(() => statusDetails.value?.statusMessage ?? '')
  /** The masked license key Scout reports, or '' when there is no license. */
  const licenseKeyMasked = computed(() => statusDetails.value?.licenseKey ?? '')
  /**
   * The full license key, but only when it demonstrably belongs to the license in
   * force — the stored key masks to exactly what Scout reports. Everything the user
   * can see or copy hangs off this, so a stale entry surfaces as a missing
   * convenience rather than as the wrong key presented as the right one.
   *
   * Null while the status is unknown: with nothing to compare against, "matches" is
   * not a claim we can make.
   */
  const licenseKeyFull = computed(() => {
    const stored = storedLicenseKey.value
    if (!stored || !licenseKeyMasked.value) return null
    return maskLicenseKey(stored) === licenseKeyMasked.value ? stored : null
  })
  /** Scout deployment mode: 'embedded' (desktop bufconn) or 'standalone' (gRPC-TCP server).
   *  Null when payload is missing or Scout version predates mode field. */
  const mode = computed(() => payload.value?.mode ?? null)
  /** Whether this deployment has licensing at all, i.e. is a hub — not that it needs a
   *  license to work. False for a standalone Scout without licensing
   *  (out of a cluster: in one, the Server Scout refuses that config). `?? false`
   *  is the cold-start guard (no payload yet), not a backward-compat fallback — the
   *  product ships Scout and FE in lockstep. */
  const licensingRequired = computed(() => payload.value?.licensingRequired ?? false)
  // There is no Server CE signal here: Server CE runs the open core's
  // own Scout and web UI, which never load this extension.
  /** An OIDC perimeter (oauth2-proxy) fronts this Scout — the sole precondition
   *  for offering Sign out. Deliberately NOT derived
   *  from `deployment`: the perimeter is a fourth, independent deployment fact,
   *  and oidc.enabled=false on a license-free standalone Scout would otherwise
   *  render a button that redirects nowhere.
   *
   *  `?? false` doubles as the cold-start guard: no payload → no button; this
   *  getter needs no null-branch in a caller — false IS the safe answer both
   *  before the payload and on an older Scout. */
  const oidcEnabled = computed(() => payload.value?.oidc ?? false)
  // A license is in force: Scout's LicenseState.InForce — active, expiring-soon and
  // expired (ended, its seats kept for graceDaysRemaining more days).
  const isActive = computed(() =>
    state.value === 'active'
    || state.value === 'expiring-soon'
    || state.value === 'expired'
  )
  /** The hub holds a license that is not in force (refused, over, out of contact,
   *  unreadable) and works on the free seats. The payload says only 'free'; which
   *  license it was and why it is not in force is LicenseStatus's to tell. */
  const heldNotInForce = computed(() =>
    state.value === 'free' && !!(statusDetails.value?.licenseKey || statusDetails.value?.orderId || statusDetails.value?.statusMessage)
  )
  const isExpired = computed(() => state.value === 'expired')
  /** Days remaining in grace period (only meaningful when state === 'expired') */
  const graceDaysRemaining = computed(() => payload.value?.graceDaysRemaining ?? 0)
  /** Machine hardware ID (HWID). Only present in standalone/server Scout mode. */
  const fingerprint = computed(() => payload.value?.fingerprint ?? null)

  /** True when the license in force is an air-gapped one: nothing about it goes through
   *  the licensing platform. */
  const isAirgapped = computed(() => payload.value?.isAirgapped ?? false)
  /** The deployment keeps licensing out of the UI: no License tab and no word about a
   *  license anywhere (SCOUT_LICENSE_UI_HIDDEN). From the payload, so it is known
   *  together with the state. */
  const uiHidden = computed(() => payload.value?.uiHidden ?? false)

  // --- Actions ---

  async function refreshStatus(adapter: ScoutClientAdapter, isCurrent: () => boolean): Promise<void> {
    // A deployment without licensing serves no LicenseService worth asking (a
    // Scout without VorPilot Server answers Unimplemented).
    if (!adapter.getLicenseStatus || payload.value?.licensingRequired === false) return
    // Only an administrator is told which license the hub holds, and the session may
    // change while the hub answers.
    const session = useSessionStore()
    const isAdmin = () => session.serverSessionKnown && session.isAdmin === true
    const askedAsAdmin = isAdmin()
    try {
      const status = await adapter.getLicenseStatus()
      if (!isCurrent()) return
      statusDetails.value = status
      // The hub holds no license at all: the key kept here opens nothing. A refused one
      // is kept, it is what the administrator enters again after freeing the old hub.
      if (state.value === 'free' && !heldNotInForce.value && askedAsAdmin && isAdmin()) forgetStoredLicenseKey()
    } catch (err) {
      if (isCurrent()) console.error('[licenseStore] license status:', err)
    }
  }

  /** Reads the license state and its status. A check already in flight wins: a second
   *  caller returns without starting another, so answers never overtake each other. An
   *  answer that cannot be read, or none, leaves the state as it was. */
  async function check(): Promise<void> {
    const adapter = adapterRef
    if (!adapter?.syncDiagnostics || checking.value) return
    const generation = lifecycleGeneration
    const isCurrent = () => generation === lifecycleGeneration

    checking.value = true
    try {
      // Scout 0.19 and older refuses a request without the 16 bytes (they went into its
      // signature); a later one does not read them.
      const response = await adapter.syncDiagnostics(crypto.getRandomValues(new Uint8Array(16)))
      if (!isCurrent()) return
      const result = readDiagnostics(response)
      if (result) payload.value = result
      await refreshStatus(adapter, isCurrent)
    } catch (err) {
      if (isCurrent()) console.error('[licenseStore] license state:', err)
    } finally {
      if (isCurrent()) checking.value = false
    }
  }

  /**
   * Re-read the license until Scout has actually finished writing it, or the budget runs out.
   *
   * It polls the condition: how long Scout takes is not known, and a single check() that
   * comes too early would leave the card with the state before the activation while the
   * dialog says it succeeded. When Scout is fast, this settles in ~150ms.
   */
  async function checkUntil(settled: () => boolean, budgetMs = 8000): Promise<void> {
    const startedAt = Date.now()
    let delay = 150
    for (;;) {
      await check()
      // Budget exhausted → give up and leave whatever check() last read. A wrong card is
      // recoverable (the next check() corrects it); an endless loop is not.
      if (settled() || Date.now() - startedAt >= budgetMs) return
      await new Promise(r => setTimeout(r, delay))
      delay = Math.min(delay * 2, 1000)
    }
  }

  /** Drop the stored key with its license. */
  function forgetStoredLicenseKey(): void {
    storedLicenseKey.value = null
    clearLicenseKeyCache()
  }

  /**
   * Drop the stored key unless `admin`, the administrator signed in now, typed it; ''
   * is nobody. A sign-out drops it too (lib/forgetUser.ts), but a session may also end
   * while no page is open.
   */
  function keepStoredLicenseKeyOf(admin: string): void {
    if (!keepLicenseKeyCacheOf(admin)) storedLicenseKey.value = null
  }

  /**
   * Activate a license key. Calls adapter.activateLicense(),
   * then triggers check() to refresh state from SyncDiagnostics.
   * Returns { ok, error } for dialog feedback.
   */
  async function activate(key: string): Promise<{ ok: boolean; error?: string }> {
    if (!adapterRef?.activateLicense) {
      return { ok: false, error: 'License activation not available' }
    }
    activating.value = true
    try {
      const result: LicenseOperationResult = await adapterRef.activateLicense(key)
      if (result.ok) {
        // Remember the key BEFORE the poll below, which reads the mask it is compared with.
        //
        // This is the one moment the frontend holds the key in full: Scout only ever
        // sends it masked.
        storedLicenseKey.value = key
        writeLicenseKeyCache(key, useSessionStore().user)
        await checkUntil(() => isActive.value)
        return { ok: true }
      }
      return { ok: false, error: result.message || result.error || 'Activation failed' }
    } catch (err) {
      return { ok: false, error: hubErrorText(err) }
    } finally {
      activating.value = false
    }
  }

  /** Install an air-gapped license file (.lic; gRPC-Web only). Scout's
   *  refusal text (wrong cluster, expired…) comes back as `error`; on success the license
   *  arrives via the Secret watcher, so poll as after a key activation. */
  async function importLicenseFile(file: Uint8Array): Promise<{ ok: boolean; error?: string }> {
    if (!adapterRef?.importLicense) {
      return { ok: false, error: 'License files can be installed on VorPilot Server only' }
    }
    activating.value = true
    try {
      const result = await adapterRef.importLicense(file)
      if (!result.ok) return { ok: false, error: result.message || 'The license file was not accepted' }
      await checkUntil(() => isActive.value)
      return { ok: true }
    } catch (err) {
      return { ok: false, error: hubErrorText(err) }
    } finally {
      activating.value = false
    }
  }

  /**
   * Remove the license the hub holds. Calls adapter.deactivateLicense(),
   * then refreshes state.
   */
  async function deactivate(): Promise<{ ok: boolean; error?: string }> {
    if (!adapterRef?.deactivateLicense) {
      return { ok: false, error: 'License deactivation not available' }
    }
    try {
      const result = await adapterRef.deactivateLicense()
      if (result.ok) {
        // The key goes with the license it opened: the administrator says this hub is
        // done with it, and keeping the key would leave a secret behind for nothing.
        forgetStoredLicenseKey()
        // Settle when the license is GONE: without this the card could still
        // show the license this call just removed while Scout finalizes.
        await checkUntil(() => !isActive.value)
        return { ok: true }
      }
      return { ok: false, error: result.message || result.error || 'Deactivation failed' }
    } catch (err) {
      return { ok: false, error: hubErrorText(err) }
    }
  }

  /**
   * Get this hub's free key: the hub asks the licensing platform and
   * installs the answer. termsVersion is the version of the terms shown next to the
   * button. The error is a sentence for the administrator.
   */
  async function requestFreeKey(termsVersion: string): Promise<{ ok: boolean; error?: string }> {
    if (!adapterRef?.requestFreeKey) {
      return { ok: false, error: 'Free keys are for VorPilot Server only' }
    }
    requestingFreeKey.value = true
    try {
      const result = await adapterRef.requestFreeKey(termsVersion)
      if (!result.ok) {
        // The hub asks about the license it holds first, and refuses when that one turns out to
        // be in force: the card must show it, not only the refusal.
        await check()
        return { ok: false, error: result.message || 'The free key was not issued' }
      }
      // A key entered here earlier is not the one in force now.
      forgetStoredLicenseKey()
      await checkUntil(() => isActive.value && !isExpired.value)
      return { ok: true }
    } catch (err) {
      return { ok: false, error: hubErrorText(err) }
    } finally {
      requestingFreeKey.value = false
    }
  }

  /**
   * Open the license activation dialog.
   */
  function openLicenseDialog(): void {
    showActivateDialog.value = true
  }

  /**
   * Start periodic license check. Called by the license lifecycle on App mount (has adapter access).
   * Captures adapter reference to avoid inject() in action context.
   */
  function startPeriodicCheck(adapter: ScoutClientAdapter): void {
    stopPeriodicCheck()
    adapterRef = adapter
    const generation = lifecycleGeneration
    // Initial check (fire-and-forget, non-blocking), then the boot follow-up that
    // catches Scout's startup validation, then the ordinary cadence.
    void check().finally(() => scheduleNextCheck(LICENSE_BOOT_RECHECK_MS, generation))
  }

  /** Cadence for the next check: fast while the verdict is still in motion. */
  function nextCheckDelay(): number {
    return UNSETTLED_STATES.has(state.value)
      ? LICENSE_CHECK_INTERVAL_UNSETTLED_MS
      : LICENSE_CHECK_INTERVAL_MS
  }

  /**
   * Arm the next check, replacing any pending one.
   *
   * The chain re-arms itself from the check's own completion rather than from a fixed
   * interval, so a slow round-trip cannot stack overlapping calls. A check in flight when
   * the lifecycle stops must not resurrect the chain when it settles.
   */
  function scheduleNextCheck(delayMs: number, generation: number): void {
    if (generation !== lifecycleGeneration) return
    if (checkTimer) clearTimeout(checkTimer)
    checkTimer = setTimeout(() => {
      void check().finally(() => scheduleNextCheck(nextCheckDelay(), generation))
    }, delayMs)
  }

  /**
   * Stop periodic check and cleanup. Called by the license lifecycle on App unmount.
   */
  function stopPeriodicCheck(): void {
    if (checkTimer) {
      clearTimeout(checkTimer)
      checkTimer = null
    }
    lifecycleGeneration++
    adapterRef = null
    checking.value = false
  }

  return {
    // State
    payload,
    statusDetails,
    checking,
    activating,
    requestingFreeKey,
    showActivateDialog,
    // Getters
    state,
    statusMessage,
    licenseKeyMasked,
    licenseKeyFull,
    plan,
    mode,
    licensingRequired,
    oidcEnabled,
    isActive,
    heldNotInForce,
    isExpired,
    graceDaysRemaining,
    fingerprint,
    isAirgapped,
    uiHidden,
    // Actions
    check,
    activate,
    importLicenseFile,            // air-gapped .lic upload (Server)
    deactivate,
    keepStoredLicenseKeyOf,
    openLicenseDialog,
    requestFreeKey,
    startPeriodicCheck,
    stopPeriodicCheck,
  }
})
