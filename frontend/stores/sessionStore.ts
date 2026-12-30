/**
 * sessionStore.ts -- the caller's session from Scout HubSessionService.GetSession
 * (the open core alone has one anonymous administrator). identity.ts hands these facts to the core's
 * useIdentity.
 *
 * Tri-state isAdmin: null (unknown/loading), true (admin), false (non-admin).
 * Without a session subsystem (oidcManaged false): isAdmin = true at once, no fetch.
 * Licensed OIDC server (oidcManaged): calls GetSession periodically,
 * populates fields. 401 errors handled by createAuthFailureInterceptor (OIDC redirect).
 *
 * Lifecycle (sessionLifecycle.ts, in App.vue's setup through appSetup):
 * - startPeriodicSession() when oidcManaged becomes true
 * - setInterval re-checks every SESSION_CHECK_INTERVAL_MS (60s)
 * - stopPeriodicSession() + $reset() on unmount (cleanup)
 * - $reset() also calls stopPeriodicSession() (belt-and-suspenders)
 *
 * Group changes: when a successful GetSession reports a groupsHash
 * different from the last one Scout returned, the store dispatches
 * vorp:connection-recover with reason 'identity' so the catalog stores reopen
 * their streams under the new groups. Only oidcManaged deployments
 * (VorPilot Server) ever call fetchSession, so Desktop and Server CE never emit it.
 *
 * User changes: another person signed in on this
 * browser (another tab replaced the session cookie). The page is reloaded at
 * the home route instead of cleaned piecemeal: nothing in memory — tabs, exec
 * sessions, caches — may carry over to the new user, and the old URL would
 * open the previous user's cluster. Checked before groups, so no 'identity'
 * cleanup runs for the old user's clusters first. Port-forward sessions live
 * in Scout and the local helper and are not closed by the reload.
 */
import { defineStore } from 'pinia'
import { ref } from 'vue'
import { Code, ConnectError } from '@connectrpc/connect'
import type { ScoutClientAdapter } from '@/services/adapters/types'
// Type-only on purpose: a value import would pull scoutClient into this store.
import type { ConnectionRecoverDetail } from '@/composables/useNetworkState'
// The adapter's getSession member (an adapter part of this extension).
import type { Announcement, SeatHold } from '@/enterprise/services/adapters/types-session'

/** Re-check interval: 1 minute (session revocation detection) */
export const SESSION_CHECK_INTERVAL_MS = 60_000

/**
 * Reload the SPA at the home route (hash history: '#/'), so the
 * new user does not land on the previous user's cluster URL. An object so
 * tests can stub it (their page has no navigation).
 */
export const pageReload = {
  atHome(): void {
    window.history.replaceState(window.history.state, '', '#/')
    window.location.reload()
  },
  /** The same user and URL, from the start: an administrator has just got a seat. */
  inPlace(): void {
    window.location.reload()
  },
}

/** Codes of a call the hub did not answer (a failed browser fetch is Unknown). */
const OUTAGE_CODES = [Code.Unknown, Code.Unavailable, Code.DeadlineExceeded, Code.Canceled]

function isOutage(err: unknown): boolean {
  return OUTAGE_CODES.includes(ConnectError.from(err).code)
}

/** A reload for a stale bundle at most once per this window (sessionStorage). */
export const STALE_RELOAD_WINDOW_MS = 10 * 60_000
const STALE_RELOAD_KEY = 'vorp:stale-session-reload'

/**
 * GetSession answered Unimplemented: the hub serves this RPC under another
 * name than this bundle knows — a tab left open across an upgrade that moved
 * it. Without the answer nobody is named, the per-user storage key stays
 * unset and the seat heartbeat stops, so the page reloads to fetch the
 * current bundle: only while the server serves the app (an outage must not
 * cost the tab's state) and at most once per STALE_RELOAD_WINDOW_MS (during a
 * rollout the new bundle can meet an old Scout for a while; a reload does not
 * help then, and must not repeat). An object so tests can stub it.
 */
export const staleBundle = {
  async reload(): Promise<boolean> {
    try {
      if (!navigator.onLine) return false
      const last = Number(window.sessionStorage.getItem(STALE_RELOAD_KEY))
      const elapsed = Date.now() - last
      if (last && elapsed >= 0 && elapsed < STALE_RELOAD_WINDOW_MS) return false
      const res = await fetch('/index.html', { cache: 'no-store', signal: AbortSignal.timeout(5_000) })
      if (!res.ok) return false
      window.sessionStorage.setItem(STALE_RELOAD_KEY, String(Date.now()))
    } catch {
      // No storage or no server: no way to keep the reload from repeating.
      return false
    }
    console.warn('[sessionStore] GetSession is unknown to the hub: reloading for the current bundle')
    window.location.reload()
    return true
  },
}

export const useSessionStore = defineStore('session', () => {
  // --- Internal (not exported as state) ---
  // Adapter reference captured at startPeriodicSession (avoids inject() outside setup)
  let adapterRef: ScoutClientAdapter | null = null
  let sessionTimer: ReturnType<typeof setInterval> | null = null
  /**
   * The groupsHash of the last successful GetSession; null = none known yet.
   * Kept apart from the `groupsHash` ref on purpose: '' is a legitimate hash
   * (a session without groups), so the ref alone cannot tell "first answer"
   * from "groups changed to none", and the ref is also wiped by the
   * setAnonymousAdmin stub, which is not Scout's answer. Only a successful fetch
   * writes it; setAnonymousAdmin and $reset clear it.
   */
  let knownGroupsHash: string | null = null
  /** The user of the last successful GetSession; null = none known. */
  let knownUser: string | null = null

  // --- State ---
  const user = ref<string>('')
  const groups = ref<string[]>([])
  const isAdmin = ref<boolean | null>(null)
  const groupsHash = ref<string>('')
  /** The groups come from the user's UserGroups object. */
  const groupsFromObject = ref(false)
  const loading = ref(false)
  const error = ref<string | null>(null)
  // --- Seat limit state (GetSession's answer; blocked users and a lost
  // seat live in the seat store of a licensed hub) ---
  const currentSeats = ref<number>(0)
  const maxSeats = ref<number>(0)
  /**
   * An administrator without a seat: SeatManagementOverlay
   * covers the app and the seat guard refuses its calls. The hub gives them the
   * first free seat; the page then reloads: opened without a seat it has loaded
   * nothing, and one that lost its seat has lost its streams. A failed poll
   * changes nothing.
   */
  const management = ref(false)
  /** Another administrator freed their seat: until when and who; null when `management` is for want of a free one. */
  const seatHold = ref<SeatHold | null>(null)
  /** Lines for the top of the page (TopLine.vue); empty for anyone but an administrator. */
  const announcements = ref<Announcement[]>([])

  /**
   * True once Scout itself answered GetSession (successfully or not). On an
   * OIDC-managed server isAdmin starts as the setAnonymousAdmin stub (true) until
   * that answer, so admin-only UI that must not even flash for a non-admin
   * (an extension's admin onboarding) waits for this instead of isAdmin alone.
   */
  const serverSessionKnown = ref(false)

  // --- Actions ---

  /**
   * Set admin = true immediately: the stand-in until GetSession answers, and the
   * value where the deployment runs no sessions (oidcManaged false) -- no network call.
   */
  function setAnonymousAdmin(): void {
    user.value = ''
    groups.value = []
    isAdmin.value = true
    groupsHash.value = ''
    groupsFromObject.value = false
    error.value = null
    serverSessionKnown.value = false
    knownGroupsHash = null
    knownUser = null
  }

  /**
   * Fetch session from Scout HubSessionService.GetSession via adapter.
   * Called by the poll while oidcManaged is true.
   * On 401: createAuthFailureInterceptor handles redirect (we just catch).
   *
   * Dispatches vorp:connection-recover (reason 'identity') after completing when
   * the answer's groupsHash differs from the last known one — never on the first
   * answer, an unchanged hash or an error (a failed fetch leaves the known hash
   * as it was, so the next success compares against the last real answer).
   */
  async function fetchSession(adapter: ScoutClientAdapter): Promise<void> {
    if (loading.value) return
    if (!adapter.getSession) {
      // The session part comes with this extension's adapter parts; an adapter
      // without it is a wiring fault. Fail closed, like any failed answer:
      // nobody becomes an administrator by default.
      console.error('[sessionStore] adapter.getSession not available: the adapter lacks the session part')
      error.value = 'session unavailable'
      isAdmin.value = false
      serverSessionKnown.value = true
      return
    }
    loading.value = true
    error.value = null
    let groupsChanged = false
    try {
      const session = await adapter.getSession()
      // Another person on this browser: reload before anything
      // reacts to their session (see the header).
      if (knownUser && session.user && session.user !== knownUser) {
        console.warn('[sessionStore] Signed-in user changed, reloading the page')
        pageReload.atHome()
        return
      }
      if (session.user) knownUser = session.user
      if (management.value && !session.management) {
        pageReload.inPlace()
        return
      }
      management.value = session.management ?? false
      seatHold.value = session.seatHold ?? null
      user.value = session.user
      groups.value = session.groups
      isAdmin.value = session.isAdmin
      groupsHash.value = session.groupsHash
      groupsFromObject.value = session.groupsFromObject
      groupsChanged = knownGroupsHash !== null && knownGroupsHash !== session.groupsHash
      knownGroupsHash = session.groupsHash
      currentSeats.value = session.currentSeats ?? 0
      maxSeats.value = session.maxSeats ?? 0
      announcements.value = session.announcements ?? []
    } catch (err) {
      // 401/Unauthenticated: interceptor redirects to /oauth2/sign_out?rd=/
      // Other errors: log and set isAdmin=false (safe default for gating) —
      // unless Scout has answered before and only the connection failed (a wake
      // before the network is up): nothing about the user changed, and an
      // administrator would lose their pages until the next poll. What they may
      // do is Scout's to check either way.
      console.error('[sessionStore] fetchSession error:', err)
      error.value = err instanceof Error ? err.message : String(err)
      if (knownGroupsHash === null || !isOutage(err)) isAdmin.value = false
      if (err instanceof ConnectError && err.code === Code.Unimplemented) void staleBundle.reload()
    } finally {
      loading.value = false
      serverSessionKnown.value = true
    }

    // Outside the try/finally on purpose: every listener runs synchronously
    // inside dispatchEvent, so dispatching before `loading` drops would let any
    // fetchSession they trigger hit the loading guard and vanish. This store's
    // own listener ignores 'identity' anyway — the session was just fetched.
    if (groupsChanged) {
      console.log('[sessionStore] Session groups changed, reopening catalog streams')
      window.dispatchEvent(
        new CustomEvent<ConnectionRecoverDetail>('vorp:connection-recover', {
          detail: { reason: 'identity' },
        })
      )
    }
  }

  /**
   * Start periodic session check. Called by sessionLifecycle.ts while oidcManaged is true.
   * Captures adapter reference to avoid inject() in action context.
   * Idempotent: a second call restarts the timer.
   */
  function startPeriodicSession(adapter: ScoutClientAdapter): void {
    stopPeriodicSession()
    adapterRef = adapter
    // Immediate first check
    fetchSession(adapter)
    // Periodic re-check. Skip when tab is hidden — the server releases an
    // inactive user's seat after its session window. Visibility API recovery
    // (vorp:connection-recover, reason 'visible') handles immediate re-check
    // on restore.
    sessionTimer = setInterval(() => {
      if (adapterRef && !document.hidden) fetchSession(adapterRef)
    }, SESSION_CHECK_INTERVAL_MS)
  }

  /**
   * Stop periodic session check and cleanup. Called from $reset() and sessionLifecycle.ts.
   */
  function stopPeriodicSession(): void {
    if (sessionTimer) {
      clearInterval(sessionTimer)
      sessionTimer = null
    }
    adapterRef = null
  }

  // Connection recovery: when the window restores from minimized/background, or
  // the OS wakes from sleep, setInterval timers may have been frozen. Immediately
  // re-check session to update LastSeen on Scout (prevents seat cleanup) and
  // refresh seat data. If the cookie expired during suspension, the auth
  // interceptor catches 401 → Dex redirect.
  //
  // Deliberately NOT guarded by stream freshness the way the three
  // subscription stores are. Their guard asks "is my stream still alive"; this
  // handler exists to refresh the seat's LastSeen, which needs doing on every
  // restore regardless of stream health. `hiddenMs` is absent on reason 'wake'.
  //
  // Reason 'identity' is this store's own output, dispatched right
  // after a successful fetchSession; refetching would only re-ask what was just
  // answered, so it returns before touching the network.
  window.addEventListener('vorp:connection-recover', (e) => {
    const detail = (e as CustomEvent<Partial<ConnectionRecoverDetail> | null>).detail
    const reason = detail?.reason ?? 'unknown'
    if (reason === 'identity') return
    const hiddenMs = detail?.hiddenMs
    if (adapterRef) {
      const label = hiddenMs !== undefined ? `${reason}, ${Math.round(hiddenMs / 1000)}s hidden` : reason
      console.log(`[sessionStore] Connection recover (${label}), checking session...`)
      fetchSession(adapterRef)
    }
  })

  /** Reset state (on disconnect or adapter change) */
  function $reset(): void {
    stopPeriodicSession()
    user.value = ''
    groups.value = []
    isAdmin.value = null
    groupsHash.value = ''
    groupsFromObject.value = false
    loading.value = false
    error.value = null
    serverSessionKnown.value = false
    knownGroupsHash = null
    knownUser = null
    // Reset seat state
    currentSeats.value = 0
    maxSeats.value = 0
    management.value = false
    seatHold.value = null
    announcements.value = []
  }

  return {
    // state
    user, groups, isAdmin, groupsHash, groupsFromObject, loading, error, serverSessionKnown,
    // Seat state
    currentSeats, maxSeats, management, seatHold,
    announcements,
    // actions
    setAnonymousAdmin, fetchSession,
    startPeriodicSession, stopPeriodicSession,
    $reset,
  }
})
