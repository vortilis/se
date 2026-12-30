/**
 * licenseStore.test.ts — the license state of a hub in the web UI: what the payload
 * means, when it is read again, the operations and what they say when they fail, and the
 * license key kept in this browser. The guards of a check that outlives its lifecycle are
 * licenseStore.lifecycle.test.ts's.
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { Code, ConnectError } from '@connectrpc/connect'
import {
  useLicenseStore,
  LEGACY_ENTITLEMENT_CACHE_KEY,
  LICENSE_BOOT_RECHECK_MS,
  LICENSE_CHECK_INTERVAL_MS,
  LICENSE_CHECK_INTERVAL_UNSETTLED_MS,
} from '../licenseStore'
import { useSessionStore } from '../sessionStore'
import type { ScoutClientAdapter } from '@/services/adapters/types'
import type { LicensePayload } from '@/enterprise/lib/diagnosticsPayload'
import type { LicenseStatusResponse } from '@/enterprise/services/adapters/types-licensing'

const STORAGE_KEY = 'vorp.licenseKey.cache'
const KEY = 'vorp.pd.abc123xyz'
const MASK = 'vorp.pd.ab***xyz'
const ADMIN = 'root@example.com'

function payloadOf(state: LicensePayload['state'], extra: Partial<LicensePayload> = {}): LicensePayload {
  return { state, plan: state === 'active' ? 'server-std' : 'none', daysUntilExpiry: 0, checkoutStale: false, licensingRequired: true, ...extra }
}

/** The hub's answer to SyncDiagnostics; the tests change it with hubSays. */
let answer: LicensePayload | null = null
const hubSays = (state: LicensePayload['state'], extra?: Partial<LicensePayload>) => { answer = payloadOf(state, extra) }
const syncDiagnostics = vi.fn(async (_nonce: Uint8Array) => ({ payload: new TextEncoder().encode(JSON.stringify(answer)), ts: 0 }))

let store: ReturnType<typeof useLicenseStore>

beforeEach(() => {
  vi.useFakeTimers()
  localStorage.clear()
  syncDiagnostics.mockClear()
  hubSays('free')
})
afterEach(() => {
  store?.stopPeriodicCheck()
  vi.useRealTimers()
  vi.restoreAllMocks()
})

/** Runs the first check of the store's life with a hub that also offers `operations`. */
async function start(operations: Partial<ScoutClientAdapter> = {}): Promise<void> {
  store = useLicenseStore()
  store.startPeriodicCheck({ syncDiagnostics, ...operations } as unknown as ScoutClientAdapter)
  await vi.advanceTimersByTimeAsync(0)
}

/** What an operation answers once the polling after it has ended. */
async function outcome<T>(pending: Promise<T>): Promise<T> {
  await vi.advanceTimersByTimeAsync(10_000)
  return pending
}

const statusOf = (status: Partial<LicenseStatusResponse>) => vi.fn().mockResolvedValue({ licenseKey: '', orderId: '', statusMessage: '', ...status })
const noAnswer = () => vi.fn().mockRejectedValue(ConnectError.from(new TypeError('Failed to fetch')))
const NO_ANSWER = 'The hub did not answer. Try again in a moment.'

function signInAs(user: string, isAdmin = true): void {
  Object.assign(useSessionStore(), { user, isAdmin, serverSessionKnown: true })
}

describe('what the payload means', () => {
  test('nothing is claimed before the first answer', () => {
    store = useLicenseStore()
    expect(store.state).toBe('unknown')
    expect(store).toMatchObject({
      plan: 'none', mode: null, licensingRequired: false, oidcEnabled: false, isActive: false, isExpired: false,
      heldNotInForce: false, graceDaysRemaining: 0, fingerprint: null, isAirgapped: false, uiHidden: false,
    })
  })

  test.each([
    ['active', true, false],
    ['expiring-soon', true, false],
    ['expired', true, true], // over, and its seats stay for the days of grace
    ['free', false, false],
    ['no-license', false, false],
  ] as const)('%s: in force %s, expired %s', (state, inForce, expired) => {
    store = useLicenseStore()
    store.payload = payloadOf(state)
    expect(store.state).toBe(state)
    expect(store.isActive).toBe(inForce)
    expect(store.isExpired).toBe(expired)
  })

  test('the facts of the deployment come from it', () => {
    store = useLicenseStore()
    store.payload = payloadOf('expired', {
      mode: 'standalone', oidc: true, graceDaysRemaining: 12, fingerprint: 'HWID-1', isAirgapped: true, uiHidden: true,
    })
    expect(store).toMatchObject({
      mode: 'standalone', licensingRequired: true, oidcEnabled: true, graceDaysRemaining: 12, fingerprint: 'HWID-1',
      isAirgapped: true, uiHidden: true,
    })
  })
})

describe('check()', () => {
  test('takes the state of a hub and sends it 16 bytes only', async () => {
    hubSays('active')
    await start()
    expect(store.state).toBe('active')
    expect(syncDiagnostics).toHaveBeenCalledExactlyOnceWith(expect.any(Uint8Array))
    // Scout 0.19 and older refuses any other length (InvalidArgument).
    expect(syncDiagnostics.mock.lastCall![0]).toHaveLength(16)
  })

  test('an answer that is not a hub\'s, or none, leaves the state as it was', async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => {})
    const logged = vi.spyOn(console, 'error').mockImplementation(() => {})
    hubSays('active')
    await start()

    answer = null
    await store.check()
    expect(store.state).toBe('active')
    syncDiagnostics.mockRejectedValueOnce(new Error('offline'))
    await store.check()
    expect(store.state).toBe('active')
    expect(logged).toHaveBeenCalled()
  })

  test('without an adapter, or one that cannot ask, it does nothing', async () => {
    store = useLicenseStore()
    await store.check()
    store.startPeriodicCheck({} as ScoutClientAdapter)
    await store.check()
    expect(syncDiagnostics).not.toHaveBeenCalled()
    expect(store.state).toBe('unknown')
  })

  // The reason of a refusal is in the status response: the payload has none.
  test('brings the status along, the reason of a refusal included', async () => {
    const message = 'This license is in use on another hub.'
    await start({ getLicenseStatus: statusOf({ licenseKey: MASK, statusMessage: message }) })
    expect(store.statusMessage).toBe(message)
    expect(store.licenseKeyMasked).toBe(MASK)
    expect(store.heldNotInForce).toBe(true)
  })

  test('a hub with an empty status holds no license', async () => {
    await start({ getLicenseStatus: statusOf({}) })
    expect(store.heldNotInForce).toBe(false)
  })

  test('a status that does not come leaves the one before', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {})
    const getLicenseStatus = statusOf({ statusMessage: 'Refused.' })
    await start({ getLicenseStatus })
    getLicenseStatus.mockRejectedValueOnce(new Error('offline'))
    await store.check()
    expect(store.statusMessage).toBe('Refused.')
  })
})

// These assert the CADENCE, not the timer API used to produce it: a test of
// setInterval would pass with the card minutes behind Scout.
describe('when the state is read again', () => {
  // Scout takes the license from its certificate at once and asks the platform about a
  // second later: the first check comes before that answer.
  test('shortly after the start', async () => {
    hubSays('active')
    await start()
    expect(syncDiagnostics).toHaveBeenCalledTimes(1)
    await vi.advanceTimersByTimeAsync(LICENSE_BOOT_RECHECK_MS)
    expect(syncDiagnostics).toHaveBeenCalledTimes(2)
  })

  test('every minute while the hub may change its mind, every five once it is settled', async () => {
    await start()
    await vi.advanceTimersByTimeAsync(LICENSE_BOOT_RECHECK_MS)
    hubSays('active')
    await vi.advanceTimersByTimeAsync(LICENSE_CHECK_INTERVAL_UNSETTLED_MS)
    expect(syncDiagnostics).toHaveBeenCalledTimes(3)

    await vi.advanceTimersByTimeAsync(LICENSE_CHECK_INTERVAL_MS - 1)
    expect(syncDiagnostics).toHaveBeenCalledTimes(3)
    await vi.advanceTimersByTimeAsync(1)
    expect(syncDiagnostics).toHaveBeenCalledTimes(4)
  })

  // The chain re-arms itself from each check's completion, so stopping it has to hold
  // against a check that was already in flight.
  test('never after it was stopped', async () => {
    store = useLicenseStore()
    store.startPeriodicCheck({ syncDiagnostics } as unknown as ScoutClientAdapter)
    store.stopPeriodicCheck()
    await vi.advanceTimersByTimeAsync(LICENSE_CHECK_INTERVAL_MS * 2)
    await store.check()
    expect(syncDiagnostics).toHaveBeenCalledTimes(1)
  })
})

/** One operation as the page runs it, by the adapter's method behind it. */
const operations = [
  ['activateLicense', () => store.activate(KEY), 'activating'],
  ['importLicense', () => store.importLicenseFile(new Uint8Array([1, 2, 3])), 'activating'],
  ['deactivateLicense', () => store.deactivate(), null],
  ['requestFreeKey', () => store.requestFreeKey('3.0'), 'requestingFreeKey'],
] as const

describe.each(operations)('%s', (method, run, busy) => {
  test('ends well once the hub shows what it did', async () => {
    const removes = method === 'deactivateLicense'
    hubSays(removes ? 'active' : 'free')
    const call = vi.fn().mockResolvedValue({ ok: true })
    await start({ [method]: call })

    let done = false
    const pending = run().then((result) => { done = true; return result })
    if (busy) expect(store[busy]).toBe(true)
    await vi.advanceTimersByTimeAsync(500)
    expect(done).toBe(false) // the hub is still writing it
    hubSays(removes ? 'free' : 'active')
    expect(await outcome(pending)).toEqual({ ok: true })
    expect(store.isActive).toBe(!removes)
    if (busy) expect(store[busy]).toBe(false)
    expect(call).toHaveBeenCalledOnce()
  })

  test('a refusal is told in the hub\'s words', async () => {
    await start({ [method]: vi.fn().mockResolvedValue({ error: 'refused', message: 'This license is in use on another hub.' }) })
    expect(await outcome(run())).toEqual({ ok: false, error: 'This license is in use on another hub.' })
    if (busy) expect(store[busy]).toBe(false)
  })

  test('a refusal without words still says that it failed', async () => {
    await start({ [method]: vi.fn().mockResolvedValue({}) })
    expect(await outcome(run())).toEqual({ ok: false, error: expect.stringMatching(/failed|not issued|not accepted/) })
  })

  test('no answer is told as such', async () => {
    await start({ [method]: noAnswer() })
    expect(await outcome(run())).toEqual({ ok: false, error: NO_ANSWER })
    if (busy) expect(store[busy]).toBe(false)
  })

  test('refused where the adapter cannot do it', async () => {
    await start()
    expect((await run()).ok).toBe(false)
  })
})

test('the free key is asked for with the version of the terms that were shown', async () => {
  const requestFreeKey = vi.fn().mockResolvedValue({ ok: false, message: 'This hub already has a license.' })
  await start({ requestFreeKey })
  syncDiagnostics.mockClear()
  await outcome(store.requestFreeKey('3.0'))
  expect(requestFreeKey).toHaveBeenCalledExactlyOnceWith('3.0')
  // The hub refuses when its own license turns out to be in force: the card must show it.
  expect(syncDiagnostics).toHaveBeenCalled()
})

test('openLicenseDialog opens the dialog', () => {
  store = useLicenseStore()
  expect(store.showActivateDialog).toBe(false)
  store.openLicenseDialog()
  store.openLicenseDialog()
  expect(store.showActivateDialog).toBe(true)
})

test('drops the per-feature entitlement cache older builds left', () => {
  localStorage.setItem(LEGACY_ENTITLEMENT_CACHE_KEY, '{}')
  store = useLicenseStore()
  expect(localStorage.getItem(LEGACY_ENTITLEMENT_CACHE_KEY)).toBeNull()
})

// Scout only ever sends a MASKED key, so activation is the one moment the frontend
// holds the real one.
describe('the license key kept in this browser', () => {
  /** A key ADMIN entered here before the page was loaded. */
  function keepKey(): void {
    localStorage.setItem(STORAGE_KEY, JSON.stringify({ schemaVersion: 2, cachedAt: 1, licenseKey: KEY, user: ADMIN }))
  }
  const kept = () => localStorage.getItem(STORAGE_KEY) !== null

  async function activateWith(mask: string): Promise<void> {
    signInAs(ADMIN)
    hubSays('active')
    await start({
      activateLicense: vi.fn().mockResolvedValue({ ok: true }),
      deactivateLicense: vi.fn().mockResolvedValue({ ok: true }),
      requestFreeKey: vi.fn().mockResolvedValue({ ok: true }),
      getLicenseStatus: statusOf({ licenseKey: mask }),
    })
    await outcome(store.activate(KEY))
  }

  test('is remembered with a successful activation and can be shown', async () => {
    await activateWith(MASK)
    expect(store.licenseKeyFull).toBe(KEY)
    expect(store.licenseKeyMasked).toBe(MASK)
    expect(JSON.parse(localStorage.getItem(STORAGE_KEY)!)).toMatchObject({ licenseKey: KEY, user: ADMIN })
  })

  // localStorage outlives a license change and a recovery under a different key: the
  // wrong key must not be shown with the same confidence as the right one.
  test('is withheld, not forgotten, when it is not the license in force', async () => {
    await activateWith('vorp.pd.ab***zzz')
    expect(store.licenseKeyFull).toBeNull()
    expect(kept()).toBe(true)
  })

  test('is withheld while there is no status to compare it with', () => {
    keepKey()
    store = useLicenseStore()
    expect(store.licenseKeyFull).toBeNull()
  })

  test.each([
    ['its license is removed', () => { hubSays('free'); return store.deactivate() }],
    ['a free key takes its place', () => store.requestFreeKey('3.0')],
  ])('goes when %s', async (_when, act) => {
    await activateWith(MASK)
    expect(kept()).toBe(true)
    await outcome(act())
    expect(store.licenseKeyFull).toBeNull()
    expect(kept()).toBe(false)
  })

  test('stays with the one who typed it only', async () => {
    await activateWith(MASK)
    store.keepStoredLicenseKeyOf(ADMIN)
    expect(store.licenseKeyFull).toBe(KEY)
    store.keepStoredLicenseKeyOf('other@example.com')
    expect(store.licenseKeyFull).toBeNull()
    expect(kept()).toBe(false)
  })

  // A hub on the free seats either still holds a license that is not
  // in force or holds none. Only the second makes the stored key useless.
  test('stays while the hub holds a refused license', async () => {
    keepKey()
    signInAs(ADMIN)
    await start({ getLicenseStatus: statusOf({ licenseKey: MASK, statusMessage: 'Activated on another hub.' }) })
    expect(store.heldNotInForce).toBe(true)
    expect(store.licenseKeyFull).toBe(KEY)
  })

  test('goes once the hub holds no license', async () => {
    keepKey()
    signInAs(ADMIN)
    await start({ getLicenseStatus: statusOf({}) })
    expect(kept()).toBe(false)
  })

  // Nobody else is told which license the hub holds. Before the first answer of the
  // session isAdmin is a stand-in, true for everybody.
  test('an empty status told to someone not known as an administrator proves nothing', async () => {
    keepKey()
    Object.assign(useSessionStore(), { isAdmin: true, serverSessionKnown: false })
    await start({ getLicenseStatus: statusOf({}) })
    expect(kept()).toBe(true)
  })
})

test('the hub\'s own refusal of a call is shown in its words', async () => {
  await start({ activateLicense: vi.fn().mockRejectedValue(new ConnectError('the visibility policy is not loaded yet', Code.Unavailable)) })
  expect(await outcome(store.activate(KEY))).toEqual({ ok: false, error: 'The visibility policy is not loaded yet' })
})
