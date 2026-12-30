/**
 * licenseStore.lifecycle.test.ts — the check() lifecycle
 * guards: a stopped lifecycle never applies a late diagnostics answer
 * or a late status; one check at a time, so the last answer is the newest, whatever
 * the clocks say; and a deployment without licensing is never asked for its
 * license status.
 */
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
import { useLicenseStore } from '../licenseStore'
import type { LicensePayload } from '@/enterprise/lib/diagnosticsPayload'
import type { ScoutClientAdapter } from '@/services/adapters/types'
import type { DiagnosticsResponse, LicenseStatusResponse } from '@/enterprise/services/adapters/types-licensing'

vi.mock('@/enterprise/lib/diagnosticsPayload', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/enterprise/lib/diagnosticsPayload')>()),
  readDiagnostics: vi.fn(),
}))

import { readDiagnostics } from '@/enterprise/lib/diagnosticsPayload'

const mockRead = readDiagnostics as ReturnType<typeof vi.fn>

interface Deferred<T> {
  promise: Promise<T>
  resolve: (value: T) => void
}

function deferred<T>(): Deferred<T> {
  let resolve!: (value: T) => void
  const promise = new Promise<T>((res) => { resolve = res })
  return { promise, resolve }
}

/** payload[0] picks what the mocked reading returns (see beforeEach). */
function diagnostics(id: number, ts: number): DiagnosticsResponse {
  return { payload: new Uint8Array([id]), ts }
}

function payload(state: LicensePayload['state']): LicensePayload {
  return { state, plan: 'none', daysUntilExpiry: 0, checkoutStale: false }
}

function adapterWith(
  responses: Array<DiagnosticsResponse | Promise<DiagnosticsResponse>>,
  getStatus?: () => Promise<LicenseStatusResponse>,
): ScoutClientAdapter {
  const queue = [...responses]
  return {
    disconnect: vi.fn(),
    getResource: vi.fn(),
    applyResource: vi.fn(),
    deleteResource: vi.fn(),
    listResources: vi.fn(),
    subscribe: vi.fn(),
    syncDiagnostics: vi.fn(() => Promise.resolve(queue.shift()!)),
    getLicenseStatus: getStatus ? vi.fn(getStatus) : undefined,
  } as unknown as ScoutClientAdapter
}

async function flush(): Promise<void> {
  for (let i = 0; i < 8; i++) await Promise.resolve()
}

describe('licenseStore check() lifecycle', () => {
  beforeEach(() => {
    vi.useFakeTimers()
    vi.stubGlobal('crypto', { getRandomValues: vi.fn((value: Uint8Array) => value) })
    setActivePinia(createPinia())
    mockRead.mockReset()
    mockRead.mockImplementation((response: DiagnosticsResponse) => {
      const id = response.payload[0]
      return payload(id === 1 ? 'no-license' : id === 2 ? 'active' : 'free')
    })
  })

  afterEach(() => {
    vi.clearAllTimers()
    vi.useRealTimers()
    vi.unstubAllGlobals()
    vi.restoreAllMocks()
  })

  test('stop invalidates pending diagnostics and the old timer chain', async () => {
    const first = deferred<DiagnosticsResponse>()
    const oldStatus = deferred<LicenseStatusResponse>()
    const oldAdapter = adapterWith([first.promise], () => oldStatus.promise)
    const store = useLicenseStore()
    store.startPeriodicCheck(oldAdapter)
    await flush()
    store.stopPeriodicCheck()

    first.resolve(diagnostics(1, 1))
    await flush()
    expect(store.state).toBe('unknown')

    const newAdapter = adapterWith([diagnostics(2, 2)])
    store.startPeriodicCheck(newAdapter)
    await flush()
    oldStatus.resolve({ statusMessage: 'stale' } as LicenseStatusResponse)
    await flush()

    expect(store.state).toBe('active')
    expect(store.statusMessage).toBe('')
    await vi.advanceTimersByTimeAsync(5_000)
    expect(oldAdapter.syncDiagnostics).toHaveBeenCalledTimes(1)
    store.stopPeriodicCheck()
  })

  test('ignores a status that resolves after stop and a newer lifecycle', async () => {
    const oldStatus = deferred<LicenseStatusResponse>()
    const oldAdapter = adapterWith([diagnostics(2, 1)], () => oldStatus.promise)
    const store = useLicenseStore()
    store.startPeriodicCheck(oldAdapter)
    await flush()
    expect(oldAdapter.getLicenseStatus).toHaveBeenCalledTimes(1)
    store.stopPeriodicCheck()

    store.startPeriodicCheck(adapterWith([diagnostics(2, 2)]))
    await flush()
    oldStatus.resolve({ statusMessage: 'stale' } as LicenseStatusResponse)
    await flush()

    expect(store.statusMessage).toBe('')
    store.stopPeriodicCheck()
  })

  // The hub's clock may be set back between two answers, or be far from the browser's.
  test('the last answer is taken, whatever time it carries', async () => {
    const store = useLicenseStore()
    store.startPeriodicCheck(adapterWith([diagnostics(3, 5), diagnostics(2, 4_000_000_000), diagnostics(1, 4)]))
    await flush()
    expect(store.state).toBe('free')
    await store.check()
    expect(store.state).toBe('active')
    await store.check()
    expect(store.state).toBe('no-license')
    store.stopPeriodicCheck()
  })

  // A deployment without licensing (Server CE) serves no LicenseService worth
  // asking — a Scout without VorPilot Server answers Unimplemented — so its status is never fetched.
  test('no license status is fetched where licensing is not required', async () => {
    mockRead.mockReturnValue({ ...payload('no-license'), licensingRequired: false })
    const getStatus = vi.fn(() => Promise.resolve({} as LicenseStatusResponse))
    const store = useLicenseStore()
    store.startPeriodicCheck(adapterWith([diagnostics(1, 1)], getStatus))
    await flush()
    expect(store.state).toBe('no-license')
    expect(getStatus).not.toHaveBeenCalled()
    store.stopPeriodicCheck()
  })

  test('a second check while one is in flight starts no request', async () => {
    const first = deferred<DiagnosticsResponse>()
    const adapter = adapterWith([first.promise])
    const store = useLicenseStore()
    store.startPeriodicCheck(adapter)
    await flush()
    expect(store.checking).toBe(true)

    await store.check()
    expect(adapter.syncDiagnostics).toHaveBeenCalledTimes(1)

    first.resolve(diagnostics(2, 1))
    await flush()
    expect(store.state).toBe('active')
    expect(store.checking).toBe(false)
    store.stopPeriodicCheck()
  })
})
