/**
 * grpcWeb-guards.test.ts -- Unit tests for the hub's seat guard interceptor.
 */
import { describe, test, expect, vi } from 'vitest'
import { Code, ConnectError } from '@connectrpc/connect'
import { HubAdminService } from '@/enterprise/gen/scout/v1/hub_admin_pb.js'
import { HubSessionService } from '@/enterprise/gen/scout/v1/hub_session_pb.js'
import { LicenseService } from '@/enterprise/gen/scout/v1/license_pb.js'
import { createSeatGuardInterceptor } from '../grpcWeb-guards'

// Helper: create a mock "next" function that throws the given error
function mockNextThrows(err: Error) {
  return vi.fn().mockRejectedValue(err)
}

// Helper: create a mock "next" that succeeds
function mockNextSuccess(response: unknown = { stream: false, message: {} }) {
  return vi.fn().mockResolvedValue(response)
}

// Helper: create a fake request with a specific URL path
function fakeReqWithMethod(service: string, method: string) {
  return {
    url: `http://localhost/${service}/${method}`,
    stream: false,
  } as any
}

describe('createSeatGuardInterceptor', () => {
  test('calls onSeatBlocked("exhausted") on GetSession seat exhaustion', async () => {
    const onSeatBlocked = vi.fn()
    const interceptor = createSeatGuardInterceptor(onSeatBlocked)
    const next = mockNextThrows(
      new ConnectError('no available seats (11/10 active)', Code.ResourceExhausted)
    )
    const wrapped = interceptor(next)

    await expect(
      wrapped(fakeReqWithMethod('scout.v1.HubSessionService', 'GetSession'))
    ).rejects.toThrow()
    expect(onSeatBlocked).toHaveBeenCalledWith('exhausted', 'no available seats (11/10 active)')
  })

  test.each([
    ['scout.v1.SessionService', 'CreatePortForward', 'remote port-forward owner session limit reached'],
    ['scout.v1.ClusterService', 'WatchClusters', 'subscriber fell behind'],
    ['scout.v1.HubSessionService', 'GetSession', 'unrelated resource quota'],
  ])('keeps %s/%s ResourceExhausted operation-local', async (service, method, message) => {
    const onSeatBlocked = vi.fn()
    const interceptor = createSeatGuardInterceptor(onSeatBlocked)
    const err = new ConnectError(message, Code.ResourceExhausted)

    await expect(interceptor(mockNextThrows(err))(fakeReqWithMethod(service, method))).rejects.toThrow(err)
    expect(onSeatBlocked).not.toHaveBeenCalled()

    const response = { stream: false, message: {} }
    await expect(interceptor(mockNextSuccess(response))(
      fakeReqWithMethod('scout.v1.ClusterService', 'ListClusters')
    )).resolves.toBe(response)
  })

  test('calls onSeatBlocked("blocked") on Scout\'s exact PermissionDenied "blocked by admin"', async () => {
    const onSeatBlocked = vi.fn()
    const interceptor = createSeatGuardInterceptor(onSeatBlocked)
    const next = mockNextThrows(
      new ConnectError('blocked by admin', Code.PermissionDenied)
    )
    const wrapped = interceptor(next)

    await expect(
      wrapped(fakeReqWithMethod('scout.v1.ClusterService', 'ListClusters'))
    ).rejects.toThrow()
    expect(onSeatBlocked).toHaveBeenCalledWith('blocked', 'blocked by admin')
  })

  test.each([
    ['scout.v1.HubSessionService', 'GetSession', true],
    ['scout.v1.ClusterService', 'WatchClusters', true],
    // An administrator gets it here as well, and goes on without a seat.
    ['scout.v1.KubeAccessService', 'RenewKubeLease', false],
  ])('a freed seat is known from %s/%s: %s', async (service, method, known) => {
    const message = 'no available seats: an administrator freed yours; try again in 5 min'
    const onSeatBlocked = vi.fn()
    const err = new ConnectError(message, Code.ResourceExhausted)
    await expect(createSeatGuardInterceptor(onSeatBlocked)(mockNextThrows(err))(fakeReqWithMethod(service, method))).rejects.toThrow()
    expect(onSeatBlocked.mock.calls).toEqual(known ? [['released', message]] : [])
  })

  test.each([
    ['you can sign in once an administrator has set your groups; ask an administrator', 'no-groups'],
    ['the groups an administrator set for you are invalid; ask an administrator', 'invalid-groups'],
  ])('calls onSeatBlocked on the guard\'s UserGroups refusal "%s"', async (message, reason) => {
    const onSeatBlocked = vi.fn()
    const wrapped = createSeatGuardInterceptor(onSeatBlocked)(mockNextThrows(new ConnectError(message, Code.PermissionDenied)))
    await expect(wrapped(fakeReqWithMethod('scout.v1.HubSessionService', 'GetSession'))).rejects.toThrow()
    expect(onSeatBlocked).toHaveBeenCalledWith(reason, message)
    // The same text from Kubernetes inside a longer message is no refusal.
    const other = vi.fn()
    await expect(createSeatGuardInterceptor(other)(mockNextThrows(new ConnectError(`operation failed: ${message}`, Code.PermissionDenied)))(
      fakeReqWithMethod('scout.v1.ActionService', 'ApplyManifest'))).rejects.toThrow()
    expect(other).not.toHaveBeenCalled()
  })

  // The screen waits instead of signing the person out, so every block has to end by itself.
  test.each([
    ['no available seats (10/10 active); ask an administrator to free one', Code.ResourceExhausted],
    ['no available seats: an administrator freed yours; try again in 5 min', Code.ResourceExhausted],
    ['blocked by admin', Code.PermissionDenied],
    ['you can sign in once an administrator has set your groups; ask an administrator', Code.PermissionDenied],
  ])('"%s" is lifted by the next GetSession that passes', async (message, code) => {
    const onSeatCleared = vi.fn()
    const next = vi.fn().mockRejectedValueOnce(new ConnectError(message, code)).mockResolvedValue({ stream: false, message: {} })
    const wrapped = createSeatGuardInterceptor(vi.fn(), undefined, onSeatCleared)(next)
    await expect(wrapped(fakeReqWithMethod('scout.v1.HubSessionService', 'GetSession'))).rejects.toThrow()
    await expect(wrapped(fakeReqWithMethod('scout.v1.ClusterService', 'ListClusters'))).rejects.toThrow('seat blocked')
    await wrapped(fakeReqWithMethod('scout.v1.HubSessionService', 'GetSession'))
    expect(onSeatCleared).toHaveBeenCalledTimes(1)
    await expect(wrapped(fakeReqWithMethod('scout.v1.ClusterService', 'ListClusters'))).resolves.toBeDefined()
  })

  test('the reason follows the hub while the block stands', async () => {
    const onSeatBlocked = vi.fn()
    const full = new ConnectError('no available seats (10/10 active)', Code.ResourceExhausted)
    const next = vi.fn().mockRejectedValueOnce(full).mockRejectedValueOnce(full)
      .mockRejectedValueOnce(new ConnectError('blocked by admin', Code.PermissionDenied))
    const wrapped = createSeatGuardInterceptor(onSeatBlocked)(next)
    for (let poll = 0; poll < 3; poll++) {
      await expect(wrapped(fakeReqWithMethod('scout.v1.HubSessionService', 'GetSession'))).rejects.toThrow()
    }
    expect(onSeatBlocked.mock.calls.map(([reason]) => reason)).toEqual(['exhausted', 'blocked'])
  })

  test.each([
    'pods "web" is forbidden: resource Pod/default/web was blocked due to the following policies',
    'admission webhook "validate.kyverno.svc" denied the request: blocked',
    'admission webhook "privileged.example.com" denied the request: Privileged pods are blocked by admin policy',
  ])('does NOT trigger on a Kubernetes denial that mentions "blocked": %s', async (message) => {
    const onSeatBlocked = vi.fn()
    const interceptor = createSeatGuardInterceptor(onSeatBlocked)
    const next = mockNextThrows(new ConnectError(`operation failed: ${message}`, Code.PermissionDenied))

    await expect(
      interceptor(next)(fakeReqWithMethod('scout.v1.ActionService', 'ApplyManifest'))
    ).rejects.toThrow()
    expect(onSeatBlocked).not.toHaveBeenCalled()
  })

  test('does NOT trigger on generic PermissionDenied without "blocked"', async () => {
    const onSeatBlocked = vi.fn()
    const interceptor = createSeatGuardInterceptor(onSeatBlocked)
    const next = mockNextThrows(
      new ConnectError('valid license required', Code.PermissionDenied)
    )
    const wrapped = interceptor(next)

    await expect(
      wrapped(fakeReqWithMethod('scout.v1.ClusterService', 'ListClusters'))
    ).rejects.toThrow()
    expect(onSeatBlocked).not.toHaveBeenCalled()
  })

  test('lets bypass methods through even when seatBlocked', async () => {
    const onSeatBlocked = vi.fn()
    const interceptor = createSeatGuardInterceptor(onSeatBlocked)

    // First: trigger a genuine GetSession seat denial.
    const nextFail = mockNextThrows(
      new ConnectError('no available seats (11/10 active)', Code.ResourceExhausted)
    )
    const wrappedFail = interceptor(nextFail)
    await expect(
      wrappedFail(fakeReqWithMethod('scout.v1.HubSessionService', 'GetSession'))
    ).rejects.toThrow()
    expect(onSeatBlocked).toHaveBeenCalledOnce()

    // Now: bypass method should still pass through
    const response = { stream: false, message: {} }
    const nextOk = mockNextSuccess(response)
    const wrappedOk = interceptor(nextOk)
    const result = await wrappedOk(
      fakeReqWithMethod('scout.v1.HubSessionService', 'GetSession')
    )
    expect(result).toBe(response)
    expect(nextOk).toHaveBeenCalled()
  })

  test('fast-fails non-bypass RPCs after seatBlocked flag is set', async () => {
    const onSeatBlocked = vi.fn()
    const interceptor = createSeatGuardInterceptor(onSeatBlocked)

    // Trigger seat block
    const nextFail = mockNextThrows(
      new ConnectError('no available seats (11/10 active)', Code.ResourceExhausted)
    )
    const wrappedFail = interceptor(nextFail)
    await expect(
      wrappedFail(fakeReqWithMethod('scout.v1.HubSessionService', 'GetSession'))
    ).rejects.toThrow()

    // Subsequent non-bypass call should fast-fail without calling next
    const nextOk = mockNextSuccess()
    const wrappedOk = interceptor(nextOk)
    await expect(
      wrappedOk(fakeReqWithMethod('scout.v1.ClusterService', 'ListClusters'))
    ).rejects.toThrow('seat blocked')
    expect(nextOk).not.toHaveBeenCalled()
  })

  test('reports a refusal once, also when several calls bring it at the same time', async () => {
    const onSeatBlocked = vi.fn()
    const next = mockNextThrows(new ConnectError('no available seats (11/10 active)', Code.ResourceExhausted))
    const wrapped = createSeatGuardInterceptor(onSeatBlocked)(next)
    const session = () => wrapped(fakeReqWithMethod('scout.v1.HubSessionService', 'GetSession'))

    // Both are on their way before either is refused.
    const answers = await Promise.allSettled([session(), session()])
    expect(answers.map(a => a.status)).toEqual(['rejected', 'rejected'])
    expect(next).toHaveBeenCalledTimes(2)

    // From then on other calls are refused here, without asking the hub.
    await expect(wrapped(fakeReqWithMethod('scout.v1.ClusterService', 'ListClusters'))).rejects.toThrow('seat blocked')
    expect(next).toHaveBeenCalledTimes(2)
    expect(onSeatBlocked).toHaveBeenCalledOnce()
  })

  test('re-throws error after handling', async () => {
    const onSeatBlocked = vi.fn()
    const interceptor = createSeatGuardInterceptor(onSeatBlocked)
    const err = new ConnectError('blocked by admin', Code.PermissionDenied)
    const next = mockNextThrows(err)
    const wrapped = interceptor(next)

    // The interceptor re-throws the original error after handling
    await expect(
      wrapped(fakeReqWithMethod('scout.v1.ClusterService', 'ListClusters'))
    ).rejects.toThrow(err)
    expect(onSeatBlocked).toHaveBeenCalledWith('blocked', 'blocked by admin')
  })

  test('detects PermissionDenied("blocked") from GetSession (bypass method)', async () => {
    const onSeatBlocked = vi.fn()
    const interceptor = createSeatGuardInterceptor(onSeatBlocked)
    const err = new ConnectError('blocked by admin', Code.PermissionDenied)
    const next = mockNextThrows(err)
    const wrapped = interceptor(next)

    // GetSession is a bypass method but PermissionDenied("blocked") must still
    // be detected — it's the primary source of "blocked" errors (periodic fetchSession)
    await expect(
      wrapped(fakeReqWithMethod('scout.v1.HubSessionService', 'GetSession'))
    ).rejects.toThrow(err)
    expect(onSeatBlocked).toHaveBeenCalledWith('blocked', 'blocked by admin')
  })

  test('detects ResourceExhausted from GetSession (bypass method)', async () => {
    const onSeatBlocked = vi.fn()
    const onSeatError = vi.fn()
    const interceptor = createSeatGuardInterceptor(onSeatBlocked, onSeatError)
    const err = new ConnectError('no available seats (11/10 active)', Code.ResourceExhausted)
    const next = mockNextThrows(err)
    const wrapped = interceptor(next)

    // Scout's HandleGetSession returns ResourceExhausted when a new user
    // lands on a seat-saturated deployment (distinct > maxSeats). GetSession
    // is in SEAT_BYPASS_METHODS for the fast-fail bypass when already
    // seatBlocked, but its ResourceExhausted signal must still trigger the
    // overlay — otherwise the 11th user never sees the seat-blocked UI.
    await expect(
      wrapped(fakeReqWithMethod('scout.v1.HubSessionService', 'GetSession'))
    ).rejects.toThrow(err)
    expect(onSeatBlocked).toHaveBeenCalledWith('exhausted', err.rawMessage)
    expect(onSeatError).toHaveBeenCalledWith(Code.ResourceExhausted, err.message)
  })

  // The license too: an administrator without a seat may change it to make room.
  // Generated names, so a typo in the set cannot pass.
  test.each([
    ['scout.v1.MetaService', 'SyncDiagnostics'],
    [HubSessionService.typeName, HubSessionService.method.getSession.name],
    ['scout.v1.SystemService', 'GetVersion'],
    ['scout.v1.SystemService', 'GetConfig'],
    ...LicenseService.methods.map((m) => [LicenseService.typeName, m.name]),
  ])('bypass method %s/%s passes through when already seatBlocked', async (service, method) => {
    const onSeatBlocked = vi.fn()
    const interceptor = createSeatGuardInterceptor(onSeatBlocked)

    // Trigger seat block first
    const nextFail = mockNextThrows(
      new ConnectError('no available seats (11/10 active)', Code.ResourceExhausted)
    )
    const wrappedFail = interceptor(nextFail)
    await expect(
      wrappedFail(fakeReqWithMethod('scout.v1.HubSessionService', 'GetSession'))
    ).rejects.toThrow()

    // Bypass method should still pass through
    const response = { stream: false, message: {} }
    const nextOk = mockNextSuccess(response)
    const wrappedOk = interceptor(nextOk)
    const result = await wrappedOk(fakeReqWithMethod(service, method))
    expect(result).toBe(response)
  })

  // An administrator without a seat passes GetSession, and until
  // it gives them one only the seats and the license can be reached.
  test('management refuses the app, not the seats, and ends with a seat', async () => {
    const onSeatBlocked = vi.fn()
    const interceptor = createSeatGuardInterceptor(onSeatBlocked)
    const session = (management: boolean) =>
      interceptor(mockNextSuccess({ stream: false, message: { management } }))(fakeReqWithMethod('scout.v1.HubSessionService', 'GetSession'))
    const call = (service: string, method: string) => interceptor(mockNextSuccess())(fakeReqWithMethod(service, method))

    await session(true)
    await expect(call('scout.v1.ClusterService', 'ListClusters')).rejects.toMatchObject({ code: Code.ResourceExhausted })
    await expect(call(HubAdminService.typeName, HubAdminService.method.kickUser.name)).rejects.toThrow()
    await expect(call(HubAdminService.typeName, HubAdminService.method.listSeats.name)).resolves.toBeDefined()
    await expect(call(HubAdminService.typeName, HubAdminService.method.releaseSeat.name)).resolves.toBeDefined()
    await expect(call(LicenseService.typeName, LicenseService.method.requestFreeKey.name)).resolves.toBeDefined()
    expect(onSeatBlocked).not.toHaveBeenCalled()

    await session(false)
    await expect(call('scout.v1.ClusterService', 'ListClusters')).resolves.toBeDefined()
  })

  test('a freed seat is its own reason and is lifted by the first session that passes', async () => {
    const onSeatBlocked = vi.fn()
    const onSeatCleared = vi.fn()
    const interceptor = createSeatGuardInterceptor(onSeatBlocked, undefined, onSeatCleared)
    const getSession = fakeReqWithMethod('scout.v1.HubSessionService', 'GetSession')
    // The hub's text: VorPilot Server oidc/seats.go SeatError.
    const freed = new ConnectError('no available seats: an administrator freed yours; try again in 5 min', Code.ResourceExhausted)
    await expect(interceptor(mockNextThrows(freed))(getSession)).rejects.toThrow()
    expect(onSeatBlocked).toHaveBeenCalledWith('released', freed.rawMessage)

    await interceptor(mockNextSuccess())(getSession)
    expect(onSeatCleared).toHaveBeenCalledOnce()
    await expect(interceptor(mockNextSuccess())(fakeReqWithMethod('scout.v1.ClusterService', 'ListClusters'))).resolves.toBeDefined()
  })

  // No hub admin method passes a seat block, but the two an
  // administrator without a seat gets one with.
  test.each(HubAdminService.methods
    .filter((m) => m !== HubAdminService.method.listSeats && m !== HubAdminService.method.releaseSeat)
    .map((m) => [HubAdminService.typeName, m.name]))(
    'does not let %s/%s past a seat block', async (service, method) => {
      const interceptor = createSeatGuardInterceptor(vi.fn())
      await expect(
        interceptor(mockNextThrows(new ConnectError('no available seats (11/10 active)', Code.ResourceExhausted)))(
          fakeReqWithMethod('scout.v1.HubSessionService', 'GetSession'),
        ),
      ).rejects.toThrow()

      const next = mockNextSuccess({ stream: false, message: {} })
      await expect(
        interceptor(next)(fakeReqWithMethod(service, method)),
      ).rejects.toMatchObject({ code: Code.ResourceExhausted })
      expect(next).not.toHaveBeenCalled()
    })
})
