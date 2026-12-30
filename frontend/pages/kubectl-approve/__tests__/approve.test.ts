/**
 * approve.test.ts — the setup approval page: only well-formed
 * requests are shown, the code is the script's, only ApproveKubeToken is
 * called with the machine label, and each outcome (approved, already, sign in
 * again, token limit, kubectl off); an approved request opened again is
 * remembered for a day, and broken or blocked storage never breaks the page.
 * Who is signed in comes from /oauth2/userinfo only, the switch to another
 * user comes back to the request, and the automatic sign-in for a too old one
 * happens once per request.
 */
import { describe, it, expect, vi } from 'vitest'
import { Code, ConnectError } from '@connectrpc/connect'
import {
  approvalOf, approve, approvedText, codeOf, markRedirect, markUnclear, nameOf, onSignInNeeded, parseRequest, rememberApproved, signedInAs, signInUrl,
  switchUserUrl, takeRedirect, wasUnclear,
  type ApprovalMemory, type RedirectMemory, type TokenApprover, type UserInfoFetch,
} from '../approve'

function memoryStub(initial: Record<string, string> = {}): ApprovalMemory & { data: Record<string, string> } {
  const data = { ...initial }
  return { data, getItem: (key) => data[key] ?? null, setItem: (key, value) => { data[key] = value } }
}

describe('approval memory', () => {
  const hour = 60 * 60 * 1000
  it('remembers an approved request for a day, then forgets it', () => {
    const memory = memoryStub()
    rememberApproved(memory, id, 'ann', 1000)
    expect(approvalOf(memory, id, 1000 + hour)).toEqual({ user: 'ann' })
    expect(approvalOf(memory, 'f'.repeat(20), 1000 + hour)).toBeNull()
    expect(approvalOf(memory, id, 1000 + 25 * hour)).toBeNull()
  })
  it('clears expired requests when it reads: they name users', () => {
    const memory = memoryStub()
    rememberApproved(memory, 'old', 'ann', 0)
    expect(approvalOf(memory, id, 25 * hour)).toBeNull()
    expect(memory.data['vorpilot.kubectl-approved']).toBe('{}')
    const empty = memoryStub()
    approvalOf(empty, id, 0)
    expect(empty.data).toEqual({})
  })
  it('reads an entry of an earlier version, the time alone', () => {
    const memory = memoryStub({ 'vorpilot.kubectl-approved': JSON.stringify({ [id]: 1000 }) })
    expect(approvalOf(memory, id, 1000 + hour)).toEqual({ user: null })
  })
  it('drops expired requests when it writes', () => {
    const memory = memoryStub()
    rememberApproved(memory, 'old', 'ann', 0)
    rememberApproved(memory, id, null, 25 * hour)
    expect(JSON.parse(memory.data['vorpilot.kubectl-approved'])).toEqual({ [id]: { at: 25 * hour, user: null } })
  })
  it('survives broken, blocked or missing storage', () => {
    for (const broken of ['{not json', 'null', JSON.stringify({ [id]: null }), JSON.stringify({ [id]: 'x' }), JSON.stringify({ [id]: { at: '1' } })]) {
      expect(approvalOf(memoryStub({ 'vorpilot.kubectl-approved': broken }), id, 0)).toBeNull()
    }
    expect(approvalOf(null, id, 0)).toBeNull()
    const throwing: ApprovalMemory = { getItem: () => { throw new Error('blocked') }, setItem: () => { throw new Error('full') } }
    expect(() => rememberApproved(throwing, id, 'ann', 0)).not.toThrow()
    expect(approvalOf(throwing, id, 0)).toBeNull()
    expect(() => rememberApproved(null, id, 'ann', 0)).not.toThrow()
  })
})

describe('approvedText', () => {
  it('names the machine and the user where they are known', () => {
    expect(approvedText('my-mac', 'ann')).toMatch(/^kubectl on my-mac was allowed to act as ann\. /)
    expect(approvedText('unknown', null)).toMatch(/^Access for kubectl was approved\. /)
  })
})

const id = '0123456789abcdef0123'
const hash = 'ab12cd34'.padEnd(64, '0')

describe('parseRequest', () => {
  it('takes a request a script makes, with a display-safe machine name', () => {
    expect(parseRequest(`?id=${id}&hash=${hash}&host=my%20mac<b>`)).toEqual({ id, hash, host: 'my-mac-b-' })
    expect(parseRequest(`?id=${id}&hash=${hash}`)?.host).toBe('unknown')
  })

  it('refuses anything else', () => {
    for (const search of ['', `?id=${id}`, `?id=XYZ&hash=${hash}`, `?id=${id}&hash=${hash.toUpperCase()}`, `?id=${id}&hash=abc`]) {
      expect(parseRequest(search)).toBeNull()
    }
  })
})

describe('codeOf', () => {
  it('is the first eight hex digits of the hash, as the script prints them', () => {
    expect(codeOf(hash)).toBe('AB12-CD34')
  })
})

describe('approve', () => {
  function recording(call: TokenApprover['approveKubeToken']) {
    const touched: string[] = []
    const client = new Proxy({} as TokenApprover, {
      get(_, name: string) {
        touched.push(name)
        return name === 'approveKubeToken' ? call : vi.fn()
      },
    })
    return { client, touched }
  }

  it('calls ApproveKubeToken and nothing else, labeled with the machine', async () => {
    const call = vi.fn().mockResolvedValue({})
    const { client, touched } = recording(call)
    expect(await approve(client, { id, hash, host: 'my-mac' })).toEqual({ kind: 'approved' })
    expect(touched).toEqual(['approveKubeToken'])
    expect(call).toHaveBeenCalledWith({ id, secretHash: hash, label: 'setup on my-mac' }, { timeoutMs: expect.any(Number) })
  })

  it('maps each refusal', async () => {
    const cases: [ConnectError, string][] = [
      [new ConnectError('approved already', Code.AlreadyExists), 'already'],
      [new ConnectError('you already have the maximum number of kubectl tokens (10)', Code.ResourceExhausted), 'limit'],
      [new ConnectError('no available seats (10/10 active); ask an administrator to free one', Code.ResourceExhausted), 'error'],
      [new ConnectError('your sign-in is too old for kubectl access; sign in to VorPilot again', Code.FailedPrecondition), 'sign-in'],
      [new ConnectError('a signed-in user is required', Code.Unauthenticated), 'sign-in'],
      [new ConnectError('kubectl access is not enabled on this deployment', Code.FailedPrecondition), 'error'],
      [new ConnectError('this kubectl token request was approved by another user', Code.PermissionDenied), 'error'],
    ]
    for (const [err, kind] of cases) {
      const { client } = recording(vi.fn().mockRejectedValue(err))
      expect((await approve(client, { id, hash, host: 'h' })).kind).toBe(kind)
    }
  })

  it('tells a lost answer from a refusal, in the hub\'s own words only', async () => {
    const silent = { kind: 'unclear', message: 'VorPilot did not answer. Try again in a moment.' }
    const cases: [unknown, unknown][] = [
      [ConnectError.from(new TypeError('Failed to fetch'), Code.Internal), silent],
      [new TypeError('Failed to fetch'), silent],
      [new ConnectError('upstream connect error or disconnect/reset before headers', Code.Unavailable), silent],
      [new ConnectError('the operation timed out', Code.DeadlineExceeded), silent],
      ...[Code.Unavailable, Code.Unknown, Code.Canceled].map(code => [new ConnectError('lost', code), { kind: 'unclear', message: 'Lost' }] as [unknown, unknown]),
      [new ConnectError('approving the kubectl token failed', Code.Internal), { kind: 'unclear', message: 'Approving the kubectl token failed' }],
    ]
    for (const [err, outcome] of cases) {
      const { client } = recording(vi.fn().mockRejectedValue(err))
      expect(await approve(client, { id, hash, host: 'h' })).toEqual(outcome)
    }
  })
})

describe('signInUrl', () => {
  it('comes back to the same request', () => {
    expect(signInUrl('https://hub', `/kubectl-approve.html?id=${id}`)).toBe(`https://hub/oauth2/start?rd=%2Fkubectl-approve.html%3Fid%3D${id}`)
  })
})

describe('switchUserUrl', () => {
  const page = `/kubectl-approve.html?id=${id}&hash=${hash}&host=my-mac`
  it('signs out, then straight into a sign-in that comes back to the same request', () => {
    const url = new URL(switchUserUrl('https://hub', page))
    expect(url.origin + url.pathname).toBe('https://hub/oauth2/sign_out')
    const next = url.searchParams.get('rd') ?? ''
    expect(next.startsWith('/oauth2/start?rd=')).toBe(true)
    expect(new URL(next, 'https://hub').searchParams.get('rd')).toBe(page)
  })
  it('keeps the whole query inside the inner rd', () => {
    expect(switchUserUrl('https://hub', '/p?a=1&b=2')).toBe('https://hub/oauth2/sign_out?rd=%2Foauth2%2Fstart%3Frd%3D%252Fp%253Fa%253D1%2526b%253D2')
  })
})

describe('nameOf', () => {
  it('shows the email, else the preferred username, never the opaque user', () => {
    expect(nameOf({ user: 'CgQxMDAx', email: 'ann@example.com', groups: ['g'] })).toBe('ann@example.com')
    expect(nameOf({ user: 'CgQxMDAx', email: '', preferredUsername: ' ann ' })).toBe('ann')
    expect(nameOf({ user: 'CgQxMDAx' })).toBeNull()
  })
  it('is null for anything that is not an answer', () => {
    for (const info of [null, undefined, 'ann', 42, [], { email: 7 }, { email: '   ' }]) expect(nameOf(info)).toBeNull()
  })
  it('cuts a very long name', () => {
    expect(nameOf({ email: 'a'.repeat(500) })).toHaveLength(100)
  })
})

describe('signedInAs', () => {
  function answering(ok: boolean, body: () => Promise<unknown>) {
    return vi.fn<UserInfoFetch>().mockResolvedValue({ ok, json: body } as Awaited<ReturnType<UserInfoFetch>>)
  }

  it('asks oauth2-proxy on the same origin, uncached, with a time limit', async () => {
    const fetchUserInfo = answering(true, async () => ({ email: 'ann@example.com' }))
    expect(await signedInAs(fetchUserInfo)).toBe('ann@example.com')
    expect(fetchUserInfo).toHaveBeenCalledTimes(1)
    const [url, init] = fetchUserInfo.mock.calls[0]
    expect(url).toBe('/oauth2/userinfo')
    expect(init).toMatchObject({ credentials: 'same-origin', cache: 'no-store' })
    expect(init.signal).toBeInstanceOf(AbortSignal)
  })

  it('is null without an answer: refused, failed, timed out or not JSON', async () => {
    expect(await signedInAs(answering(false, async () => ({ email: 'ann@example.com' })))).toBeNull()
    expect(await signedInAs(vi.fn<UserInfoFetch>().mockRejectedValue(new DOMException('timed out', 'TimeoutError')))).toBeNull()
    expect(await signedInAs(answering(true, async () => { throw new SyntaxError('not JSON') }))).toBeNull()
  })
})

describe('redirect mark', () => {
  function sessionStub(): RedirectMemory & { data: Record<string, string> } {
    const data: Record<string, string> = {}
    return { data, getItem: (key) => data[key] ?? null, setItem: (key, value) => { data[key] = value }, removeItem: (key) => { delete data[key] } }
  }
  const minute = 60 * 1000

  it('is read once, for its own request only', () => {
    const memory = sessionStub()
    expect(markRedirect(memory, { id, reason: 'switch', from: 'ann' }, 0)).toBe(true)
    expect(takeRedirect(memory, id, minute)).toEqual({ id, reason: 'switch', from: 'ann' })
    expect(takeRedirect(memory, id, minute)).toBeNull()

    markRedirect(memory, { id, reason: 'fresh', from: null }, 0)
    expect(takeRedirect(memory, 'f'.repeat(20), minute)).toBeNull()
    // Read for another request, it is gone for this one as well.
    expect(takeRedirect(memory, id, minute)).toBeNull()
  })

  it('expires with the request it is for', () => {
    const memory = sessionStub()
    markRedirect(memory, { id, reason: 'fresh', from: null }, 0)
    expect(takeRedirect(memory, id, 10 * minute)).toBeNull()
  })

  it('survives broken, blocked or missing storage', () => {
    const memory = sessionStub()
    memory.data['vorpilot.kubectl-approve.redirect'] = '{not json'
    expect(takeRedirect(memory, id, 0)).toBeNull()
    expect(memory.data).toEqual({})
    memory.data['vorpilot.kubectl-approve.redirect'] = JSON.stringify({ id, reason: 'other', at: 0 })
    expect(takeRedirect(memory, id, 0)).toBeNull()

    const throwing: RedirectMemory = {
      getItem: () => { throw new Error('blocked') }, setItem: () => { throw new Error('full') }, removeItem: () => { throw new Error('blocked') },
    }
    expect(markRedirect(throwing, { id, reason: 'fresh', from: null }, 0)).toBe(false)
    expect(takeRedirect(throwing, id, 0)).toBeNull()
    expect(markRedirect(null, { id, reason: 'fresh', from: null }, 0)).toBe(false)
    expect(takeRedirect(null, id, 0)).toBeNull()
  })
})

describe('unclear mark', () => {
  it('is for its own request, and does without storage', () => {
    const memory = memoryStub()
    markUnclear(memory, id)
    expect(wasUnclear(memory, id)).toBe(true)
    expect(wasUnclear(memory, 'f'.repeat(20))).toBe(false)

    const throwing: ApprovalMemory = { getItem: () => { throw new Error('blocked') }, setItem: () => { throw new Error('full') } }
    for (const none of [null, throwing]) {
      expect(() => markUnclear(none, id)).not.toThrow()
      expect(wasUnclear(none, id)).toBe(false)
    }
  })
})

describe('onSignInNeeded', () => {
  it('leaves for a sign-in on its own once, only when that was recorded', () => {
    const marked = vi.fn(() => true)
    expect(onSignInNeeded(false, marked)).toBe('redirect')
    expect(marked).toHaveBeenCalledTimes(1)
    expect(onSignInNeeded(false, () => false)).toBe('link')
  })
  it('shows a link right after a sign-in it asked for, without marking again', () => {
    const marked = vi.fn(() => true)
    expect(onSignInNeeded(true, marked)).toBe('link')
    expect(marked).not.toHaveBeenCalled()
  })
})
