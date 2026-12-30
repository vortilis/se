/**
 * page.test.ts — /kubectl-approve.html as the user sees it:
 * no button is left once the request is approved or cancelled, the last screen
 * names the machine and the user, the link opened again shows the same screen,
 * and an outcome that needs the user keeps the page usable.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { Code, ConnectError } from '@connectrpc/connect'
import html from '../../kubectl-approve.html?raw'
import { APPROVED_REQUESTS_KEY } from '@/enterprise/lib/forgetUser'
import { writeLicenseKeyCache } from '@/enterprise/lib/licensing/licenseKeyCache'
import { openPage, press, pressable, screen, shown, signIn } from '../../__tests__/pageHarness'

const { approveKubeToken } = vi.hoisted(() => ({ approveKubeToken: vi.fn() }))
vi.mock('@connectrpc/connect', async (original) => ({
  ...await original<typeof import('@connectrpc/connect')>(),
  createClient: () => ({ approveKubeToken }),
}))

const id = '0123456789abcdef0123'
const page = `/kubectl-approve.html?id=${id}&hash=${'ab12cd34'.padEnd(64, '0')}&host=my-mac`
const approved = [
  'kubectl access approved',
  'kubectl on my-mac was allowed to act as dev@example.com. Go back to the terminal: the setup finishes on its own. If it stopped waiting, run the command again. You can close this tab.',
]
const tooOld = new ConnectError('your sign-in is too old for kubectl access; sign in to VorPilot again', Code.FailedPrecondition)
let assign: ReturnType<typeof leave>
/** Leaving the page, recorded instead of done. */
const leave = () => vi.spyOn(window.location, 'assign').mockImplementation(() => {})

async function open(url = page): Promise<void> {
  openPage(html, url)
  await import('../main')
}

/** Opens the page and waits until it can be approved. */
async function openReady(): Promise<void> {
  await open()
  await vi.waitFor(() => expect(pressable()).toContain('Approve as dev@example.com'))
}

beforeEach(() => {
  localStorage.clear()
  sessionStorage.clear()
  approveKubeToken.mockReset().mockResolvedValue({})
  signIn('dev@example.com')
  assign = leave()
})
afterEach(() => {
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
})

describe('the approval page', () => {
  it('asks once it knows who is signed in', async () => {
    await openReady()
    expect(screen()[0]).toBe('Approve kubectl access on my-mac?')
    expect(screen()).toContain('AB12-CD34')
    expect(pressable()).toEqual(['Approve as dev@example.com', 'Sign in as another user', 'Cancel'])
  })

  it('shows no button once approved, and says which kubectl acts as whom', async () => {
    await openReady()
    press('Approve as dev@example.com')
    await vi.waitFor(() => expect(screen()).toEqual(approved))
    expect(shown()).toEqual([])
    expect(document.getElementById('title')?.className).toBe('done')
  })

  it('asks again when somebody else signed in meanwhile: the hub would approve as them', async () => {
    await openReady()
    signIn('other@example.com')
    press('Approve as dev@example.com')
    await vi.waitFor(() => expect(pressable()).toEqual(['Approve as other@example.com', 'Sign in as another user', 'Cancel']))
    expect(screen()).toContain('Signed in as other@example.com')
    expect(approveKubeToken).not.toHaveBeenCalled()

    press('Approve as other@example.com')
    await vi.waitFor(() => expect(screen()[1]).toMatch(/^kubectl on my-mac was allowed to act as other@example\.com\./))
  })

  it('asks again when it cannot check the name on the button any more, and then names nobody', async () => {
    await openReady()
    signIn(null)
    press('Approve as dev@example.com')
    await vi.waitFor(() => expect(pressable()).toEqual(['Approve', 'Cancel']))
    expect(screen()).not.toContain('Signed in as dev@example.com')
    expect(screen()).toContain('VorPilot could not check who is signed in now. Approve if kubectl should act as that user.')
    expect(approveKubeToken).not.toHaveBeenCalled()

    press('Approve')
    await vi.waitFor(() => expect(screen()[1]).toMatch(/^Access for kubectl on my-mac was approved\./))
  })

  it('leaves for a new sign-in once when this one is too old, then shows a link', async () => {
    approveKubeToken.mockRejectedValue(tooOld)
    await openReady()
    press('Approve as dev@example.com')
    await vi.waitFor(() => expect(assign).toHaveBeenCalledWith(`${window.location.origin}/oauth2/start?rd=${encodeURIComponent(page)}`))
    expect(pressable()).toEqual([])

    await openReady()
    expect(screen()).toContain('You signed in again. Approve to finish the kubectl setup.')
    press('Approve as dev@example.com')
    await vi.waitFor(() => expect(pressable()).toContain('Sign in again'))
    expect(assign).toHaveBeenCalledTimes(1)
  })

  /** The browser restores the page as it was left. */
  const bringBack = () => window.dispatchEvent(Object.assign(new Event('pageshow'), { persisted: true }))

  // The switch signs out without the app, whose sign-out would do this (index.ts).
  it('forgets what the browser kept of the user on the switch to another', async () => {
    writeLicenseKeyCache('vorp.pd.abc123xyz', 'dev@example.com')
    localStorage.setItem(APPROVED_REQUESTS_KEY, JSON.stringify({ 'another-request': { at: Date.now(), user: 'dev@example.com' } }))
    await openReady()
    expect(localStorage.length).toBe(2)
    press('Sign in as another user')
    expect(assign).toHaveBeenCalledOnce()
    expect(localStorage.length).toBe(0)
  })

  it('leaves for the switch of the user, and works again when the browser brings the page back', async () => {
    await openReady()
    const asking = screen()
    press('Sign in as another user')
    expect(assign).toHaveBeenCalledWith(expect.stringContaining('/oauth2/sign_out?rd='))
    expect(pressable()).toEqual([])

    bringBack()
    expect(pressable()).toEqual(['Approve as dev@example.com', 'Sign in as another user', 'Cancel'])
    expect(screen()).toEqual(asking)
    // The mark of the switch is gone: the page does not take this for a return.
    expect(sessionStorage.length).toBe(0)
  })

  it('stays cancelled when the browser brings the page back', async () => {
    await openReady()
    press('Cancel')
    bringBack()
    expect(screen()[0]).toBe('Nothing was approved')
    expect(shown()).toEqual([])
  })

  it('remembers a lost answer over the sign-in it leaves for', async () => {
    approveKubeToken.mockRejectedValueOnce(new ConnectError('upstream connect error', Code.Unavailable)).mockRejectedValue(tooOld)
    await openReady()
    press('Approve as dev@example.com')
    await vi.waitFor(() => expect(pressable()).toContain('Approve as dev@example.com'))
    press('Approve as dev@example.com')
    await vi.waitFor(() => expect(assign).toHaveBeenCalled())

    await openReady()
    press('Cancel')
    expect(screen()[0]).toBe('The request may have been approved')
    bringBack()
    expect(screen()[0]).toBe('The request may have been approved')
  })

  it('asks again when it learns the name only on the click', async () => {
    signIn(null)
    await open()
    await vi.waitFor(() => expect(pressable()).toEqual(['Approve', 'Cancel']))
    signIn('dev@example.com')
    press('Approve')
    await vi.waitFor(() => expect(pressable()).toEqual(['Approve as dev@example.com', 'Sign in as another user', 'Cancel']))
    expect(approveKubeToken).not.toHaveBeenCalled()
  })

  it('stays usable after a refusal, and Cancel says nothing was approved', async () => {
    approveKubeToken.mockRejectedValue(new ConnectError('this kubectl token request was approved by another user', Code.PermissionDenied))
    await openReady()
    press('Approve as dev@example.com')
    await vi.waitFor(() => expect(screen()).toContain('This kubectl token request was approved by another user'))
    press('Cancel')
    expect(screen()[0]).toBe('Nothing was approved')
    expect(shown()).toEqual([])
  })

  it('says so when an administrator turned kubectl off, instead of a sign-in that would not help', async () => {
    const off = 'kubectl access is turned off for you by an administrator'
    approveKubeToken.mockRejectedValue(new ConnectError(off, Code.FailedPrecondition))
    await openReady()
    press('Approve as dev@example.com')
    await vi.waitFor(() => expect(screen()).toContain(off))
    expect(assign).not.toHaveBeenCalled()
  })

  it('does not say "nothing was approved" after a lost answer', async () => {
    approveKubeToken.mockRejectedValue(new TypeError('Failed to fetch'))
    await openReady()
    press('Approve as dev@example.com')
    await vi.waitFor(() => expect(screen()).toContain('VorPilot did not answer. Try again in a moment.'))
    press('Cancel')
    expect(screen()[0]).toBe('The request may have been approved')
    expect(shown()).toEqual(['Open VorPilot'])
  })

  it('shows the same screen when the link is opened again, whoever is signed in by then', async () => {
    await openReady()
    press('Approve as dev@example.com')
    await vi.waitFor(() => expect(screen()).toEqual(approved))

    signIn('other@example.com')
    await open()
    expect(screen()).toEqual(approved)
    expect(shown()).toEqual([])
    expect(approveKubeToken).toHaveBeenCalledTimes(1)
  })

  it('shows the same screen when the hub says the request was approved before', async () => {
    approveKubeToken.mockRejectedValue(new ConnectError('approved already', Code.AlreadyExists))
    await openReady()
    press('Approve as dev@example.com')
    await vi.waitFor(() => expect(screen()).toEqual(approved))
    expect(shown()).toEqual([])
  })

  it('cannot approve after Cancel', async () => {
    await openReady()
    press('Cancel')
    expect(screen()[0]).toBe('Nothing was approved')
    expect(shown()).toEqual([])
  })

  it('stays cancelled when the name comes after Cancel', async () => {
    let answer: (response: unknown) => void = () => {}
    vi.stubGlobal('fetch', vi.fn(() => new Promise(resolve => { answer = resolve })))
    await open()
    expect(pressable()).toEqual(['Cancel'])
    press('Cancel')
    const cancelled = screen()
    answer({ ok: true, json: async () => ({ email: 'dev@example.com' }) })
    await new Promise(resolve => setTimeout(resolve))
    expect(screen()).toEqual(cancelled)
    expect(shown()).toEqual([])
  })

  it('offers nothing while the request is on its way: Cancel could not take it back', async () => {
    let answer: (response: unknown) => void = () => {}
    approveKubeToken.mockReturnValue(new Promise(resolve => { answer = resolve }))
    await openReady()
    press('Approve as dev@example.com')
    expect(pressable()).toEqual([])
    expect(screen()).toContain('Approving…')
    await vi.waitFor(() => expect(approveKubeToken).toHaveBeenCalled())
    answer({})
    await vi.waitFor(() => expect(screen()).toEqual(approved))
  })

  it('stays usable at the token limit, and Cancel clears its link too', async () => {
    approveKubeToken.mockRejectedValue(new ConnectError('you already have the maximum number of kubectl tokens (10)', Code.ResourceExhausted))
    await openReady()
    press('Approve as dev@example.com')
    await vi.waitFor(() => expect(pressable()).toEqual(['Approve as dev@example.com', 'Sign in as another user', 'Cancel', 'Open VorPilot']))
    press('Cancel')
    expect(shown()).toEqual([])
  })

  it('has no button without a request', async () => {
    await open('/kubectl-approve.html')
    expect(screen()[0]).toBe('Nothing to approve')
    expect(shown()).toEqual([])
  })

  it('works without the name', async () => {
    signIn(null)
    await open()
    await vi.waitFor(() => expect(pressable()).toEqual(['Approve', 'Cancel']))
    press('Approve')
    await vi.waitFor(() => expect(screen()[1]).toMatch(/^Access for kubectl on my-mac was approved\./))
  })
})
