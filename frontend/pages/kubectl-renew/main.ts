/**
 * main.ts — entry of /kubectl-renew.html: a page without the app,
 * no Vue, no stores. It renews the kubectl lease once on load (and again on
 * Retry), and shows the outcome, who is signed in, and a way to sign in as
 * another user. kubectl points users here when their lease has ended; the
 * browser may hold another user's session than kubectl works as.
 */
import { createClient } from '@connectrpc/connect'
import { createGrpcWebTransport } from '@connectrpc/connect-web'
import { KubeAccessService } from '@/enterprise/gen/scout/v1/kube_access_pb.js'
import { forgetUser } from '@/enterprise/lib/forgetUser'
import { markRedirect, signedInAs, switchUserUrl, takeRedirect, type RedirectMemory } from '../kubectl-approve/approve'
import { describe, renewLease, signInUrl, type RenewOutcome } from './renew'

const client = createClient(KubeAccessService, createGrpcWebTransport({ baseUrl: window.location.origin, useBinaryFormat: true }))

const status = document.getElementById('status') as HTMLElement
const detail = document.getElementById('detail') as HTMLElement
const who = document.getElementById('who') as HTMLElement
const user = document.getElementById('user') as HTMLElement
const hint = document.getElementById('hint') as HTMLElement
const action = document.getElementById('action') as HTMLAnchorElement
const switchButton = document.getElementById('switch') as HTMLButtonElement

/** This page's own mark among those of the approval page, which are request ids. */
const redirectId = 'kubectl-renew'

// Web storage can throw on access (blocked site data, some private windows).
function sessionMemory(): RedirectMemory | null {
  try {
    return window.sessionStorage
  } catch {
    return null
  }
}
const redirects = sessionMemory()
const returned = takeRedirect(redirects, redirectId, Date.now())

function offer(text: string, href: string): void {
  action.textContent = text
  action.href = href
  action.onclick = null
  action.hidden = false
}

function show(outcome: RenewOutcome, name: string | null): void {
  const words = describe(outcome, name)
  status.textContent = words.status
  detail.textContent = words.detail
  // Renewed, the page is done: the switch steps back to a small link for the
  // rare terminal whose kubectl works as somebody else.
  const renewed = outcome.kind === 'renewed'
  status.classList.toggle('done', renewed)
  switchButton.classList.toggle('quiet', renewed)
  switchButton.textContent = renewed ? 'kubectl works as another user?' : 'Sign in as another user'
  switch (outcome.kind) {
    case 'renewed':
      break
    case 'no-tokens':
      offer('Open VorPilot', `${window.location.origin}/#/settings`)
      break
    case 'sign-in':
      offer('Sign in', signInUrl(window.location.origin))
      break
    case 'error':
      offer('Try again', '#')
      action.onclick = (event) => {
        event.preventDefault()
        void run()
      }
      break
  }
  if (!name) return
  user.textContent = name
  who.hidden = false
  switchButton.hidden = false
  hint.hidden = !(returned?.reason === 'switch' && returned.from === name)
  switchButton.onclick = () => {
    switchButton.disabled = true
    // Unrecorded, the switch still works; only the same-user hint is lost.
    markRedirect(redirects, { id: redirectId, reason: 'switch', from: name }, Date.now())
    forgetUser()
    window.location.assign(switchUserUrl(window.location.origin, window.location.pathname))
  }
}

async function run(): Promise<void> {
  status.textContent = 'Renewing kubectl access…'
  detail.textContent = ''
  for (const element of [action, who, hint, switchButton]) element.hidden = true
  const [outcome, name] = await Promise.all([renewLease(client), signedInAs((url, init) => fetch(url, init))])
  show(outcome, name)
}

// Back from the user switch without signing in: the browser may restore the
// page as it left, the switch disabled. The mark is of that switch, not of a return.
window.addEventListener('pageshow', (event) => {
  if (!event.persisted) return
  takeRedirect(redirects, redirectId, Date.now())
  switchButton.disabled = false
})

void run()
