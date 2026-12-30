/**
 * main.ts — entry of /kubectl-approve.html: a page without the
 * app, no Vue, no stores. It shows the request a setup script made (the
 * machine and the code to compare) and who is signed in, and approves it on
 * a click, or signs in as another user first.
 */
import { createClient } from '@connectrpc/connect'
import { createGrpcWebTransport } from '@connectrpc/connect-web'
import { KubeAccessService } from '@/enterprise/gen/scout/v1/kube_access_pb.js'
import { forgetUser } from '@/enterprise/lib/forgetUser'
import {
  approvalOf, approve, approvedText, codeOf, markRedirect, markUnclear, onSignInNeeded, parseRequest, rememberApproved, signedInAs, signInUrl,
  switchUserUrl, takeRedirect, wasUnclear,
  type ApprovalMemory, type ApproveOutcome, type ApproveRequest, type RedirectMemory,
} from './approve'

const client = createClient(KubeAccessService, createGrpcWebTransport({ baseUrl: window.location.origin, useBinaryFormat: true }))

// Web storage can throw on access (blocked site data, some private windows).
function storage(kind: 'localStorage' | 'sessionStorage'): Storage | null {
  try {
    return window[kind]
  } catch {
    return null
  }
}
const memory: ApprovalMemory | null = storage('localStorage')
const redirects: RedirectMemory | null = storage('sessionStorage')

const title = document.getElementById('title') as HTMLElement
const detail = document.getElementById('detail') as HTMLElement
const code = document.getElementById('code') as HTMLElement
const warning = document.getElementById('warning') as HTMLElement
const who = document.getElementById('who') as HTMLElement
const user = document.getElementById('user') as HTMLElement
const actions = document.getElementById('actions') as HTMLElement
const approveButton = document.getElementById('approve') as HTMLButtonElement
const switchButton = document.getElementById('switch') as HTMLButtonElement
const cancelButton = document.getElementById('cancel') as HTMLButtonElement
const hint = document.getElementById('hint') as HTMLElement
const link = document.getElementById('link') as HTMLAnchorElement

const here = () => window.location.pathname + window.location.search

/** The last screen, whatever the outcome: nothing is left to press on it. */
function finish(heading: string, text: string): void {
  title.textContent = heading
  detail.textContent = text
  for (const element of [code, warning, who, actions, hint, link]) element.hidden = true
}

function finishApproved(request: ApproveRequest, name: string | null): void {
  finish('kubectl access approved', approvedText(request.host, name))
  title.classList.add('done')
}

/** While the request is on its way Cancel waits too: it could not take it back. */
function setBusy(busy: boolean): void {
  for (const button of [approveButton, switchButton, cancelButton]) button.disabled = busy
}

function offerLink(text: string, href: string): void {
  link.textContent = text
  link.href = href
  link.hidden = false
}
const offerSettings = () => offerLink('Open VorPilot', `${window.location.origin}/#/settings`)

/** The outcomes that leave something to do on this page. */
function show(outcome: Exclude<ApproveOutcome, { kind: 'approved' | 'already' }>): void {
  setBusy(false)
  switch (outcome.kind) {
    case 'sign-in':
      detail.textContent = outcome.message
      offerLink('Sign in again', signInUrl(window.location.origin, here()))
      break
    case 'limit':
      detail.textContent = `${outcome.message}. Revoke a token you no longer use in VorPilot: Settings, kubectl access.`
      offerSettings()
      break
    case 'error':
    case 'unclear':
      detail.textContent = outcome.message
      break
  }
}

const currentUser = () => signedInAs((url, init) => fetch(url, init))

/** Names the user the approval is for; null: not known, and nobody is named. */
function showUser(name: string | null): void {
  user.textContent = name
  who.hidden = !name
  approveButton.textContent = name ? `Approve as ${name}` : 'Approve'
  switchButton.hidden = !name
}

async function offer(request: ApproveRequest): Promise<void> {
  // Read first, whatever comes next: the mark is for this load only.
  const returned = takeRedirect(redirects, request.id, Date.now())
  title.textContent = `Approve kubectl access on ${request.host}?`
  const asking = 'A kubectl setup on this machine asks for a token that acts as you, with your permissions in VorPilot.'
  detail.textContent = returned?.reason === 'fresh' ? 'You signed in again. Approve to finish the kubectl setup.' : asking
  code.textContent = codeOf(request.hash)
  // An attempt got no clear answer: from then on the token may exist.
  let unclear = wasUnclear(redirects, request.id)
  cancelButton.onclick = () => {
    if (!unclear) {
      finish('Nothing was approved', 'You can close this tab. The terminal stops waiting after ten minutes.')
      return
    }
    finish('The request may have been approved', 'An attempt failed, but it may still have made a token. If you do not want this access, look for the token in VorPilot: Settings, kubectl access, and revoke it there.')
    offerSettings()
  }

  // The buttons wait for the name, so the user sees as whom they approve;
  // without one (no answer in time, an error) the page works as before.
  let named = await currentUser()
  // Cancelled while the name was on its way: the last screen stays.
  if (actions.hidden) return
  if (named) {
    showUser(named)
    hint.hidden = !(returned?.reason === 'switch' && returned.from === named)
  }

  approveButton.onclick = async () => {
    setBusy(true)
    link.hidden = true
    hint.hidden = true
    detail.textContent = 'Approving…'
    // The hub approves as whoever is signed in by now: after a sign-in in
    // another tab, or when the name came late, that is not the user on the
    // button, so ask again. So does a name that is not known any more.
    const name = await currentUser()
    if (name !== named) {
      named = name
      showUser(name)
      detail.textContent = name
        ? `You are signed in as ${name}. Approve if kubectl should act as this user.`
        : 'VorPilot could not check who is signed in now. Approve if kubectl should act as that user.'
      setBusy(false)
      return
    }
    const outcome = await approve(client, request)
    if (outcome.kind === 'unclear') {
      unclear = true
      markUnclear(redirects, request.id)
    }
    // "Already" is this user's own approval: the hub refuses another user's.
    if (outcome.kind === 'approved' || outcome.kind === 'already') {
      rememberApproved(memory, request.id, name, Date.now())
      finishApproved(request, name)
      return
    }
    if (outcome.kind === 'sign-in'
      && onSignInNeeded(returned !== null, () => markRedirect(redirects, { id: request.id, reason: 'fresh', from: name }, Date.now())) === 'redirect') {
      detail.textContent = 'Your sign-in is too old for kubectl access. Signing you in again…'
      window.location.assign(signInUrl(window.location.origin, here()))
      return
    }
    show(outcome)
  }
  switchButton.onclick = () => {
    setBusy(true)
    // Unrecorded, the switch still works; only the same-user hint is lost.
    markRedirect(redirects, { id: request.id, reason: 'switch', from: named }, Date.now())
    forgetUser()
    window.location.assign(switchUserUrl(window.location.origin, here()))
  }
  // Back from the sign-in without signing in: the browser may restore the page
  // as it left, every button disabled. A last screen stays as it is. The mark
  // is of that sign-in, not of a return; who is signed in is asked on the click.
  window.addEventListener('pageshow', (event) => {
    if (!event.persisted || actions.hidden) return
    takeRedirect(redirects, request.id, Date.now())
    detail.textContent = asking
    setBusy(false)
  })
  setBusy(false)
}

const request = parseRequest(window.location.search)
const approval = request && approvalOf(memory, request.id, Date.now())
if (!request) {
  finish('Nothing to approve', 'This page is opened by the VorPilot kubectl setup command. Run the command again to get a new link.')
} else if (approval) {
  // The link opened again after its approval: nothing left to do here.
  finishApproved(request, approval.user)
} else {
  void offer(request)
}
