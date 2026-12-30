/**
 * pageHarness.ts — runs a page without the app (kubectl-approve.html,
 * kubectl-renew.html) in a test as the browser would: its real markup and
 * styles, then its main.ts. What a user can see and press is asked of the
 * computed style, not of the `hidden` attribute: a display rule of the page
 * can win over that attribute.
 */
import { vi } from 'vitest'

/** Lays the page out at url; the caller imports its main.ts afterwards. */
export function openPage(html: string, url: string): void {
  const page = new DOMParser().parseFromString(html, 'text/html')
  page.querySelectorAll('script').forEach(script => script.remove())
  document.head.innerHTML = page.head.innerHTML
  document.body.innerHTML = page.body.innerHTML
  window.history.replaceState(null, '', url)
  // Each load of the page runs its module anew.
  vi.resetModules()
}

function visible(element: Element): boolean {
  for (let at: Element | null = element; at; at = at.parentElement) {
    if (window.getComputedStyle(at).display === 'none') return false
  }
  return true
}

const controls = () => Array.from(document.querySelectorAll<HTMLElement>('button, a')).filter(visible)
const textOf = (element: Element) => element.textContent?.trim() ?? ''

/** The buttons and links on screen, disabled ones too: a last screen has none. */
export function shown(): string[] {
  return controls().map(textOf)
}

/** Those of them that would do something. */
export function pressable(): string[] {
  return controls().filter(element => !(element as HTMLButtonElement).disabled).map(textOf)
}

/** The text on screen, one line for each block that has any. */
export function screen(): string[] {
  return Array.from(document.querySelectorAll('main > *:not(#actions)'))
    .filter(visible)
    .map(textOf)
    .filter(Boolean)
}

/** Presses the button or link with this text, visible or not. */
export function press(text: string): void {
  const found = Array.from(document.querySelectorAll<HTMLElement>('button, a')).find(element => textOf(element) === text)
  if (!found) throw new Error(`no "${text}" on the page`)
  found.click()
}

/** The answer of oauth2-proxy's /oauth2/userinfo; null for none. */
export function signIn(email: string | null): void {
  vi.stubGlobal('fetch', vi.fn(async () => ({ ok: email !== null, json: async () => ({ email }) })))
}
