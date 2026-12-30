/**
 * forgetUser.ts — what this browser keeps of the person signed in and must not outlive
 * their session: localStorage belongs to the browser profile, so whoever signs in next
 * could read it.
 *
 * Every way out of a session calls it: the app's sign-out (index.ts beforeSignOut) and
 * "Sign in as another user" on the kubectl pages, which are not part of the app. Free of
 * Vue and Pinia for their sake.
 */
import { clearLicenseKeyCache } from '@/enterprise/lib/licensing/licenseKeyCache'

/** Where /kubectl-approve.html remembers the requests approved here, and by whom. */
export const APPROVED_REQUESTS_KEY = 'vorpilot.kubectl-approved'

export function forgetUser(): void {
  clearLicenseKeyCache()
  try {
    localStorage.removeItem(APPROVED_REQUESTS_KEY)
  } catch {
    // No storage: nothing was kept in it.
  }
}
