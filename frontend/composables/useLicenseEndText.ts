/**
 * useLicenseEndText — the warning about a license that ends within 14 days
 * (the hub's 'expiring-soon'), has ended and its seats stay for up to 14 more,
 * or is not in force: over, refused, out of contact, unreadable. Empty when
 * there is nothing to warn about: a hub that never had a license, anyone but
 * an administrator, licensing kept out of the UI (licenseStore.uiHidden).
 */
import { computed, type ComputedRef } from 'vue'
import { useServerEdition } from '../edition'
import { useLicenseStore } from '../stores/licenseStore'
import { useSessionStore } from '../stores/sessionStore'
import { utcDayText } from '../lib/dates'

export function useLicenseEndText(): ComputedRef<string> {
  const licenseStore = useLicenseStore()
  const sessionStore = useSessionStore()
  const { oidcManaged } = useServerEdition()

  return computed(() => {
    // serverSessionKnown: until the hub answers, isAdmin is only the stand-in.
    if (!oidcManaged.value || !sessionStore.serverSessionKnown || !sessionStore.isAdmin || licenseStore.uiHidden) return ''
    const expiry = licenseStore.payload?.expiry
    const date = expiry ? ` on ${utcDayText(expiry)}` : ''
    if (licenseStore.isExpired) {
      const days = licenseStore.graceDaysRemaining
      return `The VorPilot license ended${date}. Its seats stay for ${days} more ${days === 1 ? 'day' : 'days'}, then up to 10 people can work at a time.`
    }
    if (licenseStore.state === 'expiring-soon') return `The VorPilot license ends${date}.`
    if (licenseStore.heldNotInForce) return 'The VorPilot license is not in force: up to 10 people can work at a time.'
    return ''
  })
}
