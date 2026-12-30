/**
 * licenseLifecycle.ts — the license's part of the app's life. Runs in App.vue's setup through the extension's
 * appSetup, so its hooks live and die with the app: the periodic license check
 * starts with the app and stops with it.
 *
 * A license coming or going changes only the number of seats: the hub works
 * either way. The session poll reads that number every minute
 * (sessionLifecycle.ts), the license check runs every five, so a changed limit
 * asks for the license at once: the License page and the banner must not call a
 * license active beside the free seats.
 */
import { onMounted, onUnmounted, watch } from 'vue'
import type { SeAppContext } from './edition'
import { useLicenseStore } from '@/enterprise/stores/licenseStore'
import { useSeatStore } from '@/enterprise/stores/seatStore'
import { useSessionStore } from '@/enterprise/stores/sessionStore'

export function licenseAppSetup({ scoutClient }: SeAppContext): void {
  const licenseStore = useLicenseStore()
  const seatStore = useSeatStore()
  const sessionStore = useSessionStore()

  watch(() => sessionStore.maxSeats, (_now, before) => {
    if (before > 0) void licenseStore.check() // 0 is before the first answer
  })
  // Only an administrator is told which license the hub holds: whoever becomes
  // one asks again.
  watch(() => sessionStore.isAdmin, (now, before) => {
    if (now && before === false) void licenseStore.check()
  })
  // The browser may have another user than the one who typed the license key kept
  // in it. Until the hub names the user, isAdmin is a stand-in.
  watch(() => [sessionStore.serverSessionKnown, sessionStore.user, sessionStore.isAdmin] as const, ([known, user, isAdmin]) => {
    if (known) licenseStore.keepStoredLicenseKeyOf(isAdmin ? user : '')
  }, { immediate: true })

  // Fire-and-forget, non-blocking. Passes the adapter so the store can call
  // syncDiagnostics without inject().
  onMounted(() => licenseStore.startPeriodicCheck(scoutClient))
  onUnmounted(() => {
    licenseStore.stopPeriodicCheck()
    seatStore.$reset()
  })
}
