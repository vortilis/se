/**
 * sessionLifecycle.ts — the session poll's part of the app's life. Runs in
 * App.vue's setup through the extension's appSetup, so its watcher and hooks
 * live and die with the app.
 *
 * - oidcManaged (edition.ts, the FE mirror of Scout running its own sessions:
 *   serverLicensed && licensingRequired) starts the poll; otherwise the user is
 *   the anonymous administrator (setAnonymousAdmin). Deliberately NOT hasLogout:
 *   a perimeter without sessions would poll into nothing. A license plays no
 *   part: a hub without one has users and seats too.
 * - The anonymous default is set in onMounted, which runs before App's own
 *   and before anything awaits: set after an await, it could overwrite a real
 *   session GetSession answered meanwhile.
 * - Unmount stops the poll and clears the session.
 */
import { onMounted, onUnmounted, watch } from 'vue'
import type { SeAppContext } from './edition'
import { useSessionStore } from '@/enterprise/stores/sessionStore'

export function sessionAppSetup({ scoutClient, oidcManaged }: SeAppContext): void {
  const sessionStore = useSessionStore()

  watch(oidcManaged, (managed) => {
    if (managed) {
      sessionStore.startPeriodicSession(scoutClient)
    } else {
      sessionStore.stopPeriodicSession()
      sessionStore.setAnonymousAdmin()
    }
  })

  onMounted(() => sessionStore.setAnonymousAdmin())
  onUnmounted(() => sessionStore.$reset())
}
