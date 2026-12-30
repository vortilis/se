/**
 * useAgentOnboarding.ts — whether the UI offers agent onboarding (/admin/agents,
 * "Connect a cluster"). True only for an administrator of a
 * VorPilot Server hub (useHubAdmin: scout running its OIDC session subsystem),
 * when scout reports SCOUT_AGENT_ENROLLMENT_ENABLED.
 *
 * `oidcManaged` mirrors scout's own rule (agent enrollment requires a licensed
 * standalone deployment): a perimeter-less standalone
 * makes everyone a stub admin, and offering the page there would only collect
 * PermissionDenied. `resolving` is true while the session (on an OIDC-managed
 * server: until Scout answered GetSession), the server config or the
 * diagnostics payload is still loading, so a page can wait instead of explaining
 * a refusal, and a non-admin never sees the entries flash.
 *
 * `visibilityOffered` is the same gate without the enrollment flag: the
 * cluster visibility policy (/admin/visibility) governs kubeconfig
 * clusters too, and Scout runs it on every VorPilot Server.
 * It is also the gate of the Admins area itself: every OIDC admin
 * gets it, agents or not.
 *
 * Deliberately light — no scout client, no clusters store — so menu entries
 * can read it cheaply. Scout enforces admin on every agent and visibility RPC;
 * this only decides what the UI shows.
 */
import { computed, type ComputedRef } from 'vue'
import { isDesktopMode } from '@/composables/usePlatform'
import { useHubAdmin } from '@/composables/useHubAdmin'
import { runtimeConfig } from '@/services/runtimeConfig'
import { useServerEdition } from '@/enterprise/edition'
import { useSessionStore } from '@/enterprise/stores/sessionStore'

export function useAgentOnboarding(): {
  offered: ComputedRef<boolean>
  visibilityOffered: ComputedRef<boolean>
  resolving: ComputedRef<boolean>
} {
  const sessionStore = useSessionStore()
  const { oidcManaged, deployment } = useServerEdition()
  const visibilityOffered = useHubAdmin()
  const offered = computed(() =>
    visibilityOffered.value
    && runtimeConfig.get('SCOUT_AGENT_ENROLLMENT_ENABLED') === 'true',
  )
  // deployment is null until the first payload, and oidcManaged with it.
  const resolving = computed(() =>
    !isDesktopMode()
    && (sessionStore.isAdmin === null
      || !runtimeConfig.isInitialized()
      || deployment.value === null
      || (oidcManaged.value && !sessionStore.serverSessionKnown)),
  )
  return { offered, visibilityOffered, resolving }
}
