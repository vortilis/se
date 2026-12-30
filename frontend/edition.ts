/**
 * edition.ts — the deployment as the hub's diagnostics state it: this
 * extension's own view of it (useServerEdition, serverEditionFacts) and what it tells
 * the open core (seEdition, the edition source behind the core's
 * useAppEdition). The core reads capabilities only (extensions/types.ts
 * EditionFacts); the deployment's name and what follows from it are this
 * extension's.
 *
 * Decision tree:
 *   0. The Wails binary is Desktop (the core decides the same before reading
 *      seEdition).
 *   1. No payload yet (state === 'unknown') → null. Placed BEFORE mode
 *      isolation because `mode` also arrives via the payload.
 *   2. Mode isolation: a browser pointing at an embedded-mode Scout —
 *      the Scout IS the desktop product, the SPA a dev sandbox → 'desktop'.
 *   3. Standalone Scout → 'server', whatever its license or without one: the
 *      hub is the same product. Server CE
 *      is never this extension's answer: it runs the open core's own web UI,
 *      without this extension.
 *
 * Derived (where serverLicensed = deployment is 'server'):
 *   oidcManaged — serverLicensed && licensingRequired: Scout runs the
 *                 deployment's own user sessions, which the session store polls
 *                 (sessionLifecycle.ts) and NavUser, seats and kick/block show.
 *                 With a license or without one: a hub without it works too.
 */
import { computed, type ComputedRef } from 'vue'
import { isDesktopMode } from '@/composables/usePlatform'
import type { AppContext, EditionFacts } from '@/extensions/types'
import { useLicenseStore } from '@/enterprise/stores/licenseStore'

/**
 * The deployment this extension runs as. 'desktop' — the Wails binary, or a
 * browser on an embedded-mode Scout (a dev sandbox). Where it may not be
 * known yet, it is `ServerDeployment | null`.
 */
export type ServerDeployment = 'desktop' | 'server'

/** The footer's edition per deployment; Desktop has none. */
const LABELS: Record<ServerDeployment, string> = {
  'desktop': '',
  'server': 'Server',
}

type LicenseStore = ReturnType<typeof useLicenseStore>

export interface ServerEditionFacts {
  deployment: ServerDeployment | null
  serverLicensed: boolean
  oidcManaged: boolean
}

function deploymentOf(store: LicenseStore): ServerDeployment | null {
  if (isDesktopMode()) return 'desktop'
  if (store.state === 'unknown') return null
  if (store.mode === 'embedded') return 'desktop'
  return 'server'
}

function factsOf(store: LicenseStore): ServerEditionFacts {
  const deployment = deploymentOf(store)
  // Membership, NEVER `deployment !== 'desktop'`: that is true for null, and a
  // server predicate would fire on every cold start.
  const serverLicensed = deployment === 'server'
  return {
    deployment,
    serverLicensed,
    oidcManaged: serverLicensed && store.licensingRequired,
  }
}

/**
 * The facts read once, for code outside a component's setup (the core's
 * sources read it inside their computed refs): reactive through the license
 * store, no refs created.
 */
export function serverEditionFacts(): ServerEditionFacts {
  return factsOf(useLicenseStore())
}

/** What this extension's App setups get (appSetup.ts): the core's context and oidcManaged. */
export interface SeAppContext extends AppContext {
  oidcManaged: ComputedRef<boolean>
}

/** The facts as computed refs, for a component's or a store's setup. */
export function useServerEdition() {
  const store = useLicenseStore()
  const facts = computed(() => factsOf(store))
  return {
    deployment: computed(() => facts.value.deployment),    // nullable
    serverLicensed: computed(() => facts.value.serverLicensed),
    oidcManaged: computed(() => facts.value.oidcManaged),  // the session poll, the user, the seats
  }
}

/** What the core is told: known once there is a payload; port-forward everywhere. */
export function seEdition(): EditionFacts {
  const store = useLicenseStore()
  const { deployment, oidcManaged } = factsOf(store)
  return {
    known: deployment !== null,
    label: deployment === null ? '' : LABELS[deployment],
    portForward: true,
    userBlock: oidcManaged,
    oidc: store.oidcEnabled,
  }
}
