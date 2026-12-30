/**
 * useAgentOnboarding.stateMatrix.test.ts — the "Cluster agents" and "Cluster
 * visibility" outputs for every deployment and license state
 * through the REAL edition (edition.ts useServerEdition) and identity sources:
 * only the license store, the platform and the server config are stand-ins. Row
 * numbers are those of useAppEdition.test.ts.
 *
 * Per row the user is an OIDC admin whose GetSession has been answered, and
 * the server reports SCOUT_AGENT_ENROLLMENT_ENABLED wherever it can be on — a
 * standalone VorPilot Server Scout with licensing on (licReq); one with it off refuses
 * that config at startup, and the open core's Scout never reads it, so the flag
 * never reaches the UI there. Row 8
 * (Server CE) is the open core's own web UI, which has no Admins
 * area at all.
 */
import { describe, test, expect, vi, beforeEach } from 'vitest'
import { reactive } from 'vue'
import { setActivePinia, createPinia } from 'pinia'
import * as platformModule from '@/composables/usePlatform'

const license = reactive({
  plan: 'none' as string,
  mode: null as string | null,
  state: 'no-license' as string,
  oidcEnabled: false,
  licensingRequired: false,
})
vi.mock('@/enterprise/stores/licenseStore', () => ({ useLicenseStore: () => license }))
const config = vi.hoisted(() => ({ values: {} as Record<string, string> }))
vi.mock('@/services/runtimeConfig', () => ({
  runtimeConfig: { get: (key: string) => config.values[key], isInitialized: () => true },
}))

import { useSessionStore } from '@/enterprise/stores/sessionStore'
import { useAgentOnboarding } from '../useAgentOnboarding'
import { useExtension } from '@/test/extension'
import { seIdentity } from '@/enterprise/identity'

type Row = [n: number, name: string, desktop: boolean, mode: string | null, licReq: boolean, plan: string, state: string, offered: boolean, resolving: boolean]

// n   name                          desktop mode          licReq plan          state            offered resolving
const ROWS: Row[] = [
  [1,  'Desktop',                     true,  null,         false, 'none',       'unknown',       false, false],
  [9,  'Server without a license',    false, 'standalone', true,  'none',       'free',          true,  false],
  [10, 'Server, license key',         false, 'standalone', true,  'server-std', 'active',        true,  false],
  [11, 'Server, key ends soon',       false, 'standalone', true,  'server-std', 'expiring-soon', true,  false],
  [12, 'Server, key ended',           false, 'standalone', true,  'server-std', 'expired',       true,  false],
  [15, 'Server, free key',            false,'standalone', true,  'server-beta','active',        true,  false],
  [17, 'Server, air-gapped license',  false, 'standalone', true,  'server-pro', 'active',        true,  false],
  [18, 'Standalone no perimeter',     false, 'standalone', false, 'none',       'no-license',    false, false],
  [19, 'Dev: SPA + embedded Scout',   false, 'embedded',   false, 'none',       'no-license',    false, false],
  [20, 'Cold start (any server)',     false, null,         false, 'none',       'unknown',       false, true],
]

describe('Cluster agents in every deployment', () => {
  // The onboarding reads the license facts through useServerEdition; the session
  // reaches the core's useHubAdmin through VorPilot Server's identity source.
  useExtension({ identity: seIdentity })

  beforeEach(() => {
    setActivePinia(createPinia())
  })

  test.each(ROWS)('row %i — %s', (_n, _name, desktop, mode, licReq, plan, state, offered, resolving) => {
    vi.spyOn(platformModule, 'isDesktopMode').mockReturnValue(desktop)
    const licensedStandalone = !desktop && mode === 'standalone' && licReq
    Object.assign(license, { plan, mode, state, licensingRequired: licReq, oidcEnabled: licensedStandalone })
    config.values = licensedStandalone ? { SCOUT_AGENT_ENROLLMENT_ENABLED: 'true' } : {}
    const session = useSessionStore()
    session.isAdmin = true
    session.serverSessionKnown = licensedStandalone

    const onboarding = useAgentOnboarding()
    expect(onboarding.offered.value).toBe(offered)
    expect(onboarding.resolving.value).toBe(resolving)
  })

  // Cluster visibility follows the same rows with agents off — the
  // policy governs kubeconfig clusters too — while Cluster agents does not.
  test.each(ROWS)('row %i — %s, agents off: Cluster visibility', (_n, _name, desktop, mode, licReq, plan, state, offered) => {
    vi.spyOn(platformModule, 'isDesktopMode').mockReturnValue(desktop)
    const licensedStandalone = !desktop && mode === 'standalone' && licReq
    Object.assign(license, { plan, mode, state, licensingRequired: licReq, oidcEnabled: licensedStandalone })
    config.values = {}
    const session = useSessionStore()
    session.isAdmin = true
    session.serverSessionKnown = licensedStandalone

    const onboarding = useAgentOnboarding()
    expect(onboarding.visibilityOffered.value).toBe(offered)
    expect(onboarding.offered.value).toBe(false)
  })

  test('rows 9–17 before GetSession answers: not offered yet, resolving', () => {
    vi.spyOn(platformModule, 'isDesktopMode').mockReturnValue(false)
    Object.assign(license, { plan: 'server-std', mode: 'standalone', state: 'active', licensingRequired: true, oidcEnabled: true })
    config.values = { SCOUT_AGENT_ENROLLMENT_ENABLED: 'true' }
    useSessionStore().setAnonymousAdmin()
    const onboarding = useAgentOnboarding()
    expect(onboarding.offered.value).toBe(false)
    expect(onboarding.resolving.value).toBe(true)
  })
})
