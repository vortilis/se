/**
 * useAppEdition.test.ts - the deployment model with VorPilot Server installed
 *
 * Covers both halves: VorPilot Server's own view (edition.ts useServerEdition — deployment
 * (nullable), serverLicensed, oidcManaged) and what the core
 * makes of VorPilot Server's edition source (useAppEdition — known, hasLogout,
 * portForwardAvailable, showsUser, editionLabel) — plus mode isolation and
 * reactivity. Desktop is free and
 * polls no license, so its store stays at 'unknown'.
 *
 * Mock strategy: vi.mock('@/enterprise/stores/licenseStore') with a reactive() object that
 * exposes the STORE GETTERS the composable actually reads (oidcEnabled,
 * licensingRequired), not the raw payload fields. Default state is 'no-license'
 * (a resolved payload): 'unknown' yields deployment=null on cloud, so it must be
 * set explicitly only where cold-start is under test.
 *
 * The license facts reach useAppEdition through VorPilot Server's edition
 * source (edition.ts), installed here; the core alone (no
 * extension) is covered by useAppEdition.core.test.ts. Server CE is the core's
 * own web UI, so it is covered there too.
 */
import { describe, test, expect, vi, beforeEach } from 'vitest'
import { mount } from '@vue/test-utils'
import { defineComponent, reactive, nextTick } from 'vue'
import { useAppEdition } from '@/composables/useAppEdition'
import * as platformModule from '@/composables/usePlatform'
import { useExtension } from '@/test/extension'
import { seEdition, useServerEdition, type ServerDeployment } from '@/enterprise/edition'

const mockLicenseState = reactive({
  plan: 'none' as string,
  mode: null as string | null,
  state: 'no-license' as string,     // resolved payload by default ('unknown' = cold start)
  oidcEnabled: false,                 // licenseStore getter (payload.oidc ?? false)
  licensingRequired: false,           // licenseStore getter (drives oidcManaged)
})

vi.mock('@/enterprise/stores/licenseStore', () => ({
  useLicenseStore: () => mockLicenseState,
}))

// Helper: mount both composables in Vue setup context (their names do not overlap)
function mountComposable() {
  let result: (ReturnType<typeof useAppEdition> & ReturnType<typeof useServerEdition>) | undefined
  mount(defineComponent({
    setup() {
      result = { ...useAppEdition(), ...useServerEdition() }
      return {}
    },
    template: '<div />',
  }))
  return result!
}

describe('useAppEdition', () => {
  useExtension({ edition: seEdition })

  beforeEach(() => {
    // Default: cloud platform, resolved no-license payload
    vi.spyOn(platformModule, 'isDesktopMode').mockReturnValue(false)
    mockLicenseState.plan = 'none'
    mockLicenseState.mode = null
    mockLicenseState.state = 'no-license'
    mockLicenseState.oidcEnabled = false
    mockLicenseState.licensingRequired = false
  })

  // ──────────────────────────────────────────
  // plan → server deployment
  // ──────────────────────────────────────────
  describe('plans', () => {
    test('plan=server-beta is the same deployment', () => {
      mockLicenseState.plan = 'server-beta'
      const { deployment } = mountComposable()
      expect(deployment.value).toBe('server')
    })

    test('plan=server-beta + standalone server activates server capabilities', () => {
      // The free key gives the same server UI as any active license.
      mockLicenseState.plan = 'server-beta'
      mockLicenseState.state = 'active'
      mockLicenseState.mode = 'standalone'
      mockLicenseState.licensingRequired = true
      mockLicenseState.oidcEnabled = true
      const { deployment, oidcManaged } = mountComposable()
      expect(deployment.value).toBe('server')
      expect(oidcManaged.value).toBe(true)
    })
  })

  // ──────────────────────────────────────────
  // mode isolation
  // ──────────────────────────────────────────
  describe('mode isolation', () => {
    test('web + embedded Scout reads as Desktop, whatever the plan', () => {
      mockLicenseState.plan = 'server-std'
      mockLicenseState.mode = 'embedded'
      mockLicenseState.licensingRequired = true
      const { deployment, serverLicensed } = mountComposable()
      expect(deployment.value).toBe('desktop')
      expect(serverLicensed.value).toBe(false)
    })

    // Scout reports `mode` even with no license manager, so the dev
    // sandbox (SPA in a browser + embedded Scout) is not mistaken for a server.
    test('web + embedded Scout with no license manager → Desktop', () => {
      mockLicenseState.mode = 'embedded'
      mockLicenseState.licensingRequired = false
      mockLicenseState.state = 'no-license'
      const { deployment, portForwardAvailable } = mountComposable()
      expect(deployment.value).toBe('desktop')
      expect(portForwardAvailable.value).toBe(true)
    })
  })

  // ──────────────────────────────────────────
  // capabilities: hasLogout / serverLicensed / oidcManaged
  // ──────────────────────────────────────────
  describe('capabilities', () => {
    test('desktop: no server capabilities, port-forward offered', () => {
      vi.spyOn(platformModule, 'isDesktopMode').mockReturnValue(true)
      mockLicenseState.state = 'unknown' // Desktop polls no license
      const { serverLicensed, showsUser, hasLogout, oidcManaged, portForwardAvailable } = mountComposable()
      expect(serverLicensed.value).toBe(false)
      expect(showsUser.value).toBe(false)
      expect(hasLogout.value).toBe(false)
      expect(oidcManaged.value).toBe(false)
      expect(portForwardAvailable.value).toBe(true)
    })

    // Row 18: standalone with oidc.enabled=false. serverLicensed
    // is true, but there is NO perimeter and NO session subsystem — the two guards
    // that keep a dead button / idle poll away.
    test('standalone without perimeter: hasLogout=false AND oidcManaged=false', () => {
      mockLicenseState.mode = 'standalone'
      mockLicenseState.oidcEnabled = false
      mockLicenseState.licensingRequired = false
      mockLicenseState.plan = 'none'
      mockLicenseState.state = 'no-license'
      const { deployment, serverLicensed, hasLogout, oidcManaged } = mountComposable()
      expect(deployment.value).toBe('server')
      expect(serverLicensed.value).toBe(true)
      expect(hasLogout.value).toBe(false)    // no perimeter → no dead Sign out
      expect(oidcManaged.value).toBe(false)  // no session subsystem → no idle poll
    })

    // A hub without a license works and has users.
    test('no license: sessions polled, the user shown', () => {
      mockLicenseState.licensingRequired = true
      mockLicenseState.oidcEnabled = true
      mockLicenseState.plan = 'none'
      mockLicenseState.state = 'free'
      const { oidcManaged, showsUser } = mountComposable()
      expect(oidcManaged.value).toBe(true)
      expect(showsUser.value).toBe(true)
    })
  })

  // ──────────────────────────────────────────
  // deployment: nullable + transitions
  // ──────────────────────────────────────────
  describe('deployment nullable + transitions', () => {
    test('cold start (state=unknown), cloud → deployment=null, no server signals, no PF', () => {
      mockLicenseState.state = 'unknown'
      const { deployment, serverLicensed, hasLogout, oidcManaged, portForwardAvailable } = mountComposable()
      expect(deployment.value).toBeNull()
      expect(serverLicensed.value).toBe(false)
      expect(hasLogout.value).toBe(false)
      expect(oidcManaged.value).toBe(false)
      expect(portForwardAvailable.value).toBe(false) // no flash of PF entry points on a cold start
    })

    test('cold start (state=unknown), desktop → deployment=desktop (Branch 1 needs no payload)', () => {
      vi.spyOn(platformModule, 'isDesktopMode').mockReturnValue(true)
      mockLicenseState.state = 'unknown'
      const { deployment } = mountComposable()
      expect(deployment.value).toBe('desktop')
    })

    test('unknown → first payload: exactly one transition null → server', async () => {
      mockLicenseState.state = 'unknown'
      const { deployment, portForwardAvailable } = mountComposable()
      expect(deployment.value).toBeNull()
      expect(portForwardAvailable.value).toBe(false)

      mockLicenseState.state = 'free'
      mockLicenseState.mode = 'standalone'
      mockLicenseState.licensingRequired = true
      mockLicenseState.oidcEnabled = true
      await nextTick()
      expect(deployment.value).toBe('server')
    })

    test('another kind of license does not change the deployment', async () => {
      mockLicenseState.mode = 'standalone'
      mockLicenseState.licensingRequired = true
      mockLicenseState.plan = 'server-std'
      const { deployment } = mountComposable()
      expect(deployment.value).toBe('server')

      mockLicenseState.plan = 'server-pro'
      await nextTick()
      expect(deployment.value).toBe('server')
    })

    test('null mode + a server plan → server (null mode = standalone fallback)', () => {
      mockLicenseState.mode = null
      mockLicenseState.licensingRequired = true
      mockLicenseState.plan = 'server-std'
      const { deployment } = mountComposable()
      expect(deployment.value).toBe('server')
    })

    test('unknown plan on a licensed standalone → server (forward-safe default)', () => {
      mockLicenseState.mode = 'standalone'
      mockLicenseState.licensingRequired = true
      mockLicenseState.plan = 'server-enterprise'
      const { deployment } = mountComposable()
      expect(deployment.value).toBe('server')
    })

    test('oidcManaged flips reactively with licensingRequired', async () => {
      mockLicenseState.mode = 'standalone'
      mockLicenseState.oidcEnabled = true
      const { oidcManaged } = mountComposable()
      expect(oidcManaged.value).toBe(false)          // no licensing: no session subsystem

      mockLicenseState.licensingRequired = true
      mockLicenseState.plan = 'server-std'
      await nextTick()
      expect(oidcManaged.value).toBe(true)           // licensed

      mockLicenseState.licensingRequired = false
      await nextTick()
      expect(oidcManaged.value).toBe(false)
    })
  })

  // ──────────────────────────────────────────
  // Every deployment and license state, numbered; the *.stateMatrix tests use
  // the same numbers. A number without a row is not in use.
  // What the frontend does not compute (seats, impersonation, blocking
  // overlays) is guarded in Scout and in other composables, not here.
  // ──────────────────────────────────────────
  type Row = {
    n: number; name: string
    platform: 'desktop' | 'cloud'
    mode: 'embedded' | 'standalone' | null
    oidc: boolean; licReq: boolean; plan: string; state: string
    want: {
      deployment: ServerDeployment | null
      serverLicensed: boolean
      hasLogout: boolean
      oidcManaged: boolean
      portForward: boolean
    }
  }

  const M = (
    n: number, name: string,
    platform: 'desktop' | 'cloud', mode: 'embedded' | 'standalone' | null,
    oidc: boolean, licReq: boolean, plan: string, state: string,
    deployment: ServerDeployment | null,
    serverLicensed: boolean, hasLogout: boolean, oidcManaged: boolean,
    portForward: boolean,
  ): Row => ({
    n, name, platform, mode, oidc, licReq, plan, state,
    want: { deployment, serverLicensed, hasLogout, oidcManaged, portForward },
  })

  // Desktop polls no license, so its store stays 'unknown'.
  // Row 8 (Server CE) is the open core's own web UI, without this
  // extension: useAppEdition.core.test.ts holds it.
  const STATE_MATRIX: Row[] = [
    //  n  name                          platform    mode          oidc   licReq plan          state           deployment          sLic   logo   oidcMgd pf
    M(1,  'Desktop',                     'desktop',  null,         false, false, 'none',       'unknown',      'desktop',          false, false, false,  true),
    M(9,  'Server free',             'cloud',    'standalone', true,  true,  'none',       'free',         'server',  true,  true,  true,   true),
    M(10, 'Server licensed',         'cloud',    'standalone', true,  true,  'server-std', 'active',       'server',  true,  true,  true,   true),
    M(11, 'Server expiring',         'cloud',    'standalone', true,  true,  'server-std', 'expiring-soon','server',  true,  true,  true,   true),
    M(12, 'Server expired grace',    'cloud',    'standalone', true,  true,  'server-std', 'expired',      'server',  true,  true,  true,   true),
    M(15, 'Free key (server-beta)',      'cloud',    'standalone', true,  true,  'server-beta','active',       'server',  true,  true,  true,   true),
    M(17, 'Server, air-gapped license',  'cloud',    'standalone', true,  true,  'server-pro', 'active',       'server',  true,  true,  true,   true),
    M(18, 'Standalone no perimeter',     'cloud',    'standalone', false, false, 'none',       'no-license',   'server',  true,  false, false,  true),
    M(19, 'Dev: SPA + embedded Scout',   'cloud',    'embedded',   false, false, 'none',       'no-license',   'desktop',          false, false, false,  true),
    M(20, 'Cold start (any server)',     'cloud',    null,         false, false, 'none',       'unknown',      null,               false, false, false,  false),
  ]

  // The footer's edition per deployment ("VorPilot Server · v…").
  const FOOTER_EDITION: Record<ServerDeployment, string> = {
    'desktop': '',
    'server': 'Server',
  }

  test.each(STATE_MATRIX)('row $n — $name', (row) => {
    vi.spyOn(platformModule, 'isDesktopMode').mockReturnValue(row.platform === 'desktop')
    mockLicenseState.plan = row.plan
    mockLicenseState.mode = row.mode
    mockLicenseState.state = row.state
    mockLicenseState.oidcEnabled = row.oidc
    mockLicenseState.licensingRequired = row.licReq

    const ed = mountComposable()
    expect(ed.deployment.value).toBe(row.want.deployment)
    expect(ed.serverLicensed.value).toBe(row.want.serverLicensed)
    expect(ed.hasLogout.value).toBe(row.want.hasLogout)
    expect(ed.oidcManaged.value).toBe(row.want.oidcManaged)
    expect(ed.portForwardAvailable.value).toBe(row.want.portForward)
    // What the core shows follows from the same row: the user block where Scout
    // runs sessions, the edition label of the deployment, nothing before known.
    expect(ed.showsUser.value).toBe(row.want.oidcManaged)
    expect(ed.known.value).toBe(row.want.deployment !== null)
    expect(ed.editionLabel.value).toBe(row.want.deployment === null ? '' : FOOTER_EDITION[row.want.deployment])
  })
})
