/**
 * edition.test.ts — VorPilot Server's edition source: what it
 * tells the core from the license store — known, the footer's edition
 * ("Server"), port-forward, the user block, the perimeter.
 * The deployment decision tree is covered through useAppEdition.test.ts.
 */
import { describe, test, expect, vi, beforeEach } from 'vitest'
import { reactive } from 'vue'

const license = reactive({
  state: 'active' as string,
  plan: 'server-std',
  mode: 'standalone' as string | null,
  oidcEnabled: true,
  licensingRequired: true,
})
vi.mock('@/enterprise/stores/licenseStore', () => ({ useLicenseStore: () => license }))

import { seEdition } from '../edition'

beforeEach(() => {
  license.state = 'active'
  license.plan = 'server-std'
  license.mode = 'standalone'
  license.oidcEnabled = true
  license.licensingRequired = true
})

describe('seEdition', () => {
  test('an online license: known, "Server", port-forward, user block, Sign out', () => {
    expect(seEdition()).toEqual({ known: true, label: 'Server', portForward: true, userBlock: true, oidc: true })
  })

  test('an air-gapped license: the same product', () => {
    license.plan = 'server-pro'
    expect(seEdition().label).toBe('Server')
  })

  test('without a license nothing changes: the hub works and has users', () => {
    license.state = 'free'
    license.plan = 'none'
    expect(seEdition()).toEqual({ known: true, label: 'Server', portForward: true, userBlock: true, oidc: true })
  })

  test('no licensing at all: no user block', () => {
    license.state = 'no-license'
    license.licensingRequired = false
    expect(seEdition()).toMatchObject({ known: true, label: 'Server', portForward: true, userBlock: false })
  })

  test('cold start (no payload): not known, no label, no user block', () => {
    license.state = 'unknown'
    license.licensingRequired = false
    license.oidcEnabled = false
    expect(seEdition()).toMatchObject({ known: false, label: '', userBlock: false, oidc: false })
  })

  test('a browser on an embedded Scout reads as Desktop: known, no label, no user block', () => {
    license.mode = 'embedded'
    expect(seEdition()).toMatchObject({ known: true, label: '', portForward: true, userBlock: false })
  })
})
