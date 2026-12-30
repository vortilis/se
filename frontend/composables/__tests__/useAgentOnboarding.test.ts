/**
 * useAgentOnboarding.test.ts — when the UI offers agent onboarding:
 * only a cloud (gRPC-Web) admin of a VorPilot Server deployment (scout
 * runs its OIDC session subsystem) with SCOUT_AGENT_ENROLLMENT_ENABLED, and
 * only once Scout itself answered GetSession. Desktop, a non-admin, the
 * setAnonymousAdmin stub before GetSession, a deployment without
 * the session subsystem (flag off) and a standalone Scout without a
 * perimeter do not. Server CE runs the open core's UI without this
 * composable.
 * `resolving` covers the session, the server config and the payload.
 */
import { describe, it, expect, beforeEach, vi } from 'vitest'
import { setActivePinia, createPinia } from 'pinia'

const platform = vi.hoisted(() => ({ desktop: false }))
vi.mock('@/composables/usePlatform', () => ({ isDesktopMode: () => platform.desktop }))
const config = vi.hoisted(() => ({ values: {} as Record<string, string>, initialized: true }))
vi.mock('@/services/runtimeConfig', () => ({
  runtimeConfig: { get: (key: string) => config.values[key], isInitialized: () => config.initialized },
}))
const edition = vi.hoisted(() => ({ oidcManaged: true, deployment: 'server' as string | null }))
vi.mock('@/enterprise/edition', () => ({
  useServerEdition: () => ({
    oidcManaged: { get value() { return edition.oidcManaged } },
    deployment: { get value() { return edition.deployment } },
  }),
  // read by seIdentity, behind the core's useHubAdmin
  serverEditionFacts: () => ({ oidcManaged: edition.oidcManaged, deployment: edition.deployment }),
}))

import { useSessionStore } from '@/enterprise/stores/sessionStore'
import { useAgentOnboarding } from '../useAgentOnboarding'
import { seIdentity } from '@/enterprise/identity'
import { useExtension } from '@/test/extension'

// The session reaches the core's useHubAdmin through VorPilot Server's identity source.
useExtension({ identity: seIdentity })

function session(admin: boolean | null, known = true) {
  const store = useSessionStore()
  store.isAdmin = admin
  store.serverSessionKnown = known
}

describe('useAgentOnboarding', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    platform.desktop = false
    config.values = { SCOUT_AGENT_ENROLLMENT_ENABLED: 'true' }
    config.initialized = true
    edition.oidcManaged = true
    edition.deployment = 'server'
  })

  it.each([
    { name: 'cloud admin, agents enabled', desktop: false, admin: true, known: true, flag: 'true', managed: true, offered: true },
    { name: 'Desktop', desktop: true, admin: true, known: false, flag: 'true', managed: false, offered: false },
    { name: 'non-admin', desktop: false, admin: false, known: true, flag: 'true', managed: true, offered: false },
    { name: 'session not resolved', desktop: false, admin: null, known: false, flag: 'true', managed: true, offered: false },
    { name: 'stub admin before GetSession', desktop: false, admin: true, known: false, flag: 'true', managed: true, offered: false },
    { name: 'agents disabled, no session subsystem', desktop: false, admin: true, known: false, flag: 'false', managed: false, offered: false },
    { name: 'older scout without the flag', desktop: false, admin: true, known: true, flag: undefined, managed: true, offered: false },
    { name: 'standalone without a perimeter', desktop: false, admin: true, known: false, flag: 'true', managed: false, offered: false },
  ])('$name → $offered', ({ desktop, admin, known, flag, managed, offered }) => {
    platform.desktop = desktop
    config.values = flag === undefined ? {} : { SCOUT_AGENT_ENROLLMENT_ENABLED: flag }
    edition.oidcManaged = managed
    session(admin, known)
    expect(useAgentOnboarding().offered.value).toBe(offered)
  })

  // The visibility page drops only the enrollment flag.
  it.each([
    { name: 'cloud admin, agents enabled', desktop: false, admin: true, known: true, flag: 'true', managed: true, offered: true },
    { name: 'cloud admin, agents off', desktop: false, admin: true, known: true, flag: 'false', managed: true, offered: true },
    { name: 'older scout without the flag', desktop: false, admin: true, known: true, flag: undefined, managed: true, offered: true },
    { name: 'Desktop', desktop: true, admin: true, known: false, flag: 'true', managed: false, offered: false },
    { name: 'non-admin', desktop: false, admin: false, known: true, flag: 'true', managed: true, offered: false },
    { name: 'stub admin before GetSession', desktop: false, admin: true, known: false, flag: 'false', managed: true, offered: false },
    { name: 'no session subsystem', desktop: false, admin: true, known: false, flag: 'false', managed: false, offered: false },
    { name: 'standalone without a perimeter', desktop: false, admin: true, known: false, flag: 'false', managed: false, offered: false },
  ])('visibility: $name → $offered', ({ desktop, admin, known, flag, managed, offered }) => {
    platform.desktop = desktop
    config.values = flag === undefined ? {} : { SCOUT_AGENT_ENROLLMENT_ENABLED: flag }
    edition.oidcManaged = managed
    session(admin, known)
    expect(useAgentOnboarding().visibilityOffered.value).toBe(offered)
  })

  it.each([
    { name: 'everything known', admin: true, known: true, initialized: true, deployment: 'server', resolving: false },
    { name: 'session loading', admin: null, known: false, initialized: true, deployment: 'server', resolving: true },
    { name: 'stub admin before GetSession', admin: true, known: false, initialized: true, deployment: 'server', resolving: true },
    { name: 'server config loading', admin: true, known: true, initialized: false, deployment: 'server', resolving: true },
    { name: 'license payload loading', admin: true, known: true, initialized: true, deployment: null, resolving: true },
  ])('resolving: $name → $resolving', ({ admin, known, initialized, deployment, resolving }) => {
    config.initialized = initialized
    edition.deployment = deployment
    session(admin, known)
    expect(useAgentOnboarding().resolving.value).toBe(resolving)
  })

  it('a deployment without the OIDC session subsystem is not kept resolving by the session', () => {
    edition.oidcManaged = false
    edition.deployment = 'server' // licensing off
    session(true, false)
    expect(useAgentOnboarding().resolving.value).toBe(false)
  })

  it('Desktop is never resolving', () => {
    platform.desktop = true
    session(null, false)
    expect(useAgentOnboarding().resolving.value).toBe(false)
  })
})
