/**
 * userScopedKey.stateMatrix.test.ts — per-person browser storage in
 * every deployment and license state, through the core's real
 * useUserScopedKey over this extension's real identity and edition sources and
 * session store. Only the license store and the platform are stand-ins.
 *
 * Rows 9-17 (Scout runs sessions) key by user once GetSession answered, and
 * read or write nothing before; rows 1, 18, 19 share the browser key; row 20
 * (no payload yet) reads and writes nothing. Row 8 (Server CE) is the core
 * alone: the core's tests hold it.
 */
import { describe, test, expect, vi, beforeEach } from 'vitest'
import { reactive } from 'vue'
import { createPinia, setActivePinia } from 'pinia'
import * as platformModule from '@/composables/usePlatform'
import { useUserScopedKey } from '@/composables/useUserScopedKey'
import { useExtension } from '@/test/extension'
import { withSetup } from '@/test/withSetup'

const license = reactive({
  plan: 'none' as string,
  mode: null as string | null,
  state: 'no-license' as string,
  oidcEnabled: false,
  licensingRequired: false,
})
vi.mock('@/enterprise/stores/licenseStore', () => ({ useLicenseStore: () => license }))

import { seEdition } from '@/enterprise/edition'
import { seIdentity } from '@/enterprise/identity'
import { useSessionStore } from '@/enterprise/stores/sessionStore'

type Row = [n: number, name: string, desktop: boolean, mode: string | null, oidc: boolean, licReq: boolean, plan: string, state: string, perUser: 'user' | 'shared' | 'none']

// n   name                          desktop mode          oidc   licReq plan          state            key
const ROWS: Row[] = [
  [1,  'Desktop',                     true,  null,         false, false, 'none',       'unknown',       'shared'],
  [9,  'Server without a license',    false, 'standalone', true,  true,  'none',       'free',          'user'],
  [10, 'Server, license key',         false, 'standalone', true,  true,  'server-std', 'active',        'user'],
  [11, 'Server, key ends soon',       false, 'standalone', true,  true,  'server-std', 'expiring-soon', 'user'],
  [12, 'Server, key ended',           false, 'standalone', true,  true,  'server-std', 'expired',       'user'],
  [15, 'Server, free key',            false,'standalone', true,  true,  'server-beta','active',        'user'],
  [17, 'Server, air-gapped license',  false, 'standalone', true,  true,  'server-pro', 'active',        'user'],
  [18, 'Standalone no perimeter',     false, 'standalone', false, false, 'none',       'no-license',    'shared'],
  [19, 'Dev: SPA + embedded Scout',   false, 'embedded',   false, false, 'none',       'no-license',    'shared'],
  [20, 'Cold start (any server)',     false, null,         false, false, 'none',       'unknown',       'none'],
]

describe('Per-person storage key (useUserScopedKey) in every deployment', () => {
  useExtension({ edition: seEdition, identity: seIdentity })

  beforeEach(() => {
    setActivePinia(createPinia())
  })

  test.each(ROWS)('row %i — %s', (_n, _name, desktop, mode, oidc, licReq, plan, state, want) => {
    vi.spyOn(platformModule, 'isDesktopMode').mockReturnValue(desktop)
    Object.assign(license, { mode, oidcEnabled: oidc, licensingRequired: licReq, plan, state })
    const session = useSessionStore()
    session.setAnonymousAdmin() // the stand-in, before any answer
    const { result: key } = withSetup(() => useUserScopedKey('pins'))

    // Before GetSession answered, a per-user row neither reads nor writes.
    if (want === 'user') expect(key.value).toBeNull()

    session.user = 'alice@example.com'
    session.serverSessionKnown = true
    expect(key.value).toBe({ user: 'pins:alice@example.com', shared: 'pins', none: null }[want])
  })
})
