/**
 * signOut.test.ts — the core's sign-out with this extension installed: what the browser
 * kept of the person is gone before the page leaves.
 */
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import { signOut } from '@/lib/signOut'
import { useExtension } from '@/test/extension'
import { canOpenInVorpf, forgetAllHandoffs, rememberHandoff } from '@/enterprise/features/portforward/vorpfHandoff'
import { readLicenseKeyCache, writeLicenseKeyCache } from '@/enterprise/lib/licensing/licenseKeyCache'
import { APPROVED_REQUESTS_KEY } from '@/enterprise/lib/forgetUser'
import extension from '..'

useExtension(extension)

const left = vi.fn()
beforeEach(() => {
  localStorage.clear()
  left.mockClear()
  vi.spyOn(window.location, 'href', 'set').mockImplementation(left)
})
afterEach(() => {
  vi.restoreAllMocks()
  forgetAllHandoffs()
  localStorage.clear()
})

test('forgets the license key, the approved kubectl requests and the links for vorpf, then leaves', () => {
  writeLicenseKeyCache('vorp.pd.abc123xyz', 'root@example.com')
  localStorage.setItem(APPROVED_REQUESTS_KEY, '{"0123456789abcdef0123":{"at":1,"user":"root@example.com"}}')
  rememberHandoff({
    sessionId: 's-1', mode: 'remote', localPort: 18080, token: 'temporary.jwt.token',
    serverAddress: 'grpcs://hub.example.com:443', expiresIn: 300,
  }, 80)
  left.mockImplementation(() => {
    expect(readLicenseKeyCache()).toBeNull()
    expect(localStorage.getItem(APPROVED_REQUESTS_KEY)).toBeNull()
    expect(canOpenInVorpf('s-1')).toBe(false)
  })

  signOut()
  expect(left).toHaveBeenCalledExactlyOnceWith('/oauth2/sign_out?rd=/')
})
