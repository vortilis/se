/**
 * kubectlAccessSection.test.ts — the "kubectl access" section of Settings:
 * hidden off Server and on a hub without kubectl access, the
 * download (a token issued, the file handed over, the token not kept in the
 * page), the refresh file without users, the two-click revoke and the lease
 * line with the renewal link; every command copies as shown; the token
 * limit points at the token list.
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { mount, flushPromises } from '@vue/test-utils'
import { setActivePinia, createPinia } from 'pinia'
import { ConnectError, Code } from '@connectrpc/connect'
import type { KubeconfigClusters, MyKubeTokens } from '@/enterprise/services/adapters/types-kube-access'

const api = {
  listKubeconfigClusters: vi.fn(),
  listMyTokens: vi.fn(),
  issueToken: vi.fn(),
  revokeMyToken: vi.fn(),
}
vi.mock('@/services/scoutClient', () => ({ isWailsMode: false, useScoutClient: () => ({ kubeAccess: api }) }))
const platform = vi.hoisted(() => ({ desktop: false }))
vi.mock('@/composables/usePlatform', () => ({ isDesktopMode: () => platform.desktop }))
const clipboard = vi.hoisted(() => ({ copy: vi.fn<(text: string) => Promise<boolean>>() }))
vi.mock('@/utils/clipboard', () => ({ copyToClipboard: clipboard.copy }))
const edition = vi.hoisted(() => ({ oidcManaged: true }))
vi.mock('@/enterprise/edition', () => ({
  useServerEdition: () => ({ oidcManaged: { get value() { return edition.oidcManaged } } }),
}))

import { useSessionStore } from '@/enterprise/stores/sessionStore'
import KubectlAccessSection from '../KubectlAccessSection.vue'
import { tokenLabel } from '../useKubectlAccess'

describe('tokenLabel', () => {
  it('names the browser, the system and the day', () => {
    const day = new Date(2026, 10, 9)
    const chromeMac = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0 Safari/537.36'
    expect(tokenLabel(chromeMac, day)).toBe('Chrome on macOS · Nov 9, 2026')
    expect(tokenLabel('Mozilla/5.0 (Windows NT 10.0) Gecko/20100101 Firefox/140.0', day)).toBe('Firefox on Windows · Nov 9, 2026')
    expect(tokenLabel('Mozilla/5.0 (X11; Linux x86_64) Chrome/142.0 Safari/537.36 Edg/142.0', day)).toBe('Edge on Linux · Nov 9, 2026')
    expect(tokenLabel('curl/8', day)).toBe('Browser · Nov 9, 2026')
  })
})

const slot = { template: '<div><slot /></div>' }
const stubs = { Collapsible: slot, CollapsibleTrigger: slot, CollapsibleContent: slot }

const view: KubeconfigClusters = {
  clusters: [{ clusterId: 'rc-1', cid: 'cmMtMQ', displayName: 'spoke', provider: 'CLUSTER_PROVIDER_REMOTE' }],
  unsupported: [{ clusterId: 'eks', displayName: 'eks', reason: 'the cluster signs in with an exec plugin' }],
  caBundle: '',
  contextPrefix: 'vp-',
}
const tokens: MyKubeTokens = {
  tokens: [{ id: 't1', user: 'u', label: 'laptop', createdAt: 1, expiresAt: 0, lastUsedAt: 0, lastUsedIp: '', lastUsedUserAgent: '', leaseExpiresAt: 0, groupsFromObject: false, kubectlDisabled: false }],
  leaseExpiresAt: 0,
}

let saved: { name: string; text: string }[] = []

beforeEach(() => {
  setActivePinia(createPinia())
  vi.clearAllMocks()
  platform.desktop = false
  edition.oidcManaged = true
  useSessionStore().serverSessionKnown = true
  api.listKubeconfigClusters.mockResolvedValue(view)
  api.listMyTokens.mockResolvedValue(tokens)
  clipboard.copy.mockResolvedValue(true)
  saved = []
  // The download goes through an anchor click on a blob URL.
  vi.spyOn(URL, 'createObjectURL').mockImplementation(() => 'blob:x')
  vi.spyOn(URL, 'revokeObjectURL').mockImplementation(() => {})
  vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
    saved.push({ name: this.download, text: '' })
  })
  const blobs: Blob[] = []
  const RealBlob = globalThis.Blob
  vi.stubGlobal('Blob', class extends RealBlob {
    constructor(parts: BlobPart[], options?: BlobPropertyBag) {
      super(parts, options)
      blobs.push(this)
      void this.text().then((text) => { if (saved.length) saved[saved.length - 1].text = text })
    }
  })
})

afterEach(() => {
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
})

async function mountSection() {
  const wrapper = mount(KubectlAccessSection, { global: { stubs } })
  await flushPromises()
  return wrapper
}

function button(wrapper: Awaited<ReturnType<typeof mountSection>>, testId: string) {
  return wrapper.get(`[data-testid="${testId}"]`)
}

describe('KubectlAccessSection', () => {
  it('is not offered on Desktop or off Server', async () => {
    platform.desktop = true
    expect((await mountSection()).find('[data-testid="kubectl-access-section"]').exists()).toBe(false)
    platform.desktop = false
    edition.oidcManaged = false
    expect((await mountSection()).find('[data-testid="kubectl-access-section"]').exists()).toBe(false)
    expect(api.listKubeconfigClusters).not.toHaveBeenCalled()
  })

  it('hides itself on a hub without kubectl access', async () => {
    api.listKubeconfigClusters.mockRejectedValue(new ConnectError('kubectl access is not enabled', Code.FailedPrecondition))
    expect((await mountSection()).find('[data-testid="kubectl-access-section"]').exists()).toBe(false)
  })

  it('says so alone when an administrator turned kubectl off, also while the section is open', async () => {
    const off = new ConnectError('kubectl access is turned off for you by an administrator', Code.FailedPrecondition)
    const wrapper = await mountSection()
    expect(wrapper.find('[data-testid="kubectl-download"]').exists()).toBe(true)

    api.issueToken.mockRejectedValue(off)
    api.listKubeconfigClusters.mockRejectedValue(off)
    await button(wrapper, 'kubectl-download').trigger('click')
    await flushPromises()
    for (const shown of [wrapper, await mountSection()]) {
      expect(shown.get('[data-testid="kubectl-access-error"]').text()).toBe('kubectl access is turned off for you by an administrator')
      expect(shown.find('[data-testid="kubectl-setup"]').exists()).toBe(false)
      expect(shown.find('button').exists()).toBe(false)
      expect(shown.text()).not.toContain('Sign in again')
    }
  })

  it('shows other errors instead of hiding', async () => {
    api.listKubeconfigClusters.mockRejectedValue(new ConnectError('the cluster catalog is not ready', Code.Unavailable))
    expect((await mountSection()).get('[data-testid="kubectl-access-error"]').text()).toContain('The cluster catalog is not ready')
  })

  it('offers the one-command setup for this hub', async () => {
    const setup = (await mountSection()).get('[data-testid="kubectl-setup"]').text()
    expect(setup).toContain(`curl -fsSL ${window.location.origin}/kube/-/setup.sh | sh`)
    expect(setup).toContain(`irm ${window.location.origin}/kube/-/setup.ps1 | iex`)
  })

  it('offers the setup\'s other modes: only download, and remove', async () => {
    // The collapsibles are stubbed open (stubs above).
    const options = (await mountSection()).get('[data-testid="kubectl-setup"]').text()
    const sh = `curl -fsSL ${window.location.origin}/kube/-/setup.sh | sh -s -- `
    const ps = `irm ${window.location.origin}/kube/-/setup.ps1 | iex`
    expect(options).toContain(`${sh}--download-only`)
    expect(options).toContain(`${sh}--remove`)
    expect(options).toContain(`$env:VORPILOT_SETUP='download'; ${ps}`)
    expect(options).toContain(`$env:VORPILOT_SETUP='remove'; ${ps}`)
  })

  it('copies each command exactly as shown, and says so when the clipboard is refused', async () => {
    const wrapper = await mountSection()
    const blocks = wrapper.findAll('[data-testid="kubectl-command"]')
    for (const block of blocks) {
      await block.get('[data-testid="kubectl-command-copy"]').trigger('click')
      await flushPromises()
      expect(block.get('[data-testid="kubectl-command-copy"]').attributes('aria-label')).toBe('Copied')
    }
    const sh = `curl -fsSL ${window.location.origin}/kube/-/setup.sh | sh`
    const ps = `irm ${window.location.origin}/kube/-/setup.ps1 | iex`
    expect(clipboard.copy.mock.calls.map(([text]) => text)).toEqual([
      sh, ps,
      `${sh} -s -- --download-only`, `$env:VORPILOT_SETUP='download'; ${ps}`,
      `${sh} -s -- --remove`, `$env:VORPILOT_SETUP='remove'; ${ps}`,
      `${sh} -s -- --reuse-token`, `$env:VORPILOT_REUSE_TOKEN='1'; ${ps}`,
    ])

    clipboard.copy.mockResolvedValueOnce(false)
    await blocks[0].get('[data-testid="kubectl-command-copy"]').trigger('click')
    await flushPromises()
    expect(blocks[0].find('[data-testid="kubectl-command-blocked"]').exists()).toBe(true)
  })

  it('downloads the kubeconfig the hub builds for a new token and keeps no token in the page', async () => {
    api.issueToken.mockResolvedValue({ token: 'vpt_0123_secret', info: { id: 'n' } })
    const hubFile = 'apiVersion: v1\nclusters: []\ncontexts:\n- context: {cluster: vp-k3d, user: vp-h}\n  name: vp-k3d\n'
      + '- context: {cluster: vp-spoke, user: vp-h}\n  name: vp-spoke\ncurrent-context: vp-spoke\nusers:\n- name: vp-h\n  user: {token: vpt_0123_secret}\n'
    const fetchMock = vi.fn().mockResolvedValue(new Response(hubFile, { status: 200 }))
    vi.stubGlobal('fetch', fetchMock)
    const wrapper = await mountSection()
    expect(wrapper.find('input').exists()).toBe(false)
    await button(wrapper, 'kubectl-download').trigger('click')
    await flushPromises()
    expect(api.issueToken).toHaveBeenCalledWith(expect.stringContaining(' · '))
    expect(fetchMock).toHaveBeenCalledWith('/kube/-/kubeconfig', expect.objectContaining({
      headers: { Authorization: 'Bearer vpt_0123_secret' }, cache: 'no-store',
    }))
    expect(saved[0].name).toMatch(/^kubeconfig-.+-\d{8}-\d{6}\.yaml$/)
    expect(saved[0].text).toBe(hubFile)
    const instructions = wrapper.get('[data-testid="kubectl-instructions"]').text()
    expect(instructions).toContain(`kubectl --kubeconfig ~/Downloads/${saved[0].name} get namespaces`)
    expect(instructions).toContain('opens on vp-spoke')
    expect(instructions).not.toContain('config view')
    expect(wrapper.html()).not.toContain('vpt_0123_secret')
  })

  it("shows the hub's refusal of the kubeconfig and revokes the token nobody holds", async () => {
    api.issueToken.mockResolvedValue({ token: 'vpt_0123_secret', info: { id: 'n' } })
    api.revokeMyToken.mockResolvedValue(undefined)
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response(
      '{"kind":"Status","message":"the cluster list is not available right now; try again shortly"}', { status: 503 })))
    const wrapper = await mountSection()
    await button(wrapper, 'kubectl-download').trigger('click')
    await flushPromises()
    expect(wrapper.get('[data-testid="kubectl-action-error"]').text()).toContain('The cluster list is not available right now')
    expect(api.revokeMyToken).toHaveBeenCalledWith('n')
    // Under the button just clicked, not at the top of the section with the load's errors.
    const html = wrapper.html()
    expect(html.indexOf('data-testid="kubectl-download"')).toBeLessThan(html.indexOf('data-testid="kubectl-action-error"'))
    expect(wrapper.find('[data-testid="kubectl-access-error"]').exists()).toBe(false)
  })

  it('offers a sign-in link when the sign-in is too old to issue a token', async () => {
    api.issueToken.mockRejectedValue(new ConnectError('your sign-in is too old for kubectl access; sign in to VorPilot again', Code.FailedPrecondition))
    const wrapper = await mountSection()
    await button(wrapper, 'kubectl-download').trigger('click')
    await flushPromises()
    const error = wrapper.get('[data-testid="kubectl-action-error"]')
    expect(error.text()).toContain('Your sign-in is too old')
    expect(error.get('a').attributes('href')).toContain('/oauth2/start?rd=')
  })

  it('points at the token list when the hub allows no more tokens', async () => {
    api.issueToken.mockRejectedValue(new ConnectError('you already have the maximum number of kubectl tokens (10)', Code.ResourceExhausted))
    const wrapper = await mountSection()
    await button(wrapper, 'kubectl-download').trigger('click')
    await flushPromises()
    expect(wrapper.get('[data-testid="kubectl-action-error"]').text())
      .toBe('You already have the maximum number of kubectl tokens (10). Revoke a token you no longer use below.')
    expect(wrapper.find('[data-testid="kubectl-token-t1"] button').exists()).toBe(true)
  })

  it('lists the clusters kubectl cannot reach, with the reason', async () => {
    expect((await mountSection()).get('[data-testid="kubectl-unsupported"]').text()).toContain('exec plugin')
  })

  it('revokes a token on the second click', async () => {
    api.revokeMyToken.mockResolvedValue(undefined)
    const wrapper = await mountSection()
    const revoke = wrapper.get('[data-testid="kubectl-token-t1"] button')
    await revoke.trigger('click')
    expect(api.revokeMyToken).not.toHaveBeenCalled()
    expect(revoke.text()).toBe('Confirm revoke')
    await revoke.trigger('click')
    await flushPromises()
    expect(api.revokeMyToken).toHaveBeenCalledWith('t1')
  })

  it('offers the renewal page when there is no live lease', async () => {
    const lease = (await mountSection()).get('[data-testid="kubectl-lease"]')
    expect(lease.text()).toContain('waiting for a renewal')
    expect(lease.get('a').attributes('href')).toBe(`${window.location.origin}/kubectl-renew.html`)
  })

  it('says there are no tokens instead of talking about a lease', async () => {
    api.listMyTokens.mockResolvedValue({ tokens: [], leaseExpiresAt: 0 })
    const wrapper = await mountSection()
    expect(wrapper.find('[data-testid="kubectl-no-tokens"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="kubectl-lease"]').exists()).toBe(false)
  })

  it('says so when no cluster is available for kubectl', async () => {
    api.listKubeconfigClusters.mockResolvedValue({ ...view, clusters: [] })
    const wrapper = await mountSection()
    expect(wrapper.find('[data-testid="kubectl-access-none"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="kubectl-download"]').exists()).toBe(false)
  })
})
