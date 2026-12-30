// lib/vorpf: attach URLs, launching, host platform detection and the download menu.
import { afterEach, describe, expect, test, vi } from 'vitest'
import {
  VORPF_DOWNLOADS,
  VORPF_DOWNLOAD_BASE,
  VORPF_OPEN_URL,
  buildVorpfAttachUrl,
  detectVorpfHostPlatform,
  detectVorpfLinuxArch,
  launchVorpfUrl,
  vorpfDownloadMenu,
} from '../vorpf'

function navigatorFor(platform: string, userAgent = ''): Navigator {
  return { platform, userAgent } as Navigator
}

/** A Chromium navigator: the frozen Linux user agent plus client hints. */
function chromiumOn(architecture: string, bitness = '64', fail = false): Navigator {
  return {
    platform: 'Linux x86_64',
    userAgent: 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36',
    userAgentData: {
      platform: 'Linux',
      getHighEntropyValues: () => fail ? Promise.reject(new Error('denied')) : Promise.resolve({ architecture, bitness }),
    },
  } as unknown as Navigator
}

const files = (list: readonly { url: string }[]) => list.map(d => d.url.slice(VORPF_DOWNLOAD_BASE.length + 1))

describe('vorpf integration', () => {
  afterEach(() => {
    vi.restoreAllMocks()
  })

  test('builds an encoded capability URL without shell escaping', () => {
    const raw = buildVorpfAttachUrl({
      sessionId: 'pf-123',
      mode: 'remote',
      localPort: 8082,
      token: 'header.payload.signature',
      serverAddress: 'grpcs://hub.example.com:443',
      expiresIn: 300,
    }, 80)
    const url = new URL(raw)

    expect(url.protocol).toBe('vorpf:')
    expect(url.hostname).toBe('attach')
    expect(url.searchParams.get('server')).toBe('grpcs://hub.example.com:443')
    expect(url.searchParams.get('session')).toBe('pf-123')
    expect(url.searchParams.get('token')).toBe('header.payload.signature')
    expect(url.searchParams.get('localPort')).toBe('8082')
    expect(url.searchParams.get('targetPort')).toBe('80')
    expect(url.searchParams.get('browserScheme')).toBe('http')
  })

  test.each([
    ['MacIntel', 'macos'],
    ['Win32', 'windows'],
    ['Linux x86_64', 'linux'],
    ['', 'unknown'],
  ] as const)('maps %s to %s', (platform, expected) => {
    expect(detectVorpfHostPlatform(navigatorFor(platform))).toBe(expected)
  })

  // The files of each vorpf release on GitHub, written out: this list and the release are
  // changed together, and no test asks GitHub.
  test('lists exactly the published installers', () => {
    expect(files(VORPF_DOWNLOADS)).toEqual([
      'vorpf-darwin-universal.dmg',
      'vorpf-windows-amd64-setup.exe',
      'vorpf-linux-amd64.deb', 'vorpf-linux-amd64.rpm',
      'vorpf-linux-arm64.deb', 'vorpf-linux-arm64.rpm',
    ])
    expect(VORPF_DOWNLOAD_BASE).toBe('https://github.com/vortilis/vorpf/releases/latest/download')
  })

  test.each([
    ['macos', null, 'Download vorpf for macOS', ['vorpf-darwin-universal.dmg']],
    ['windows', null, 'Download vorpf for Windows', ['vorpf-windows-amd64-setup.exe']],
    ['linux', 'amd64', 'Download vorpf for Linux',
      ['vorpf-linux-amd64.deb', 'vorpf-linux-amd64.rpm']],
    ['linux', null, 'Download vorpf for Linux', [
      'vorpf-linux-amd64.deb', 'vorpf-linux-amd64.rpm',
      'vorpf-linux-arm64.deb', 'vorpf-linux-arm64.rpm']],
  ] as const)('gives a %s host (arch %s) its own installers first', (platform, arch, label, primary) => {
    const menu = vorpfDownloadMenu(platform, arch)
    expect(menu.label).toBe(label)
    expect(files(menu.primary)).toEqual(primary)
    // Everything else is still offered, once, under Other platforms.
    expect([...files(menu.primary), ...files(menu.other)].sort()).toEqual(files(VORPF_DOWNLOADS).sort())
  })

  test('gives an unknown platform every installer as its own', () => {
    const menu = vorpfDownloadMenu('unknown')
    expect(menu.label).toBe('Download vorpf')
    expect(menu.primary).toHaveLength(VORPF_DOWNLOADS.length)
    expect(menu.other).toEqual([])
  })

  test.each([
    ['x86', '64', 'amd64'],
    ['arm', '64', 'arm64'],
    ['arm', '32', null],
    ['', '', null],
  ] as const)('reads Chromium client hints %s/%s as %s, not the frozen user agent', async (architecture, bitness, expected) => {
    await expect(detectVorpfLinuxArch(chromiumOn(architecture, bitness))).resolves.toBe(expected)
  })

  test('knows nothing when Chromium refuses or lacks the hints', async () => {
    await expect(detectVorpfLinuxArch(chromiumOn('arm', '64', true))).resolves.toBeNull()
    const noHints = { platform: 'Linux x86_64', userAgent: 'X11; Linux x86_64', userAgentData: { platform: 'Linux' } }
    await expect(detectVorpfLinuxArch(noHints as unknown as Navigator)).resolves.toBeNull()
  })

  test.each([
    ['Linux aarch64', 'Mozilla/5.0 (X11; Linux aarch64; rv:140.0) Gecko/20100101 Firefox/140.0', 'arm64'],
    ['Linux x86_64', 'Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0', 'amd64'],
    ['', 'Mozilla/5.0 (X11; Linux) Gecko/20100101', null],
  ] as const)('reads the architecture from a user agent without client hints (%s)', async (platform, userAgent, expected) => {
    await expect(detectVorpfLinuxArch(navigatorFor(platform, userAgent))).resolves.toBe(expected)
  })

  test('launches a valid handoff through a transient link', () => {
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {})
    launchVorpfUrl('vorpf://attach?session=pf-123')
    expect(click).toHaveBeenCalledOnce()
    expect(document.querySelector('a[href^="vorpf://"]')).toBeNull()
  })

  test('launches the capability-free open link', () => {
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {})
    launchVorpfUrl(VORPF_OPEN_URL)
    expect(click).toHaveBeenCalledOnce()
  })

  test('rejects non-attach URLs', () => {
    expect(() => launchVorpfUrl('https://example.test/')).toThrow(/invalid vorpf URL/)
    expect(() => launchVorpfUrl('vorpf://other')).toThrow(/invalid vorpf URL/)
    expect(() => launchVorpfUrl('vorpf://open?token=secret')).toThrow(/invalid vorpf URL/)
  })
})
