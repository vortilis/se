/**
 * vorpf — the native port-forward companion of Server: where its installers
 * are, which ones this computer gets, and the vorpf:// hand-off (capability
 * URL for one session, the bare open link).
 *
 * The installers are the files of vorpf's GitHub releases: stable names, one per
 * platform, the newest always under releases/latest/download.
 */
import type { PortForwardCreateResult } from '@/services/adapters/types'
import { getPortMeta } from '@/lib/portMeta'

export const VORPF_DOWNLOAD_BASE = 'https://github.com/vortilis/vorpf/releases/latest/download'
export const VORPF_OPEN_URL = 'vorpf://open'

export type VorpfHostPlatform = 'macos' | 'windows' | 'linux' | 'unknown'
export type VorpfLinuxArch = 'amd64' | 'arm64'

export interface VorpfDownload {
  platform: Exclude<VorpfHostPlatform, 'unknown'>
  /** Set for Linux, where each architecture has its own files. */
  arch?: VorpfLinuxArch
  /** Full menu text, e.g. "Linux amd64 — Debian / Ubuntu (.deb)". */
  label: string
  url: string
}

function download(platform: VorpfDownload['platform'], file: string, label: string, arch?: VorpfLinuxArch): VorpfDownload {
  return { platform, arch, label, url: `${VORPF_DOWNLOAD_BASE}/${file}` }
}

/** Every published installer, in menu order. */
export const VORPF_DOWNLOADS: readonly VorpfDownload[] = [
  download('macos', 'vorpf-darwin-universal.dmg', 'macOS — Apple silicon and Intel (.dmg)'),
  download('windows', 'vorpf-windows-amd64-setup.exe', 'Windows x64 — installer (.exe)'),
  ...(['amd64', 'arm64'] as const).flatMap(arch => [
    download('linux', `vorpf-linux-${arch}.deb`, `Linux ${arch} — Debian / Ubuntu (.deb)`, arch),
    download('linux', `vorpf-linux-${arch}.rpm`, `Linux ${arch} — Fedora / RHEL (.rpm)`, arch),
  ]),
]

export interface VorpfDownloadMenu {
  /** Button text and accessible name. */
  label: string
  /** This computer's installers: its OS, and for Linux its architecture when known. */
  primary: VorpfDownload[]
  /** Everything else, for another machine. */
  other: VorpfDownload[]
}

const PLATFORM_NAMES: Record<VorpfHostPlatform, string> = {
  macos: 'macOS',
  windows: 'Windows',
  linux: 'Linux',
  unknown: '',
}

/**
 * The download menu for a host: its own installers first, the rest under
 * "Other platforms". An unknown OS gets every installer as its own; Linux with
 * an unknown architecture gets both architectures.
 */
export function vorpfDownloadMenu(platform: VorpfHostPlatform, linuxArch: VorpfLinuxArch | null = null): VorpfDownloadMenu {
  const own = (d: VorpfDownload) => platform === 'unknown' ||
    (d.platform === platform && (d.arch === undefined || linuxArch === null || d.arch === linuxArch))
  return {
    label: platform === 'unknown' ? 'Download vorpf' : `Download vorpf for ${PLATFORM_NAMES[platform]}`,
    primary: VORPF_DOWNLOADS.filter(own),
    other: VORPF_DOWNLOADS.filter(d => !own(d)),
  }
}

type UserAgentData = {
  platform?: string
  getHighEntropyValues?: (hints: string[]) => Promise<{ architecture?: string, bitness?: string }>
}
type NavigatorWithUserAgentData = Navigator & { userAgentData?: UserAgentData }

/** Browser host OS only; this is independent of VorPilot's desktop/cloud platform. */
export function detectVorpfHostPlatform(nav: Navigator = navigator): VorpfHostPlatform {
  const modernPlatform = (nav as NavigatorWithUserAgentData).userAgentData?.platform ?? ''
  const value = `${modernPlatform} ${nav.platform ?? ''} ${nav.userAgent ?? ''}`.toLowerCase()
  if (value.includes('mac')) return 'macos'
  if (value.includes('win')) return 'windows'
  if (value.includes('linux') || value.includes('x11')) return 'linux'
  return 'unknown'
}

/**
 * The CPU architecture of a Linux host, or null when the browser does not say.
 * Chromium freezes the Linux user agent to "Linux x86_64" on every machine, ARM
 * too, so where navigator.userAgentData exists only its client hints count;
 * without it (Firefox) the user agent carries the real architecture.
 */
export async function detectVorpfLinuxArch(nav: Navigator = navigator): Promise<VorpfLinuxArch | null> {
  const data = (nav as NavigatorWithUserAgentData).userAgentData
  if (data) {
    if (!data.getHighEntropyValues) return null
    try {
      const { architecture, bitness } = await data.getHighEntropyValues(['architecture', 'bitness'])
      if (bitness && bitness !== '64') return null
      if (architecture === 'x86') return 'amd64'
      if (architecture === 'arm') return 'arm64'
    } catch {
      // Hints refused or unsupported: say nothing rather than guess.
    }
    return null
  }
  const value = `${nav.platform ?? ''} ${nav.userAgent ?? ''}`.toLowerCase()
  if (/aarch64|arm64/.test(value)) return 'arm64'
  if (/x86_64|amd64/.test(value)) return 'amd64'
  return null
}

export function buildVorpfAttachUrl(
  result: Extract<PortForwardCreateResult, { mode: 'remote' }>,
  targetPort: number,
): string {
  const url = new URL('vorpf://attach')
  url.searchParams.set('server', result.serverAddress)
  url.searchParams.set('session', result.sessionId)
  url.searchParams.set('token', result.token)
  url.searchParams.set('localPort', String(result.localPort))
  url.searchParams.set('targetPort', String(targetPort))
  const portMeta = getPortMeta(targetPort)
  if (portMeta.browserOpen && (portMeta.protocol === 'http' || portMeta.protocol === 'https')) {
    url.searchParams.set('browserScheme', portMeta.protocol)
  }
  return url.toString()
}

/**
 * Deliver a capability URL to the operating system without opening a new tab.
 * The URL exists in the DOM only for the synchronous click and is then removed.
 */
export function launchVorpfUrl(rawUrl: string, doc: Document = document): void {
  const url = new URL(rawUrl)
  const validAttach = url.hostname === 'attach'
  const validOpen = url.hostname === 'open' && (url.pathname === '' || url.pathname === '/') &&
    url.search === '' && url.hash === ''
  if (url.protocol !== 'vorpf:' || (!validAttach && !validOpen)) {
    throw new Error('Refusing to launch an invalid vorpf URL')
  }
  const link = doc.createElement('a')
  link.href = url.toString()
  link.hidden = true
  doc.body.appendChild(link)
  link.click()
  link.remove()
}
