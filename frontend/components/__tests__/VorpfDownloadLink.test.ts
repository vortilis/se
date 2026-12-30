// VorpfDownloadLink: the download entries offered for the detected host platform.
import { computed } from 'vue'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { mount } from '@vue/test-utils'
import VorpfDownloadLink from '../VorpfDownloadLink.vue'
import { vorpfDownloadMenu, type VorpfHostPlatform, type VorpfLinuxArch } from '@/enterprise/lib/vorpf'

let host: { platform: VorpfHostPlatform, arch: VorpfLinuxArch | null }

vi.mock('@/enterprise/composables/useVorpfDownloadMenu', () => ({
  useVorpfDownloadMenu: () => computed(() => vorpfDownloadMenu(host.platform, host.arch)),
}))

// The menu renders its content only when open, in a portal; pass-through
// stubs show every item, as other menu tests here do.
const slot = { template: '<div><slot /></div>' }
const stubs = {
  DropdownMenu: slot,
  DropdownMenuTrigger: slot,
  DropdownMenuContent: slot,
  DropdownMenuItem: slot,
  DropdownMenuLabel: slot,
  DropdownMenuSeparator: { template: '<hr />' },
}

function render(props: { label?: string } = {}) {
  return mount(VorpfDownloadLink, { props, global: { stubs } })
}

function links(wrapper: ReturnType<typeof render>, group: 'primary' | 'other') {
  return wrapper.findAll(`a[data-vorpf-download="${group}"]`)
}

describe('VorpfDownloadLink', () => {
  beforeEach(() => {
    host = { platform: 'macos', arch: null }
  })

  it('names the button after this computer, also when the visible label is short', () => {
    const full = render()
    expect(full.get('button').attributes('aria-label')).toBe('Download vorpf for macOS')
    expect(full.get('button').text()).toContain('Download vorpf for macOS')

    const compact = render({ label: 'Download vorpf' })
    expect(compact.get('button').text()).toContain('Download vorpf')
    expect(compact.get('button').text()).not.toContain('macOS')
    expect(compact.get('button').attributes('aria-label')).toBe('Download vorpf for macOS')
  })

  it('offers this Mac the universal DMG and every other installer under Other platforms', () => {
    const wrapper = render()
    const primary = links(wrapper, 'primary')

    expect(primary.map(a => a.attributes('href'))).toEqual([
      'https://github.com/vortilis/vorpf/releases/latest/download/vorpf-darwin-universal.dmg',
    ])
    expect(primary[0].attributes('target')).toBe('_blank')
    expect(primary[0].attributes('rel')).toBe('noopener noreferrer')
    expect(wrapper.text()).toContain('Other platforms')
    expect(links(wrapper, 'other')).toHaveLength(5)
  })

  it('offers a Linux host both formats of its architecture first', () => {
    host = { platform: 'linux', arch: 'arm64' }
    const primary = links(render(), 'primary').map(a => a.text())

    expect(primary).toEqual([
      'Linux arm64 — Debian / Ubuntu (.deb)',
      'Linux arm64 — Fedora / RHEL (.rpm)',
    ])
  })

  it('gives an unknown platform every installer and no Other platforms section', () => {
    host = { platform: 'unknown', arch: null }
    const wrapper = render()

    expect(wrapper.get('button').attributes('aria-label')).toBe('Download vorpf')
    expect(links(wrapper, 'primary')).toHaveLength(6)
    expect(wrapper.text()).not.toContain('Other platforms')
  })
})
