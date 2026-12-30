// VorpfOpenLink: the button launches vorpf's open URL.
import { describe, expect, it, vi } from 'vitest'
import { mount } from '@vue/test-utils'
import VorpfOpenLink from '../VorpfOpenLink.vue'

const launchVorpfUrl = vi.fn()

vi.mock('@/enterprise/lib/vorpf', () => ({
  VORPF_OPEN_URL: 'vorpf://open',
  launchVorpfUrl: (url: string) => launchVorpfUrl(url),
}))

describe('VorpfOpenLink', () => {
  it('opens the vorpf session manager', async () => {
    const wrapper = mount(VorpfOpenLink)
    await wrapper.get('button').trigger('click')
    expect(launchVorpfUrl).toHaveBeenCalledWith('vorpf://open')
  })
})
