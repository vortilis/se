// VorpfSessionsPanel.test.ts — the sessions page on a server: the
// heading and the open link only; the header action is the download menu under a short label.
import { mount } from '@vue/test-utils'
import { describe, expect, it } from 'vitest'
import VorpfSessionsPanel from '../VorpfSessionsPanel.vue'
import VorpfHeaderDownload from '../VorpfHeaderDownload.vue'

describe('VorpfSessionsPanel', () => {
  it('says vorpf manages the sessions and opens it', () => {
    const wrapper = mount(VorpfSessionsPanel, {
      global: { stubs: { VorpfOpenLink: { template: '<button data-testid="vorpf-open">Open vorpf</button>' } } },
    })
    expect(wrapper.text()).toContain('Port forwards are managed by vorpf')
    expect(wrapper.get('[data-testid="vorpf-open"]').text()).toBe('Open vorpf')
  })

  it('header action: the download menu labeled Download vorpf', () => {
    const wrapper = mount(VorpfHeaderDownload, {
      global: { stubs: { VorpfDownloadLink: { props: ['label'], template: '<a data-testid="vorpf-download">{{ label }}</a>' } } },
    })
    expect(wrapper.get('[data-testid="vorpf-download"]').text()).toBe('Download vorpf')
  })
})
