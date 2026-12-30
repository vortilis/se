/**
 * StagingBanner.test.ts — the build-tier marker shows on staging builds and
 * not on production ones (VITE_BUILD_ENV, lib/buildEnv.ts).
 *
 * The banner reads the tier at <script setup> evaluation time, so each case
 * stubs the variable, resets modules and re-imports the component.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { mount } from '@vue/test-utils'

describe('StagingBanner', () => {
  beforeEach(() => {
    vi.resetModules()
  })

  afterEach(() => {
    vi.unstubAllEnvs()
  })

  it('renders the amber STAGING banner on a staging build', async () => {
    vi.stubEnv('VITE_BUILD_ENV', 'staging')
    const { default: Banner } = await import('../StagingBanner.vue')
    const bar = mount(Banner).find('.staging-banner')
    expect(bar.exists()).toBe(true)
    expect(bar.text()).toContain('STAGING')
    expect(bar.attributes('role')).toBe('status')
  })

  it('a build that names no tier is production', async () => {
    vi.stubEnv('VITE_BUILD_ENV', '')
    const { default: Banner } = await import('../StagingBanner.vue')
    expect(mount(Banner).find('.staging-banner').exists()).toBe(false)
  })

  it('renders nothing on a production build', async () => {
    vi.stubEnv('VITE_BUILD_ENV', 'production')
    const { default: Banner } = await import('../StagingBanner.vue')
    const wrapper = mount(Banner)
    expect(wrapper.find('.staging-banner').exists()).toBe(false)
    expect(wrapper.html()).not.toContain('status')
  })
})
