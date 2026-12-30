/**
 * licenseKeyTermsCard.test.ts — the License tab shows the version of the License Key Terms and
 * opens their full text, and the License page carries the card below the license.
 */
import { describe, it, expect, vi, afterEach } from 'vitest'
import { mount, flushPromises } from '@vue/test-utils'
import { defineComponent } from 'vue'

// The keys are LicenseActivateDialog.test.ts's.
vi.mock('@/composables/keyboard/useKeyboardManager', () => ({ useKeyboardManagerOptional: () => undefined }))
vi.mock('@/enterprise/features/licensing/LicenseSettings.vue', () => ({
  default: defineComponent({ name: 'LicenseSettings', template: '<div data-test="license" />' }),
}))

import LicenseKeyTermsCard from '../LicenseKeyTermsCard.vue'
import LicensePage from '../LicensePage.vue'
import { licenseKeyTerms } from '@/enterprise/legal/licenseKeyTerms'
import { utcDayText } from '@/enterprise/lib/dates'

afterEach(() => {
  document.body.innerHTML = ''
})

describe('LicenseKeyTermsCard', () => {
  it('names the terms with their version and date', () => {
    const wrapper = mount(LicenseKeyTermsCard)
    expect(wrapper.text()).toContain('License Key Terms')
    expect(wrapper.text()).toContain(`Version ${licenseKeyTerms.version} · Effective ${utcDayText(licenseKeyTerms.effectiveDate)}`)
  })

  it('opens the full text', async () => {
    const wrapper = mount(LicenseKeyTermsCard, { attachTo: document.body })
    expect(document.body.textContent).not.toContain('What we receive')
    await wrapper.find('button').trigger('click')
    await flushPromises()
    expect(document.body.textContent).toContain('What we receive')
    wrapper.unmount()
  })
})

describe('LicensePage', () => {
  it('shows the terms below the license', () => {
    const html = mount(LicensePage).html()
    expect(html.indexOf('data-test="license"')).toBeGreaterThanOrEqual(0)
    expect(html.indexOf('License Key Terms')).toBeGreaterThan(html.indexOf('data-test="license"'))
  })
})
