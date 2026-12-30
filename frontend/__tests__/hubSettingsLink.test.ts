/**
 * hubSettingsLink.test.ts — the link VorPilot Server gives the core's hints to an
 * administrator: with the extension installed, the namespace limit
 * hint names "Admins area → Global variables" and links to it, at
 * /admin/variables.
 */
import { describe, it, expect } from 'vitest'
import { mount } from '@vue/test-utils'
import extension from '@/enterprise/index'
import ScopeLimitHint from '@/components/ScopeLimitHint.vue'
import { useExtension } from '@/test/extension'

const RouterLink = { props: ['to'], template: '<a :data-to="to" data-testid="scope-limit-hint-link"><slot /></a>' }

describe('hubSettingsLink', () => {
  useExtension(extension)

  it('points at the Global variables tab of the Admins area', () => {
    expect(extension.hubSettingsLink).toEqual({ to: '/admin/variables', label: 'Admins area → Global variables' })
  })

  it("an admin's limit hint links there", async () => {
    const wrapper = mount(ScopeLimitHint, {
      props: { kind: 'namespaces', admin: true, limit: 50 },
      attachTo: document.body,
      global: { stubs: { RouterLink } },
    })
    await wrapper.find('[data-testid="scope-limit-hint"]').trigger('click')
    const link = document.body.querySelector('[data-testid="scope-limit-hint-link"]')
    expect(document.body.textContent).toContain('Limited by SCOUT_ACCESS_SCOPE_MAX_NAMESPACES (50)')
    expect(link?.getAttribute('data-to')).toBe('/admin/variables')
    expect(link?.textContent?.trim()).toBe('Admins area → Global variables')
    wrapper.unmount()
  })
})
