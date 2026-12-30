/**
 * LicenseSettings.test.ts — the License card of the Admins area.
 *
 * Coverage: the free hub's note, a license that is not in force and why,
 * the days after the end; which actions each state offers (activate / replace, get a free
 * key, remove) and what they do; the license key, the HWID and the seats.
 *
 * Mock strategy: reactive() for the stores — it unwraps like a Pinia setup store, so the
 * component compares plain values. useServerEdition() returns a ref the component
 * destructures, so its mock is a real computed().
 */
import { describe, test, expect, vi, beforeEach } from 'vitest'
import { mount, flushPromises } from '@vue/test-utils'
import { reactive, computed } from 'vue'
import { licenseKeyTerms } from '@/enterprise/legal/licenseKeyTerms'
import type { LicenseStatusResponse } from '@/enterprise/services/adapters/types-licensing'
import LicenseSettings from '@/enterprise/features/licensing/LicenseSettings.vue'

const requestFreeKey = vi.fn()
const openLicenseDialog = vi.fn()
const deactivate = vi.fn()

function licenseDefaults() {
  return {
    state: 'free',
    plan: 'none',
    isActive: false,
    heldNotInForce: false,
    isExpired: false,
    isAirgapped: false,
    licensingRequired: true,
    graceDaysRemaining: 0,
    mode: 'standalone' as string | null,
    fingerprint: null as string | null,
    payload: null as { expiry?: string } | null,
    statusMessage: '',
    statusDetails: null as Partial<LicenseStatusResponse> | null,
    licenseKeyMasked: '',
    licenseKeyFull: null as string | null,
    requestingFreeKey: false,
  }
}
const license = reactive({ ...licenseDefaults(), requestFreeKey, openLicenseDialog, deactivate })
vi.mock('@/enterprise/stores/licenseStore', () => ({ useLicenseStore: () => license }))

const edition = reactive({ oidcManaged: true })
vi.mock('@/enterprise/edition', () => ({
  useServerEdition: () => ({ oidcManaged: computed(() => edition.oidcManaged) }),
}))

const fetchSession = vi.fn()
const session = reactive({
  currentSeats: 0,
  maxSeats: 0,
  management: false,
  fetchSession,
})
vi.mock('@/enterprise/stores/sessionStore', () => ({ useSessionStore: () => session }))

vi.mock('@/services/scoutClient', () => ({ useScoutClient: () => ({}) }))
// The keys of the terms are LicenseActivateDialog.test.ts's.
vi.mock('@/composables/keyboard/useKeyboardManager', async importOriginal => ({
  ...await importOriginal<object>(), useKeyboardManagerOptional: () => undefined,
}))

beforeEach(() => {
  Object.assign(license, licenseDefaults())
  edition.oidcManaged = true
  Object.assign(session, { currentSeats: 0, maxSeats: 10, management: false })
  requestFreeKey.mockReset().mockResolvedValue({ ok: true })
  deactivate.mockReset().mockResolvedValue({ ok: true })
  openLicenseDialog.mockReset()
  fetchSession.mockReset().mockResolvedValue(undefined)
})

/** A license in force, checked online. */
function inForce(overrides: Partial<ReturnType<typeof licenseDefaults>> = {}): void {
  Object.assign(license, { state: 'active', plan: 'server-std', isActive: true, ...overrides })
}

function mountSettings() {
  return mount(LicenseSettings, {
    global: {
      stubs: {
        Collapsible: { template: '<div><slot /></div>' },
        CollapsibleTrigger: { template: '<div data-testid="summary"><slot /></div>' },
        CollapsibleContent: { template: '<div><slot /></div>' },
        // title is forwarded because it is the only thing distinguishing the icon
        // buttons on this card (copy HWID, show key, copy key) — they carry no text.
        Button: { template: '<button :disabled="$attrs.disabled" :title="$attrs.title" @click="$emit(\'click\')"><slot /></button>', inheritAttrs: false },
        ConfirmDialog: {
          template: '<div v-if="open" class="confirm-dialog-stub">{{ message }}<button class="confirm-btn" @click="$emit(\'confirm\')">Confirm</button></div>',
          props: ['open', 'title', 'message', 'resourceNames', 'confirmLabel'],
          emits: ['update:open', 'confirm'],
        },
        RouterLink: { template: '<a :to="to"><slot /></a>', props: ['to'] },
      },
    },
  })
}

type Wrapper = ReturnType<typeof mountSettings>
const button = (wrapper: Wrapper, label: string) => wrapper.findAll('button').find(b => b.text().includes(label))

describe('what the card says about the state', () => {
  test('a free hub: the limit, and that everything works', () => {
    const wrapper = mountSettings()
    expect(wrapper.get('[data-testid="summary"]').text()).toContain('Free, up to 10 people at a time')
    expect(wrapper.get('[data-testid="license-free-note"]').text()).toContain('works in full for up to 10 people at a time')
  })

  test('no number before Scout said one', () => {
    session.maxSeats = 0
    const wrapper = mountSettings()
    expect(wrapper.get('[data-testid="license-free-note"]').text()).not.toContain('people at a time')
  })

  test("a license that is not in force: the platform's words verbatim, its end, and the free limit", () => {
    const refusal = 'This key is activated on another hub. Free it there, or enter another key.'
    Object.assign(license, {
      heldNotInForce: true,
      statusMessage: refusal,
      statusDetails: { expiry: '2020-01-02T00:00:00Z' },
    })
    const text = mountSettings().text()
    expect(text).toContain('License not in force')
    expect(text).toContain(refusal)
    expect(text).toContain('Ended')
    expect(text).toContain('for up to 10 people at a time')
  })

  test('a license past its end says how long its seats stay', () => {
    inForce({ state: 'expired', isExpired: true, graceDaysRemaining: 1 })
    expect(mountSettings().get('[data-testid="license-grace-note"]').text()).toContain('1 more day.')
    license.graceDaysRemaining = 9
    expect(mountSettings().get('[data-testid="license-grace-note"]').text()).toContain('9 more days.')
  })

  test('a license in force: no free note, no reason', () => {
    inForce()
    const wrapper = mountSettings()
    expect(wrapper.find('[data-testid="license-free-note"]').exists()).toBe(false)
    expect(wrapper.text()).not.toContain('License not in force')
  })
})

describe('the free key', () => {
  test('offered on a free hub and past the end of a license, not with one in force', () => {
    expect(button(mountSettings(), 'Get a free key')).toBeDefined()

    inForce({ state: 'expired', isExpired: true })
    expect(button(mountSettings(), 'Get a free key')).toBeDefined()

    inForce({ isExpired: false })
    const wrapper = mountSettings()
    expect(button(wrapper, 'Get a free key')).toBeUndefined()
    expect(wrapper.find('[data-testid="free-key-note"]').exists()).toBe(false)
  })

  test('says before the click what is sent and what is accepted', () => {
    const note = mountSettings().get('[data-testid="free-key-note"]')
    expect(note.text()).toContain('raises the limit to 99 people at a time')
    expect(note.text()).toContain('the hub sends its HWID and version to the VorPilot license service')
    expect(note.text()).toContain('confirms the key when it starts and about every two days')
    expect(note.text()).toContain('By getting a key you accept the License Key Terms')
    expect(note.get('button').text()).toBe('License Key Terms') // the link opens the text here
  })

  test('nothing is asked for until the click; then with the version of the shown terms', async () => {
    const wrapper = mountSettings()
    await flushPromises()
    expect(requestFreeKey).not.toHaveBeenCalled()

    await button(wrapper, 'Get a free key')!.trigger('click')
    await flushPromises()
    expect(requestFreeKey).toHaveBeenCalledExactlyOnceWith(licenseKeyTerms.version)
    expect(fetchSession).toHaveBeenCalledOnce() // the seat limit has changed
    expect(wrapper.find('[data-testid="free-key-error"]').exists()).toBe(false)
  })

  test.each([
    ['is not in force', { heldNotInForce: true }, 'If the license service confirms it, the license stays'],
    ['has just ended', { state: 'expired', isActive: true, isExpired: true, graceDaysRemaining: 9 }, 'its seats stay for 9 more days'],
  ])('asks first where the hub holds a license that %s', async (_name, held, says) => {
    Object.assign(license, held)
    const wrapper = mountSettings()
    await button(wrapper, 'Get a free key')!.trigger('click')
    await flushPromises()
    expect(requestFreeKey).not.toHaveBeenCalled()
    expect(wrapper.get('.confirm-dialog-stub').text()).toContain(says)

    await wrapper.get('.confirm-btn').trigger('click')
    await flushPromises()
    expect(requestFreeKey).toHaveBeenCalledOnce()
  })

  test('a refusal is shown, and gone with the next try', async () => {
    requestFreeKey.mockResolvedValueOnce({ ok: false, error: 'The licensing platform does not answer.' })
    const wrapper = mountSettings()
    await button(wrapper, 'Get a free key')!.trigger('click')
    await flushPromises()
    expect(wrapper.get('[data-testid="free-key-error"]').text()).toBe('The licensing platform does not answer.')
    expect(fetchSession).toHaveBeenCalledOnce() // the hub may have found its license in force

    await button(wrapper, 'Get a free key')!.trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-testid="free-key-error"]').exists()).toBe(false)
  })

  test('one request at a time', () => {
    license.requestingFreeKey = true
    expect(button(mountSettings(), 'Getting a key...')!.attributes('disabled')).toBeDefined()
  })
})

describe('entering and removing a license', () => {
  test('Activate without a license, Replace with one; both open the dialog', async () => {
    const free = mountSettings()
    await button(free, 'Activate license')!.trigger('click')
    inForce()
    const active = mountSettings()
    expect(button(active, 'Activate license')).toBeUndefined()
    await button(active, 'Replace license')!.trigger('click')
    expect(openLicenseDialog).toHaveBeenCalledTimes(2)
  })

  test('Remove license asks first, then refreshes the session', async () => {
    inForce()
    const wrapper = mountSettings()
    await button(wrapper, 'Remove license')!.trigger('click')
    expect(deactivate).not.toHaveBeenCalled()
    await wrapper.get('.confirm-btn').trigger('click')
    await flushPromises()
    expect(deactivate).toHaveBeenCalledOnce()
    expect(fetchSession).toHaveBeenCalledOnce()
  })

  test('says what becomes of the key: only a license with an owner is freed for another hub', async () => {
    const message = async () => {
      const wrapper = mountSettings()
      await button(wrapper, 'Remove license')!.trigger('click')
      return wrapper.get('.confirm-dialog-stub').text()
    }
    inForce({ statusDetails: { customerEmail: 'a***@example.com' } })
    expect(await message()).toContain('freed for another hub')
    inForce({ plan: 'server-beta', statusDetails: { customerEmail: '' } })
    expect(await message()).toContain('get its free key again')
    inForce({ state: 'expired', isExpired: true, statusDetails: { customerEmail: 'a***@example.com' } })
    const past = await message()
    expect(past).toContain('only on this hub')
    expect(past).not.toContain('freed for another hub')
    Object.assign(license, licenseDefaults(), { heldNotInForce: true, statusDetails: { customerEmail: 'a***@example.com' } })
    const held = await message()
    expect(held).toContain('write to support@vortilis.com')
    expect(held).not.toContain('freed for another hub')
    // A free key belongs to its hub: there is nothing to ask support for.
    Object.assign(license, { statusDetails: { customerEmail: '' } })
    expect(await message()).not.toContain('support@')
  })

  // A file made for this hub: nothing is freed, and past its last day it is not accepted.
  test('an air-gapped license can be uploaded again while it lasts', async () => {
    const airGapped = { isAirgapped: true, customerEmail: 'a***@example.com' }
    const message = async () => {
      const wrapper = mountSettings()
      await button(wrapper, 'Remove license')!.trigger('click')
      return wrapper.get('.confirm-dialog-stub').text()
    }
    inForce({ plan: 'server-pro', isAirgapped: true, statusDetails: airGapped })
    expect(await message()).toContain('You can upload the license file again.')
    Object.assign(license, { state: 'expired', isExpired: true })
    expect(await message()).toMatch(/^This hub goes on working for up to 10 people at a time\.Confirm$/)
    Object.assign(license, licenseDefaults(), { heldNotInForce: true, statusDetails: airGapped })
    expect(await message()).toMatch(/^This hub goes on working for up to 10 people at a time\.Confirm$/)
  })

  test('a failed removal says why', async () => {
    inForce()
    deactivate.mockResolvedValue({ ok: false, error: 'No contact with the platform.' })
    const wrapper = mountSettings()
    await button(wrapper, 'Remove license')!.trigger('click')
    await wrapper.get('.confirm-btn').trigger('click')
    await flushPromises()
    expect(wrapper.text()).toContain('No contact with the platform.')
    expect(fetchSession).not.toHaveBeenCalled()

    // The next action, another one too, starts without the old error.
    await button(wrapper, 'Replace license')!.trigger('click')
    expect(wrapper.text()).not.toContain('No contact with the platform.')
  })

  test('Remove license for any the hub holds, in force or not, air-gapped or not', () => {
    expect(button(mountSettings(), 'Remove license')).toBeUndefined()
    license.heldNotInForce = true
    for (const isAirgapped of [false, true]) {
      license.statusDetails = { isAirgapped }
      expect(button(mountSettings(), 'Remove license')).toBeDefined()
    }
    inForce({ heldNotInForce: false, statusDetails: null, isAirgapped: true })
    expect(button(mountSettings(), 'Remove license')).toBeDefined()
  })

  // Nobody is asked about an air-gapped license: its time is when the file was made.
  test('says when the license was confirmed, except an air-gapped one', () => {
    inForce({ statusDetails: { lastValidated: '2026-12-30T10:00:00Z' } })
    expect(mountSettings().text()).toContain('Last confirmed')
    license.statusDetails = { lastValidated: '2026-12-30T10:00:00Z', isAirgapped: true }
    expect(mountSettings().text()).not.toContain('Last confirmed')
  })

  // The card acts on this hub alone, and the terms open in the app.
  test('no state sends anyone to another site, the question before removing included', async () => {
    const owner = { statusDetails: { customerEmail: 'a***@example.com' } }
    const states = [
      () => {},
      () => inForce(owner),
      () => inForce({ state: 'expired', isExpired: true, ...owner }),
      () => Object.assign(license, licenseDefaults(), { heldNotInForce: true, ...owner }),
    ]
    for (const enter of states) {
      enter()
      const wrapper = mountSettings()
      await button(wrapper, 'Remove license')?.trigger('click')
      expect(wrapper.find('a[href^="http"]').exists()).toBe(false)
      expect(wrapper.text()).not.toMatch(/https?:|portal|subscription/i)
    }
  })

  // The release checks look for the mark in the built files.
  test('the card names the build tier', () => {
    expect(mountSettings().find('[data-build="vorpilot-tier:production"]').exists()).toBe(true)
  })
})

describe('HWID', () => {
  const madeOf = 'Identifies this hub by its cluster and namespace.'

  test('says what the hub ID is made of', () => {
    license.fingerprint = 'HWID-1111-2222-3333-4444-5555-6666'
    expect(mountSettings().text()).toContain(madeOf)
  })

  test('nothing about it without an ID', () => {
    expect(mountSettings().text()).not.toContain(madeOf)
  })
})

describe('seats', () => {
  test('the counter, on a deployment with its own sessions and a known limit', () => {
    session.currentSeats = 3
    session.maxSeats = 20
    expect(mountSettings().text()).toContain('3 / 20')

    edition.oidcManaged = false
    expect(mountSettings().text()).not.toContain('3 / 20')

    edition.oidcManaged = true
    session.maxSeats = 0
    expect(mountSettings().text()).not.toContain('Seats')
  })

  test('the counter leads to the Users tab, except for an administrator without a seat', () => {
    const link = () => mountSettings().find('[data-testid="license-seats-link"]')
    session.currentSeats = 3
    expect(link().text()).toBe('3 / 10')
    expect(link().attributes('to')).toBe('/admin/users')

    session.management = true // no tabs behind that screen; the list is above the card
    expect(link().exists()).toBe(false)
    expect(mountSettings().text()).toContain('3 / 10')
  })
})

/**
 * Scout sends the key masked; the full one is only on the machine it was entered on.
 */
describe('the license key', () => {
  test('shows the mask, and no reveal, when the full key is not on this machine', () => {
    license.licenseKeyMasked = 'valid_key_***xyz'
    const wrapper = mountSettings()
    expect(wrapper.text()).toContain('valid_key_***xyz')
    expect(wrapper.find('[title="Show license key"]').exists()).toBe(false)
    expect(wrapper.find('[title="Copy license key"]').exists()).toBe(false)
  })

  test('stays masked until asked, then reveals', async () => {
    // This card lands in support screenshots and screen shares: revealing is deliberate.
    license.licenseKeyMasked = 'valid_key_***xyz'
    license.licenseKeyFull = 'valid_key_abc123xyz'
    const wrapper = mountSettings()
    expect(wrapper.text()).not.toContain('valid_key_abc123xyz')

    await wrapper.find('[title="Show license key"]').trigger('click')
    expect(wrapper.text()).toContain('valid_key_abc123xyz')

    await wrapper.find('[title="Hide license key"]').trigger('click')
    expect(wrapper.text()).not.toContain('valid_key_abc123xyz')
  })

  test('no key row without a license', () => {
    expect(mountSettings().text()).not.toContain('License key')
  })
})
