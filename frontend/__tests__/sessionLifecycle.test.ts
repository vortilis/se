/**
 * sessionLifecycle.test.ts — the session poll's part of the app's life:
 * the anonymous stand-in
 * on mount, the poll while oidcManaged, the stand-in again when it stops, and
 * the reset on unmount. Also the identity source over the session store.
 */
import { describe, test, expect, vi, beforeEach } from 'vitest'
import { mount } from '@vue/test-utils'
import { computed, defineComponent, nextTick, ref } from 'vue'
import { createPinia, setActivePinia } from 'pinia'

const edition = vi.hoisted(() => ({ deployment: 'server' as string | null, oidcManaged: true }))
vi.mock('@/enterprise/edition', () => ({
  serverEditionFacts: () => ({ deployment: edition.deployment, oidcManaged: edition.oidcManaged }),
}))

import { sessionAppSetup } from '../sessionLifecycle'
import { GROUPS_FROM_OBJECT_NOTE, seIdentity } from '../identity'
import { useSessionStore } from '@/enterprise/stores/sessionStore'
import type { SeAppContext } from '../edition'

function setup() {
  const managed = ref(false)
  const getSession = vi.fn().mockResolvedValue({
    user: 'alice@example.com', groups: ['dev'], isAdmin: false, groupsHash: 'h1',
  })
  const ctx = { scoutClient: { getSession }, oidcManaged: computed(() => managed.value) }
  const wrapper = mount(defineComponent({
    setup() {
      sessionAppSetup(ctx as unknown as SeAppContext)
      return {}
    },
    template: '<div />',
  }))
  return { wrapper, managed, getSession }
}

beforeEach(() => {
  setActivePinia(createPinia())
  edition.deployment = 'server'
  edition.oidcManaged = true
})

describe('sessionAppSetup', () => {
  test('sets the anonymous stand-in on mount, polls while oidcManaged, resets on unmount', async () => {
    const { wrapper, managed, getSession } = setup()
    const session = useSessionStore()
    expect(session.isAdmin).toBe(true) // the stand-in, before any answer
    expect(getSession).not.toHaveBeenCalled()

    managed.value = true
    await nextTick()
    await vi.waitFor(() => expect(session.user).toBe('alice@example.com'))
    expect(session.isAdmin).toBe(false)
    expect(session.serverSessionKnown).toBe(true)

    managed.value = false
    await nextTick()
    expect(session.user).toBe('')
    expect(session.isAdmin).toBe(true)

    wrapper.unmount()
    expect(session.isAdmin).toBeNull()
  })
})

describe('seIdentity', () => {
  test('perUser follows the deployment, the rest the session', () => {
    const session = useSessionStore()
    session.user = 'alice@example.com'
    session.groups = ['dev']
    session.isAdmin = false
    session.serverSessionKnown = true
    expect(seIdentity()).toEqual({ perUser: true, user: 'alice@example.com', groups: ['dev'], groupsNote: '', isAdmin: false, known: true })
    // Groups an administrator set through a UserGroups object.
    session.groupsFromObject = true
    expect(seIdentity().groupsNote).toBe(GROUPS_FROM_OBJECT_NOTE)

    edition.oidcManaged = false
    expect(seIdentity().perUser).toBe(false)
    edition.deployment = null
    expect(seIdentity().perUser).toBeNull()
  })
})
