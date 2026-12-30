/**
 * userGroupsSignIn.test.ts — the Sign-in tab: the adapter
 * maps the modes both ways; the store writes every change from the freshest
 * policy with its revision, names normalized, reads the policy again after a
 * conflict and shows Scout's reason for a refusal (a change that would keep
 * the admin out); the page explains UserGroups being off, saves the default
 * with its own button, says whether the admin has an object, lists the
 * users' own settings, and says when the stored section cannot be read.
 */
import { describe, it, expect, beforeEach, vi } from 'vitest'
import { mount, flushPromises } from '@vue/test-utils'
import { setActivePinia, createPinia } from 'pinia'
import { Code, ConnectError } from '@connectrpc/connect'
import { UserGroupsSignInMode as ProtoMode } from '@/enterprise/gen/scout/v1/hub_admin_pb.js'
import type { UserGroupsSignInState } from '@/enterprise/services/adapters/types-admin'

const state = vi.hoisted(() => {
  // eslint-disable-next-line @typescript-eslint/no-require-imports
  const vue = require('vue')
  return {
    onboarding: { visibilityOffered: vue.ref(true), resolving: vue.ref(false), offered: vue.ref(false) },
    get: vi.fn(),
    set: vi.fn(),
  }
})

vi.mock('@/enterprise/composables/useAgentOnboarding', () => ({ useAgentOnboarding: () => state.onboarding }))
vi.mock('@/services/scoutClient', () => ({
  useScoutClient: () => ({ admin: { getUserGroupsSignIn: state.get, setUserGroupsSignIn: state.set } }),
}))

import UserGroupsSignInPage from '../UserGroupsSignInPage.vue'
import { mapSignIn, toProtoSignInMode } from '@/enterprise/services/adapters/grpcWeb-admin'
import { SIGN_IN_CONFLICT_TEXT, useUserGroupsSignInStore } from '@/enterprise/stores/userGroupsSignInStore'

function answer(over: Partial<UserGroupsSignInState> = {}): UserGroupsSignInState {
  return {
    userGroupsEnabled: true, revision: '7', callerHasObject: false, invalidSection: '',
    signIn: { defaultMode: 'any', users: { 'breakglass@x': 'any' } }, ...over,
  }
}

describe('Sign-in adapter', () => {
  it('maps the modes both ways, UNSPECIFIED as any', () => {
    expect(mapSignIn({ defaultMode: ProtoMode.OBJECT_REQUIRED, users: { a: ProtoMode.ANY, b: ProtoMode.UNSPECIFIED } } as never))
      .toEqual({ defaultMode: 'object-required', users: { a: 'any', b: 'any' } })
    expect(mapSignIn(undefined)).toEqual({ defaultMode: 'any', users: {} })
    expect(toProtoSignInMode('object-required')).toBe(ProtoMode.OBJECT_REQUIRED)
    expect(toProtoSignInMode('any')).toBe(ProtoMode.ANY)
  })
})

describe('userGroupsSignInStore', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    state.get.mockReset()
    state.set.mockReset()
    state.get.mockResolvedValue(answer())
    state.set.mockResolvedValue('8')
  })

  it('writes a change from the freshest policy, the name normalized', async () => {
    const store = useUserGroupsSignInStore()
    expect((await store.setUser(' Alice@X ', 'object-required')).ok).toBe(true)
    expect(state.set).toHaveBeenCalledWith({ defaultMode: 'any', users: { 'breakglass@x': 'any', 'alice@x': 'object-required' } }, '7')
    expect(store.state?.revision).toBe('8')
    await store.setUser('breakglass@x', null)
    expect(state.set).toHaveBeenLastCalledWith({ defaultMode: 'any', users: {} }, '7')
  })

  it('reads the policy again after a conflict and shows a refusal as Scout says it', async () => {
    const store = useUserGroupsSignInStore()
    state.set.mockRejectedValueOnce(new ConnectError('moved', Code.Aborted))
    expect((await store.setDefault('object-required')).ok).toBe(false)
    expect(store.error).toBe(SIGN_IN_CONFLICT_TEXT)
    expect(state.get).toHaveBeenCalledTimes(2)

    state.set.mockRejectedValueOnce(new ConnectError('this would keep you out: you have no UserGroups object', Code.FailedPrecondition))
    const result = await store.setDefault('object-required')
    expect(result.error).toBe('This would keep you out: you have no UserGroups object.')
  })
})

describe('UserGroupsSignInPage', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    state.onboarding.visibilityOffered.value = true
    state.get.mockReset()
    state.set.mockReset()
    state.set.mockResolvedValue('8')
  })

  it('only explains UserGroups when they are off', async () => {
    state.get.mockResolvedValue(answer({ userGroupsEnabled: false }))
    const wrapper = mount(UserGroupsSignInPage, { attachTo: document.body })
    await flushPromises()
    expect(wrapper.find('[data-testid="sign-in-off"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="sign-in-default"]').exists()).toBe(false)
  })

  it('saves the default with its button, and lists the users and whether the admin has an object', async () => {
    state.get.mockResolvedValue(answer())
    const wrapper = mount(UserGroupsSignInPage, { attachTo: document.body })
    await flushPromises()
    expect(wrapper.get('[data-testid="sign-in-caller"]').text()).toContain('You have no UserGroups object')
    expect(wrapper.get('[data-testid="sign-in-user-breakglass@x"]').text()).toContain('Signs in without an object')
    const save = wrapper.get('[data-testid="sign-in-default-save"]')
    expect(save.attributes('disabled')).toBeDefined()
    await wrapper.get('#sign-in-object-required').trigger('click')
    expect(save.attributes('disabled')).toBeUndefined()
    await save.trigger('click')
    await flushPromises()
    expect(state.set).toHaveBeenCalledWith({ defaultMode: 'object-required', users: { 'breakglass@x': 'any' } }, '7')
    expect(wrapper.find('[data-testid="sign-in-invalid"]').exists()).toBe(false)
  })

  it('reads the policy again on every visit', async () => {
    state.get.mockResolvedValue(answer())
    mount(UserGroupsSignInPage, { attachTo: document.body }).unmount()
    await flushPromises()
    state.get.mockResolvedValue(answer({ invalidSection: 'changed meanwhile' }))
    const wrapper = mount(UserGroupsSignInPage, { attachTo: document.body })
    await flushPromises()
    expect(state.get).toHaveBeenCalledTimes(2)
    expect(wrapper.find('[data-testid="sign-in-invalid"]').exists()).toBe(true)
  })

  it('says a stored section that cannot be read keeps users out, and saves over it as it stands', async () => {
    state.get.mockResolvedValue(answer({ invalidSection: 'invalid sign-in policy: unknown field "bogus"', signIn: { defaultMode: 'any', users: {} } }))
    const wrapper = mount(UserGroupsSignInPage, { attachTo: document.body })
    await flushPromises()
    expect(wrapper.get('[data-testid="sign-in-invalid"]').text()).toContain('everyone without a UserGroups object is kept out')
    const save = wrapper.get('[data-testid="sign-in-default-save"]')
    expect(save.attributes('disabled')).toBeUndefined()
    await save.trigger('click')
    await flushPromises()
    expect(state.set).toHaveBeenCalledWith({ defaultMode: 'any', users: {} }, '7')
    // The section written reads: the banner goes, Save waits for a change again.
    expect(wrapper.find('[data-testid="sign-in-invalid"]').exists()).toBe(false)
    expect(save.attributes('disabled')).toBeDefined()
  })
})
