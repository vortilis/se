/**
 * userGroupsSignInStore.ts — the Admins area's "Sign-in" tab:
 * who may sign in on a hub with UserGroups, a default and per-user entries,
 * read and written over HubAdminService with compare-and-swap on the policy
 * document's revision. Every change writes at once from the freshest policy;
 * a policy that moved meanwhile is read again and the change answered with a
 * conflict, never overwritten. Scout refuses a change that would keep the
 * signed-in admin out; its text is shown as it comes.
 */
import { defineStore } from 'pinia'
import { ref, shallowRef } from 'vue'
import { Code, ConnectError } from '@connectrpc/connect'
import { useScoutClient } from '@/services/scoutClient'
import { hubErrorText } from '@/enterprise/lib/hubError'
import type { UserGroupsSignIn, UserGroupsSignInMode, UserGroupsSignInState } from '@/enterprise/services/adapters/types-admin'

export const SIGN_IN_CONFLICT_TEXT = 'Someone changed the sign-in policy meanwhile; it was read again. Make the change once more.'

/** The key of a user name, as Scout stores it: trimmed, lower case. */
export function normalizeSignInUser(user: string): string {
  return user.trim().toLowerCase()
}

/** English text of a failed call. */
export function signInErrorText(err: unknown): string {
  if (err instanceof ConnectError) {
    if (err.code === Code.Aborted) return SIGN_IN_CONFLICT_TEXT
    if (err.code === Code.PermissionDenied) return 'Only administrators can change who may sign in.'
  }
  const text = hubErrorText(err)
  return /[.!?]$/.test(text) ? text : `${text}.`
}

export const useUserGroupsSignInStore = defineStore('userGroupsSignIn', () => {
  const client = useScoutClient()

  const state = shallowRef<UserGroupsSignInState | null>(null)
  const loading = ref(false)
  const saving = ref(false)
  const error = ref<string | null>(null)

  async function load(): Promise<void> {
    if (!client.admin) {
      error.value = 'This hub has no Admins area.'
      return
    }
    loading.value = true
    try {
      state.value = await client.admin.getUserGroupsSignIn()
      error.value = null
    } catch (err) {
      error.value = signInErrorText(err)
    } finally {
      loading.value = false
    }
  }

  /** Writes change applied to the freshest policy; ok false keeps the reason in error. */
  async function write(change: (signIn: UserGroupsSignIn) => UserGroupsSignIn): Promise<{ ok: boolean; error?: string }> {
    if (!client.admin || saving.value) return { ok: false, error: 'A change is being saved.' }
    saving.value = true
    try {
      const fresh = await client.admin.getUserGroupsSignIn()
      state.value = fresh
      const next = change({ defaultMode: fresh.signIn.defaultMode, users: { ...fresh.signIn.users } })
      const revision = await client.admin.setUserGroupsSignIn(next, fresh.revision)
      // The section just written reads: whatever stood there before is gone.
      state.value = { ...fresh, revision, signIn: next, invalidSection: '' }
      error.value = null
      return { ok: true }
    } catch (err) {
      const text = signInErrorText(err)
      if (err instanceof ConnectError && err.code === Code.Aborted) await load()
      error.value = text
      return { ok: false, error: text }
    } finally {
      saving.value = false
    }
  }

  const setDefault = (mode: UserGroupsSignInMode) => write(signIn => ({ ...signIn, defaultMode: mode }))

  /** Sets user's own mode, or removes the entry with null. */
  const setUser = (user: string, mode: UserGroupsSignInMode | null) => write((signIn) => {
    const users = { ...signIn.users }
    const key = normalizeSignInUser(user)
    if (mode === null) delete users[key]
    else users[key] = mode
    return { ...signIn, users }
  })

  return { state, loading, saving, error, load, setDefault, setUser }
})
