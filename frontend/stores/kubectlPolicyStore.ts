/**
 * kubectlPolicyStore.ts — the admin side of kubectl access through the hub:
 * the kubectl policy, every user's tokens, lease resets and
 * extensions, and each user's lease renewal, one user or
 * many at once. Used by
 * the kubectl column and field of Cluster visibility and by the "kubectl
 * access" tab of the Admins area.
 *
 * - `available`: an OIDC admin on VorPilot Server (the visibility gate)
 *   on a hub that answers; Unimplemented or FailedPrecondition (kubectl access
 *   off) set `absent`, and the UI explains instead of offering edits.
 * - The policy shares its revision with the visibility policy (one document).
 *   A cluster's rule is a read-modify-write of the freshest policy, so another
 *   admin's other changes are kept; the tab's form replaces the policy this store
 *   read last, which it follows, and reports a conflict when that one moved.
 * - One write at a time; after any write the policy is read again. A read that
 *   lands after `reset()` (page left) or after a newer read is dropped.
 */
import { defineStore } from 'pinia'
import { computed, ref, shallowRef } from 'vue'
import { Code, ConnectError } from '@connectrpc/connect'
import { useScoutClient } from '@/services/scoutClient'
import { useAgentOnboarding } from '@/enterprise/composables/useAgentOnboarding'
import {
  isKubeAccessAbsent, kubectlErrorText, kubectlRowKey, validateKubectlRule, validateKubectlSettings,
} from '@/enterprise/lib/kubectlPolicy'
import type {
  KubeLeaseRenewal, KubeLeaseResetTarget, KubeToken, KubectlClusterRow, KubectlPolicy, KubectlRule,
} from '@/enterprise/services/adapters/types-kube-access'

/** The key of a user in the lease renewal entries: trimmed, lower case (as Scout stores it). */
export function normalizeKubeUser(user: string): string {
  return user.trim().toLowerCase()
}

export interface KubectlWriteResult {
  ok: boolean
  error?: string
  /** The revision moved: the policy was re-read, the change was not applied. */
  conflict?: boolean
}

export { kubectlRowKey }

export const useKubectlPolicyStore = defineStore('kubectlPolicy', () => {
  const client = useScoutClient()
  const { visibilityOffered } = useAgentOnboarding()

  const absent = ref(false)
  const available = computed(() => visibilityOffered.value && !!client.kubeAccess && !absent.value)

  const revision = ref('')
  const policy = shallowRef<KubectlPolicy | null>(null)
  /** The longest lease the hub gives now, whatever the policy says; 0 = the policy's. */
  const leaseCapHours = ref(0)
  /** The stored rules cannot be read; `policy` is the defaults (KubectlPolicyView). */
  const unreadable = ref(false)
  const rows = shallowRef<KubectlClusterRow[]>([])
  const tokens = shallowRef<KubeToken[]>([])
  const loaded = ref(false)
  const loading = ref(false)
  const loadError = ref<string | null>(null)
  const saving = ref(false)

  const rowsByKey = computed(() => new Map(rows.value.map(row => [kubectlRowKey(row.provider, row.clusterId), row])))

  // Bumped by every load(): a read that lands after a newer one is dropped.
  let generation = 0
  // Bumped only by reset(): a write's re-read is skipped only when the page
  // was left, never because another read started meanwhile.
  let epoch = 0

  async function load(withTokens = false): Promise<void> {
    if (!visibilityOffered.value || !client.kubeAccess || absent.value) return
    const started = ++generation
    loading.value = true
    try {
      const [view, all] = await Promise.all([
        client.kubeAccess.getPolicy(),
        withTokens ? client.kubeAccess.listTokens() : Promise.resolve(null),
      ])
      if (started !== generation) return
      revision.value = view.revision
      policy.value = view.policy
      leaseCapHours.value = view.leaseCapHours ?? 0
      unreadable.value = view.unreadable ?? false
      rows.value = view.clusters
      if (all) tokens.value = all
      loaded.value = true
      loadError.value = null
    } catch (err) {
      if (started !== generation) return
      if (isKubeAccessAbsent(err)) absent.value = true
      else loadError.value = kubectlErrorText(err)
    } finally {
      if (started === generation) loading.value = false
    }
  }

  async function write(run: () => Promise<unknown>, reloadTokens = false): Promise<KubectlWriteResult> {
    if (!client.kubeAccess) return { ok: false, error: 'kubectl access is not available.' }
    if (saving.value) return { ok: false, error: 'Another change is still being saved.' }
    saving.value = true
    const started = epoch
    try {
      await run()
      return { ok: true }
    } catch (err) {
      return { ok: false, conflict: err instanceof ConnectError && err.code === Code.Aborted, error: kubectlErrorText(err) }
    } finally {
      saving.value = false
      // Re-read on success and on failure: a conflict needs the current policy. A
      // read that started during the write may carry the old one: this supersedes it.
      if (started === epoch) await load(reloadTokens)
    }
  }

  /**
   * Replaces the expiries and prefix of the policy read last; the
   * defaults travel as read (they are edited with the default visibility, in
   * one write: clusterVisibilityStore.setDefault).
   */
  function savePolicy(next: KubectlPolicy): Promise<KubectlWriteResult> {
    const invalid = validateKubectlRule(next.directDefault) ?? validateKubectlRule(next.agentDefault) ?? validateKubectlSettings(next)
    if (invalid) return Promise.resolve({ ok: false, error: invalid })
    const expected = revision.value
    return write(() => client.kubeAccess!.setPolicy(next, expected))
  }

  /**
   * Sets one cluster's rule, or removes it (null: back to the default) — on
   * the freshest policy, so other admins' changes in between are kept.
   */
  function setClusterRule(clusterId: string, rule: KubectlRule | null): Promise<KubectlWriteResult> {
    return setClusterRules([clusterId], rule)
  }

  /**
   * One rule for many clusters (null: back to the default), in one write of
   * the freshest policy: all or nothing, and other admins' changes in
   * between are kept.
   */
  function setClusterRules(clusterIds: string[], rule: KubectlRule | null): Promise<KubectlWriteResult> {
    if (clusterIds.length === 0) return Promise.resolve({ ok: false, error: 'Select at least one cluster.' })
    if (rule) {
      const invalid = validateKubectlRule(rule)
      if (invalid) return Promise.resolve({ ok: false, error: invalid })
    }
    return write(async () => {
      const fresh = await client.kubeAccess!.getPolicy()
      const overrides = { ...fresh.policy.overrides }
      for (const clusterId of clusterIds) {
        if (rule) overrides[clusterId] = { mode: rule.mode, groups: [...rule.groups] }
        else delete overrides[clusterId]
      }
      await client.kubeAccess!.setPolicy({ ...fresh.policy, overrides }, fresh.revision)
    })
  }

  function resetLeases(target: KubeLeaseResetTarget): Promise<KubectlWriteResult> {
    return write(() => client.kubeAccess!.resetLeases(target), true)
  }

  /**
   * One action for each of users, one after another: every user is tried, and
   * the result names how many failed and the first reason.
   */
  async function forUsers(users: string[], action: (user: string) => Promise<unknown>): Promise<KubectlWriteResult> {
    if (users.length === 0) return { ok: false, error: 'Select at least one user.' }
    let summary: string | null = null
    const result = await write(async () => {
      let failed = 0
      let first: unknown = null
      for (const user of users) {
        try {
          await action(user)
        } catch (err) {
          failed++
          first ??= err
        }
      }
      if (failed > 0) summary = `${failed} of ${users.length} failed: ${kubectlErrorText(first)}`
    }, true)
    return summary ? { ok: false, error: summary } : result
  }

  /** The policy's full lease from now for each user, with the groups their lease has. */
  const extendLeases = (users: string[]) => forUsers(users, user => client.kubeAccess!.extendLease(user))
  const resetUserLeases = (users: string[]) => forUsers(users, user => client.kubeAccess!.resetLeases({ user }))
  const revokeUsersTokens = (users: string[]) => forUsers(users, user => client.kubeAccess!.revokeUserTokens(user))

  /**
   * Sets the lease renewal of users (null: back to the default) on the
   * freshest policy, in one write, so other admins' changes are kept.
   * Names are stored trimmed and in lower case.
   */
  function setUsersRenewal(users: string[], mode: KubeLeaseRenewal | null): Promise<KubectlWriteResult> {
    const keys = [...new Set(users.map(normalizeKubeUser).filter(Boolean))]
    if (keys.length === 0) return Promise.resolve({ ok: false, error: 'Select at least one user.' })
    return write(async () => {
      const fresh = await client.kubeAccess!.getPolicy()
      const entries = { ...fresh.policy.leaseRenewalUsers }
      for (const key of keys) {
        if (mode) entries[key] = mode
        else delete entries[key]
      }
      await client.kubeAccess!.setPolicy({ ...fresh.policy, leaseRenewalUsers: entries }, fresh.revision)
    }, true)
  }

  /** Drop the view when the page is left; a read in flight is ignored. */
  function reset(): void {
    generation++
    epoch++
    revision.value = ''
    policy.value = null
    unreadable.value = false
    rows.value = []
    tokens.value = []
    loaded.value = false
    loading.value = false
    loadError.value = null
  }

  return {
    available, absent, revision, policy, leaseCapHours, unreadable, rows, rowsByKey, tokens, loaded, loading, loadError, saving,
    load, savePolicy, setClusterRule, setClusterRules, resetLeases,
    extendLeases, resetUserLeases, revokeUsersTokens, setUsersRenewal, reset,
  }
})
