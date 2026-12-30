/**
 * clusterVisibilityStore.ts — state of the /admin/visibility page:
 * the admin view of the cluster visibility policy and its writes.
 *
 * - `available` only decides whether the UI offers the page: an OIDC admin on
 *   VorPilot Server, with agents or without (useAgentOnboarding
 *   `visibilityOffered`). Scout enforces admin on every call
 *   regardless.
 * - Every write is compare-and-swap on the revision of the last read. After
 *   any write, successful or Aborted, the whole view is read again instead of
 *   patching one row: a member and its orphan share the cluster id, and other
 *   admins may have changed other rows meanwhile.
 * - One write at a time; a read that lands after `reset()` (page left) or after
 *   a newer read is dropped by a generation counter.
 * - A bulk write changes many clusters in one CAS write; after
 *   its conflict the result lists the targeted rows that changed meanwhile.
 * - The hub-wide default comes with the view; undefined on an
 *   older Scout, which has none.
 */
import { defineStore } from 'pinia'
import { computed, ref, shallowRef } from 'vue'
import { Code, ConnectError } from '@connectrpc/connect'
import { useScoutClient } from '@/services/scoutClient'
import { useAgentOnboarding } from '@/enterprise/composables/useAgentOnboarding'
import {
  MAX_BULK_VISIBILITY_CLUSTERS, validateVisibilityPolicy, visibilityEntryLabel, visibilityErrorText, visibilityRowKey,
} from '@/enterprise/lib/clusterVisibility'
import { validateKubectlRule } from '@/enterprise/lib/kubectlPolicy'
import type {
  ClusterVisibilityDefault, ClusterVisibilityEntry, ClusterVisibilityPolicy,
} from '@/enterprise/services/adapters/types-visibility'
import type { KubectlRule } from '@/enterprise/services/adapters/types-kube-access'

/** Outcome of a write; `error` is English text ready for the dialog. */
export interface VisibilityWriteResult {
  ok: boolean
  error?: string
  /** The revision moved: the view was re-read, the change was not applied. */
  conflict?: boolean
  /**
   * After a conflict of a bulk write: the labels of the targeted rows that
   * changed meanwhile (policy, source, appeared or gone).
   */
  changed?: string[]
}

/** What a conflict compares per row: everything the table shows. */
function rowState(row: ClusterVisibilityEntry): string {
  return JSON.stringify([row.policy.mode, row.policy.groups, row.explicit, row.invalid])
}

export const useClusterVisibilityStore = defineStore('clusterVisibility', () => {
  const client = useScoutClient()
  const { visibilityOffered } = useAgentOnboarding()

  const available = computed(() => visibilityOffered.value && !!client.visibility)

  const rows = shallowRef<ClusterVisibilityEntry[]>([])
  const defaultPolicy = shallowRef<ClusterVisibilityDefault | undefined>(undefined)
  const revision = ref('')
  /** True once a read succeeded since the last reset(). */
  const loaded = ref(false)
  const loading = ref(false)
  const loadError = ref<string | null>(null)
  const saving = ref(false)

  // Bumped by every load(): a read that lands after a newer one is dropped.
  let generation = 0
  // Bumped only by reset(): a write's re-read is skipped only when the page
  // was left, never because another read started meanwhile.
  let epoch = 0

  async function load(): Promise<void> {
    if (!client.visibility) return
    const started = ++generation
    loading.value = true
    try {
      const view = await client.visibility.get()
      if (started !== generation) return
      rows.value = view.clusters
      defaultPolicy.value = view.defaultPolicy
      revision.value = view.revision
      loaded.value = true
      loadError.value = null
    } catch (err) {
      if (started === generation) loadError.value = visibilityErrorText(err)
    } finally {
      if (started === generation) loading.value = false
    }
  }

  async function write(
    run: (expectedRevision: string) => Promise<string>,
    errorText: (err: unknown) => string = visibilityErrorText,
  ): Promise<VisibilityWriteResult> {
    if (!client.visibility) return { ok: false, error: 'Cluster visibility is not available.' }
    if (saving.value) return { ok: false, error: 'Another change is still being saved.' }
    saving.value = true
    // A page left during the write (reset()) must not be refilled by the re-read.
    // A read that started during the write may carry the old view: this
    // re-read supersedes it (load() bumps the generation).
    const started = epoch
    try {
      // The new revision comes with the rows it belongs to, from load(). On its
      // own it would let a change based on the old rows pass as current when
      // the re-read fails: the next write is a conflict instead.
      await run(revision.value)
      if (started === epoch) await load()
      return { ok: true }
    } catch (err) {
      const conflict = err instanceof ConnectError && err.code === Code.Aborted
      // Re-read on every failure: a conflict needs the current document, and
      // NotFound / FailedPrecondition mean the shown view is already stale.
      if (started === epoch) await load()
      return { ok: false, conflict, error: errorText(err) }
    } finally {
      saving.value = false
    }
  }

  /**
   * A bulk write: on a conflict, also which of the targeted rows changed
   * meanwhile, so the admin sees what to review before applying again.
   */
  async function writeMany(clusterIds: string[], run: (expectedRevision: string) => Promise<string>): Promise<VisibilityWriteResult> {
    if (clusterIds.length > MAX_BULK_VISIBILITY_CLUSTERS) {
      return { ok: false, error: `At most ${MAX_BULK_VISIBILITY_CLUSTERS} clusters can be changed at once.` }
    }
    // Per cluster id: a member and its orphan share it, and a member that
    // became an orphan is one change, named once.
    const targets = new Set(clusterIds)
    const targeted = () => {
      const byId = new Map<string, ClusterVisibilityEntry[]>()
      for (const row of rows.value) {
        if (targets.has(row.clusterId)) byId.set(row.clusterId, [...(byId.get(row.clusterId) ?? []), row])
      }
      return byId
    }
    const state = (group: ClusterVisibilityEntry[] | undefined) =>
      JSON.stringify((group ?? []).map(r => [visibilityRowKey(r), rowState(r)]).sort())
    const label = (group: ClusterVisibilityEntry[]) => visibilityEntryLabel(group.find(r => !r.orphan) ?? group[0])
    const before = targeted()
    // Scout's NotFound names the ids that left the catalog: keep its text.
    const result = await write(run, err =>
      err instanceof ConnectError && err.code === Code.NotFound ? err.rawMessage || err.message : visibilityErrorText(err))
    if (!result.conflict) return result
    const after = targeted()
    const changed: string[] = []
    for (const id of clusterIds) {
      if (state(before.get(id)) === state(after.get(id))) continue
      const group = before.get(id)?.length ? before.get(id)! : after.get(id)
      changed.push(group?.length ? label(group) : id)
    }
    return { ...result, changed }
  }

  /** Sets the policy of a catalog member; validated here, re-validated by Scout. */
  async function setPolicy(clusterId: string, policy: ClusterVisibilityPolicy): Promise<VisibilityWriteResult> {
    const invalid = validateVisibilityPolicy(policy)
    if (invalid) return { ok: false, error: invalid }
    const visibility = client.visibility
    return write(expected => visibility!.set(clusterId, policy, expected))
  }

  /** Of the ids, those the rows show as orphans alone: their cluster is gone. */
  function goneOf(clusterIds: string[]): string[] {
    const members = new Set(rows.value.filter(r => !r.orphan).map(r => r.clusterId))
    const orphans = new Set(rows.value.filter(r => r.orphan).map(r => r.clusterId))
    return clusterIds.filter(id => orphans.has(id) && !members.has(id))
  }

  /** Removes the entry of a member (back to the default) or an orphan. */
  async function resetToDefault(clusterId: string): Promise<VisibilityWriteResult> {
    const visibility = client.visibility
    const gone = goneOf([clusterId]).length > 0
    return write(expected => visibility!.reset(clusterId, expected, gone))
  }

  /** One policy for many members in one write; validated here, re-validated by Scout. */
  async function setPolicyMany(clusterIds: string[], policy: ClusterVisibilityPolicy): Promise<VisibilityWriteResult> {
    const invalid = validateVisibilityPolicy(policy)
    if (invalid) return { ok: false, error: invalid }
    if (clusterIds.length === 0) return { ok: false, error: 'Select at least one cluster.' }
    const visibility = client.visibility
    return writeMany(clusterIds, expected => visibility!.setMany(clusterIds, policy, expected))
  }

  /** Resets many clusters (members and orphans) in one write. */
  async function resetManyToDefault(clusterIds: string[]): Promise<VisibilityWriteResult> {
    if (clusterIds.length === 0) return { ok: false, error: 'Select at least one cluster.' }
    const visibility = client.visibility
    const gone = goneOf(clusterIds)
    return writeMany(clusterIds, expected => visibility!.resetMany(clusterIds, expected, gone))
  }

  /**
   * The default of every cluster without a policy of its own (null: back to
   * the built-in one) and, when given, the kubectl rule of those without one
   * of theirs — one write. `basedOn` is the revision the admin was shown the
   * consequences of; anything newer is a conflict, also when this store has
   * read it meanwhile.
   */
  async function setDefault(
    policy: ClusterVisibilityPolicy | null, kubectlRule: KubectlRule | undefined, basedOn: string,
  ): Promise<VisibilityWriteResult> {
    const invalid = (policy && validateVisibilityPolicy(policy)) ?? (kubectlRule ? validateKubectlRule(kubectlRule) : null)
    if (invalid) return { ok: false, error: invalid }
    const visibility = client.visibility
    return write(() => visibility!.setDefault(policy, kubectlRule, basedOn), err =>
      err instanceof ConnectError && err.code === Code.Unimplemented
        ? 'The hub is still running an older version. Try again when its update is finished.'
        : visibilityErrorText(err))
  }

  /** Drop the view when the page is left; a read in flight is ignored. */
  function reset(): void {
    generation++
    epoch++
    rows.value = []
    defaultPolicy.value = undefined
    revision.value = ''
    loaded.value = false
    loading.value = false
    loadError.value = null
  }

  return {
    available, rows, defaultPolicy, revision, loaded, loading, loadError, saving,
    load, setPolicy, resetToDefault, setPolicyMany, resetManyToDefault, setDefault, reset,
  }
})
