<script setup lang="ts">
/**
 * ClusterVisibilityPage — the Cluster visibility tab of the Admins area
 * (/admin/visibility), the admin view of the cluster visibility
 * policy: who sees each kubeconfig and agent cluster of the
 * catalog, set or reset one cluster, reset orphaned entries.
 *
 * Offered to an OIDC admin of VorPilot Server, with agents or without
 * (clusterVisibilityStore.available); Scout enforces admin on every
 * call regardless. The route guard sends a known non-admin
 * home; while the session or the server config is loading the page says so.
 * Back and the title belong to the Admins area (AdminAreaPage); this tab keeps
 * only Refresh.
 *
 * The view is read on entry, after every write (by the store), on Refresh and
 * whenever the catalog gains or loses a cluster, so a new or removed cluster
 * shows up without a manual Refresh. It is dropped when the page is left.
 *
 * On a hub with kubectl access the kubectl policy is read with it:
 * the table gets a kubectl column and the edit dialog a kubectl field.
 *
 * Bulk changes: the rows can be filtered by name or id and
 * by connection, and selected — one by one or every row shown. The selection
 * survives the filter (the bar says how many selected rows it hides) and
 * keeps only rows that still exist after a re-read. "Set visibility…" opens
 * one policy for all selected members; orphans can only be reset. On a hub
 * with kubectl access "Set kubectl…" gives them one kubectl rule (or back to
 * the default). "Reset to default" takes a second click. Each is one write, all
 * or nothing.
 *
 * The card on top is the hub-wide default: who sees, and has
 * kubectl on, every cluster without a rule of its own. An older Scout has no
 * such default and the card is not shown.
 */
import { computed, onMounted, onUnmounted, ref, shallowRef, watch } from 'vue'
import { useDebounceFn } from '@vueuse/core'
import { Loader2, RefreshCw } from 'lucide-vue-next'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { useAgentOnboarding } from '@/enterprise/composables/useAgentOnboarding'
import { useNotifications } from '@/composables/useNotifications'
import { useClustersStore } from '@/stores/clustersStore'
import { useClusterVisibilityStore } from '@/enterprise/stores/clusterVisibilityStore'
import { useKubectlPolicyStore } from '@/enterprise/stores/kubectlPolicyStore'
import { MAX_BULK_VISIBILITY_CLUSTERS, visibilityEntryLabel, visibilityRowKey } from '@/enterprise/lib/clusterVisibility'
import { defaultVisibilityText } from '@/enterprise/lib/defaultAccess'
import { KUBECTL_UNREADABLE_TEXT, kubectlDefaultsText } from '@/enterprise/lib/kubectlPolicy'
import type { ClusterVisibilityEntry } from '@/enterprise/services/adapters/types-visibility'
import VisibilityTable from './components/VisibilityTable.vue'
import EditVisibilityDialog from './components/EditVisibilityDialog.vue'
import BulkVisibilityDialog from './components/BulkVisibilityDialog.vue'
import BulkKubectlDialog from './components/BulkKubectlDialog.vue'
import DefaultAccessDialog from './components/DefaultAccessDialog.vue'

const visibility = useClusterVisibilityStore()
const kubectl = useKubectlPolicyStore()
const kubectlRows = computed(() => (kubectl.available && kubectl.loaded ? kubectl.rowsByKey : undefined))

function loadAll(): void {
  void visibility.load()
  void kubectl.load()
}
const clustersStore = useClustersStore()
const { resolving } = useAgentOnboarding()
const { error: showError } = useNotifications()

const defaultOpen = ref(false)
const kubectlDefaultText = computed(() =>
  kubectlRows.value && kubectl.policy ? kubectlDefaultsText(kubectl.policy, { direct: true, agent: true }) : null)

const editing = ref<ClusterVisibilityEntry | null>(null)
const editOpen = ref(false)

// The edited row follows the view: after a conflict the store re-reads it and
// the dialog shows the current policy of the same member.
const editingRow = computed(() =>
  editing.value
    ? visibility.rows.find(r => !r.orphan && r.clusterId === editing.value!.clusterId) ?? editing.value
    : null,
)

function openEdit(entry: ClusterVisibilityEntry): void {
  editing.value = entry
  editOpen.value = true
}

async function resetOrphan(entry: ClusterVisibilityEntry): Promise<void> {
  const result = await visibility.resetToDefault(entry.clusterId)
  if (!result.ok) showError('Reset failed', result.error ?? 'The entry was not removed.')
}

// --- Filter --------------------------------------------------------------
type ConnectionFilter = 'all' | 'direct' | 'agent'
const CONNECTION_FILTERS: { value: ConnectionFilter; label: string }[] = [
  { value: 'all', label: 'All' },
  { value: 'direct', label: 'Direct' },
  { value: 'agent', label: 'Agent' },
]
const query = ref('')
const connection = ref<ConnectionFilter>('all')

const shownRows = computed(() => {
  const q = query.value.trim().toLowerCase()
  return visibility.rows.filter((row) => {
    const agent = row.provider === 'CLUSTER_PROVIDER_REMOTE'
    if ((connection.value === 'agent' && !agent) || (connection.value === 'direct' && agent)) return false
    return !q || visibilityEntryLabel(row).toLowerCase().includes(q) || row.clusterId.toLowerCase().includes(q)
  })
})

// --- Selection -----------------------------------------------------------
const selected = shallowRef(new Set<string>())
const selectedRows = computed(() => visibility.rows.filter(r => selected.value.has(visibilityRowKey(r))))
const hiddenSelected = computed(() => {
  const shown = new Set(shownRows.value.map(visibilityRowKey))
  return selectedRows.value.filter(r => !shown.has(visibilityRowKey(r))).length
})
const selectionHasOrphan = computed(() => selectedRows.value.some(r => r.orphan))
// A member and its orphan share the id: one reset removes the entry.
const selectedIds = computed(() => [...new Set(selectedRows.value.map(r => r.clusterId))])
const overLimit = computed(() => selectedIds.value.length > MAX_BULK_VISIBILITY_CLUSTERS)
const bulkOpen = ref(false)
const kubectlOpen = ref(false)
const confirmReset = ref(false)
let confirmTimer: ReturnType<typeof setTimeout> | null = null

// Rows that are gone after a re-read leave the selection.
watch(() => visibility.rows, (rows) => {
  const keys = new Set(rows.map(visibilityRowKey))
  const kept = [...selected.value].filter(key => keys.has(key))
  if (kept.length !== selected.value.size) selected.value = new Set(kept)
})
function disarmReset(): void {
  if (confirmTimer) clearTimeout(confirmTimer)
  confirmTimer = null
  confirmReset.value = false
}
watch(selected, disarmReset)
onUnmounted(disarmReset)

function select(entry: ClusterVisibilityEntry, on: boolean): void {
  const next = new Set(selected.value)
  if (on) next.add(visibilityRowKey(entry))
  else next.delete(visibilityRowKey(entry))
  selected.value = next
}

function selectAll(on: boolean): void {
  const next = new Set(selected.value)
  for (const row of shownRows.value) {
    if (on) next.add(visibilityRowKey(row))
    else next.delete(visibilityRowKey(row))
  }
  selected.value = next
}

function clearSelection(): void {
  selected.value = new Set()
}

async function resetSelected(): Promise<void> {
  if (!confirmReset.value) {
    confirmReset.value = true
    // Like an orphan's own Reset: the armed button falls back after 4 s.
    confirmTimer = setTimeout(disarmReset, 4000)
    return
  }
  disarmReset()
  const result = await visibility.resetManyToDefault(selectedIds.value)
  if (result.ok) {
    clearSelection()
    return
  }
  const changed = result.changed?.length ? ` Changed meanwhile: ${result.changed.join(', ')}.` : ''
  showError('Reset failed', `${result.error ?? 'Nothing was reset.'}${changed}`)
}

let started = false
function start(): void {
  if (started || !visibility.available) return
  started = true
  loadAll()
}

function stop(): void {
  if (!started) return
  started = false
  visibility.reset()
  kubectl.reset()
  clearSelection()
}

// Membership of the catalog, not its statuses: a status change does not move
// the policy view. Bursts (a reconnect replacing the list) collapse into one read.
const reloadForCatalog = useDebounceFn(() => {
  if (started) loadAll()
}, 500)
watch(() => clustersStore.clusters.map(c => c.context).join('\n'), () => { void reloadForCatalog() })

onMounted(start)
watch(() => visibility.available, (available) => (available ? start() : stop()))
onUnmounted(stop)
</script>

<template>
  <div class="flex h-full flex-col overflow-hidden bg-background">
    <div v-if="visibility.available" class="flex items-center justify-end gap-3 px-4 pt-3">
      <Button
        size="sm"
        variant="outline"
        :disabled="visibility.loading"
        @click="loadAll()"
      >
        <RefreshCw class="mr-1 size-4" :class="{ 'animate-spin': visibility.loading }" />
        Refresh
      </Button>
    </div>

    <div
      v-if="!visibility.available && resolving"
      class="flex items-center gap-2 p-6 text-sm text-muted-foreground"
      data-testid="visibility-page-loading"
    >
      <Loader2 class="size-4 animate-spin" />
      Loading…
    </div>
    <div v-else-if="!visibility.available" class="p-6 text-sm text-muted-foreground">
      Cluster visibility is managed by the hub's administrators.
    </div>

    <div v-else class="flex-1 space-y-4 overflow-y-auto p-4">
      <p class="text-sm text-muted-foreground">
        Choose who sees each cluster and can reach it through VorPilot. A hidden cluster disappears from that
        user's lists and cannot be opened. Visibility does not change Kubernetes permissions — those still
        come from RBAC. Admins always see every cluster.
      </p>
      <p
        v-if="visibility.loadError"
        class="rounded-md border border-destructive/50 bg-destructive/5 px-3 py-2 text-sm"
        data-testid="visibility-load-error"
      >
        {{ visibility.loadError }}
      </p>
      <p
        v-if="kubectl.available && kubectl.loadError"
        class="rounded-md border border-status-warning/50 bg-status-warning/5 px-3 py-2 text-sm"
        data-testid="kubectl-load-error"
      >
        kubectl rules are not shown: {{ kubectl.loadError }}
      </p>
      <p
        v-if="kubectlRows && kubectl.unreadable"
        class="rounded-md border border-destructive/50 bg-destructive/5 px-3 py-2 text-sm"
        data-testid="kubectl-unreadable"
      >
        {{ KUBECTL_UNREADABLE_TEXT }}
      </p>
      <div v-if="!visibility.loaded && visibility.loading" class="flex items-center gap-2 text-sm text-muted-foreground">
        <Loader2 class="size-4 animate-spin" />
        Loading the policy…
      </div>
      <template v-else-if="visibility.loaded">
        <div v-if="visibility.defaultPolicy" class="flex items-start gap-3 rounded-lg border bg-card p-3" data-testid="visibility-default">
          <div class="min-w-0 flex-1 space-y-1 text-sm">
            <p class="font-semibold">Default access</p>
            <p class="text-muted-foreground">Clusters without a rule of their own, new ones included.</p>
            <p v-if="visibility.defaultPolicy.invalid" class="text-status-warning">
              The stored default cannot be read: only admins see these clusters. Set it again.
            </p>
            <p v-else><span class="text-muted-foreground">Visible to:</span> {{ defaultVisibilityText(visibility.defaultPolicy) }}</p>
            <p v-if="kubectlDefaultText"><span class="text-muted-foreground">kubectl:</span> {{ kubectlDefaultText }}</p>
          </div>
          <Button
            size="sm"
            variant="outline"
            :disabled="visibility.saving || kubectl.saving"
            data-testid="visibility-default-edit"
            @click="defaultOpen = true"
          >
            Edit
          </Button>
        </div>

        <div class="flex flex-wrap items-center gap-2">
          <Input
            v-model="query"
            class="h-8 max-w-xs text-sm"
            placeholder="Filter by name or ID"
            aria-label="Filter clusters"
            data-testid="visibility-filter"
          />
          <div class="flex overflow-hidden rounded-md border text-xs" role="group" aria-label="Connection">
            <button
              v-for="option in CONNECTION_FILTERS"
              :key="option.value"
              type="button"
              class="px-2.5 py-1.5"
              :class="connection === option.value ? 'bg-muted font-medium' : 'text-muted-foreground hover:bg-muted/50'"
              :aria-pressed="connection === option.value"
              :data-testid="`visibility-connection-${option.value}`"
              @click="connection = option.value"
            >{{ option.label }}</button>
          </div>
        </div>

        <div
          v-if="selected.size > 0"
          class="flex flex-wrap items-center gap-2 rounded-md border bg-muted/30 px-3 py-2 text-sm"
          data-testid="visibility-bulk-bar"
        >
          <span>
            {{ selected.size }} selected<template v-if="hiddenSelected > 0">, {{ hiddenSelected }} hidden by the filter</template>
          </span>
          <Button
            size="sm"
            variant="outline"
            :disabled="visibility.saving || selectionHasOrphan || overLimit"
            :title="selectionHasOrphan ? 'Orphan entries can only be reset.' : undefined"
            data-testid="visibility-bulk-set"
            @click="bulkOpen = true"
          >
            Set visibility…
          </Button>
          <Button
            v-if="kubectlRows"
            size="sm"
            variant="outline"
            :disabled="visibility.saving || kubectl.saving || selectionHasOrphan || overLimit"
            :title="selectionHasOrphan ? 'Orphan entries have no kubectl rule.' : undefined"
            data-testid="visibility-bulk-kubectl"
            @click="kubectlOpen = true"
          >
            Set kubectl…
          </Button>
          <Button
            size="sm"
            :variant="confirmReset ? 'destructive' : 'outline'"
            :disabled="visibility.saving || overLimit"
            data-testid="visibility-bulk-reset"
            @click="resetSelected"
          >
            {{ confirmReset ? `Confirm: reset ${selectedIds.length} to default` : 'Reset to default' }}
          </Button>
          <Button size="sm" variant="ghost" :disabled="visibility.saving" @click="clearSelection">Clear selection</Button>
          <span v-if="overLimit" class="text-xs text-status-warning" data-testid="visibility-bulk-limit">
            At most {{ MAX_BULK_VISIBILITY_CLUSTERS }} clusters can be changed at once: narrow the filter.
          </span>
        </div>

        <VisibilityTable
          :rows="shownRows"
          :busy="visibility.saving || kubectl.saving"
          :kubectl="kubectlRows"
          :selected="selected"
          @edit="openEdit"
          @reset="resetOrphan"
          @select="select"
          @select-all="selectAll"
        >
          <template v-if="visibility.rows.length > 0" #empty>No cluster matches the filter.</template>
        </VisibilityTable>
      </template>
    </div>

    <DefaultAccessDialog v-if="visibility.defaultPolicy" v-model:open="defaultOpen" />
    <EditVisibilityDialog v-model:open="editOpen" :entry="editingRow" />
    <BulkVisibilityDialog v-model:open="bulkOpen" :entries="selectedRows" @applied="clearSelection" />
    <BulkKubectlDialog v-if="kubectlRows" v-model:open="kubectlOpen" :entries="selectedRows" @applied="clearSelection" />
  </div>
</template>
