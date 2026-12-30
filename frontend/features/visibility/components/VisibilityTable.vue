<script setup lang="ts">
/**
 * VisibilityTable — the rows of the cluster visibility policy on /admin/visibility:
 * who sees each catalog member, whether that comes from a
 * set entry or the default, and the entries Scout flags. A member opens the
 * edit dialog; an orphan (an entry that applies to no member, listed next to
 * the member with the same id) can only be reset, with a second click to
 * confirm. The page filters the rows; the order is Scout's.
 *
 * With `kubectl` (a hub with kubectl access) a column shows who may
 * use kubectl on each member: its own rule or the default, or "Not supported"
 * for a direct cluster kubectl cannot serve, with the reason on hover. An
 * orphan shows the rule its cluster left.
 *
 * With `selected` (row keys) a first column selects rows for
 * a bulk change; the header box selects or clears every row shown.
 */
import { computed, onUnmounted, ref } from 'vue'
import { Network, Server } from 'lucide-vue-next'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { visibilityEntryLabel, visibilityModeLabel, visibilityRowKey } from '@/enterprise/lib/clusterVisibility'
import { kubectlModeLabel, kubectlRuleText } from '@/enterprise/lib/kubectlPolicy'
import { kubectlRowKey } from '@/enterprise/stores/kubectlPolicyStore'
import type { ClusterVisibilityEntry } from '@/enterprise/services/adapters/types-visibility'
import type { KubectlClusterRow } from '@/enterprise/services/adapters/types-kube-access'

const props = defineProps<{
  rows: ClusterVisibilityEntry[]
  /** A write is in flight: actions are disabled. */
  busy: boolean
  /** kubectl rules by kubectlRowKey; absent where kubectl access is not available. */
  kubectl?: Map<string, KubectlClusterRow>
  /** Selected row keys (visibilityRowKey); absent: no selection column. */
  selected?: Set<string>
}>()

const columns = computed(() => 5 + (props.kubectl ? 1 : 0) + (props.selected ? 1 : 0))
const allState = computed<boolean | 'indeterminate'>(() => {
  const selected = props.selected
  if (!selected || props.rows.length === 0) return false
  const count = props.rows.filter(r => selected.has(visibilityRowKey(r))).length
  if (count === 0) return false
  return count === props.rows.length ? true : 'indeterminate'
})

function kubectlRow(entry: ClusterVisibilityEntry): KubectlClusterRow | undefined {
  return entry.orphan ? undefined : props.kubectl?.get(kubectlRowKey(entry.provider, entry.clusterId))
}

const emit = defineEmits<{
  edit: [entry: ClusterVisibilityEntry]
  reset: [entry: ClusterVisibilityEntry]
  select: [entry: ClusterVisibilityEntry, on: boolean]
  /** Select (true) or clear (false) every row shown. */
  selectAll: [on: boolean]
}>()

/** Row key of an orphan whose Reset waits for the confirming click. */
const confirming = ref<string | null>(null)
let confirmTimer: ReturnType<typeof setTimeout> | null = null

function clearConfirm(): void {
  if (confirmTimer) clearTimeout(confirmTimer)
  confirmTimer = null
  confirming.value = null
}

function resetOrphan(entry: ClusterVisibilityEntry): void {
  const key = visibilityRowKey(entry)
  if (confirming.value !== key) {
    clearConfirm()
    confirming.value = key
    confirmTimer = setTimeout(clearConfirm, 4000)
    return
  }
  clearConfirm()
  emit('reset', entry)
}

onUnmounted(clearConfirm)

function isAgent(entry: ClusterVisibilityEntry): boolean {
  return entry.provider === 'CLUSTER_PROVIDER_REMOTE'
}
</script>

<template>
  <div class="overflow-hidden rounded-lg border bg-card">
    <table class="w-full text-sm">
      <thead class="border-b bg-muted/40 text-left text-xs text-muted-foreground">
        <tr>
          <th v-if="selected" class="w-8 px-3 py-2">
            <Checkbox
              :model-value="allState"
              :disabled="rows.length === 0"
              aria-label="Select every cluster shown"
              data-testid="visibility-select-all"
              @update:model-value="emit('selectAll', allState !== true)"
            />
          </th>
          <th class="px-3 py-2 font-medium">Cluster</th>
          <th class="px-3 py-2 font-medium">Connection</th>
          <th class="px-3 py-2 font-medium">Who can see it</th>
          <th class="px-3 py-2 font-medium">Source</th>
          <th v-if="kubectl" class="px-3 py-2 font-medium">kubectl</th>
          <th class="w-28 px-3 py-2" />
        </tr>
      </thead>
      <tbody>
        <tr v-if="rows.length === 0">
          <td :colspan="columns" class="px-4 py-8 text-center text-sm text-muted-foreground">
            <slot name="empty">No clusters in the catalog.</slot>
          </td>
        </tr>
        <tr
          v-for="entry in rows"
          :key="visibilityRowKey(entry)"
          class="border-b last:border-b-0"
          :class="entry.orphan ? 'bg-muted/20 text-muted-foreground' : ''"
          :data-testid="`visibility-row-${visibilityRowKey(entry)}`"
        >
          <td v-if="selected" class="px-3 py-2">
            <Checkbox
              :model-value="selected.has(visibilityRowKey(entry))"
              :aria-label="`Select ${visibilityEntryLabel(entry)}`"
              :data-testid="`visibility-select-${visibilityRowKey(entry)}`"
              @update:model-value="(on: boolean | 'indeterminate') => emit('select', entry, on === true)"
            />
          </td>
          <td class="px-3 py-2">
            <div class="flex items-center gap-2">
              <component :is="isAgent(entry) ? Network : Server" class="size-4 shrink-0 text-muted-foreground" />
              <span class="truncate font-medium" :title="entry.clusterId">{{ visibilityEntryLabel(entry) }}</span>
              <span
                v-if="entry.orphan"
                class="rounded-xs bg-muted px-1.5 py-0.5 text-xs"
                title="A stored entry that applies to no cluster in the catalog: the cluster is gone, or the entry was written for the other connection of this id. Reset removes it."
              >Orphan</span>
              <span
                v-if="entry.invalid"
                class="rounded-xs bg-status-warning/15 px-1.5 py-0.5 text-xs text-status-warning"
                title="The stored entry is invalid, so the cluster is visible to admins only. Reset or set a new policy to fix it."
              >Invalid</span>
            </div>
          </td>
          <td class="px-3 py-2 text-muted-foreground">{{ isAgent(entry) ? 'Agent' : 'Direct' }}</td>
          <td class="px-3 py-2">
            <div class="flex flex-wrap items-center gap-1">
              <span>{{ visibilityModeLabel(entry.policy.mode) }}</span>
              <template v-if="entry.policy.mode === 'CLUSTER_VISIBILITY_MODE_GROUPS'">
                <span
                  v-for="group in entry.policy.groups"
                  :key="group"
                  class="rounded-xs bg-muted px-1.5 py-0.5 text-xs text-muted-foreground"
                >{{ group }}</span>
              </template>
            </div>
          </td>
          <!-- An invalid entry is stored too (explicit is false): it, not the default, makes the row admin-only. -->
          <td class="px-3 py-2 text-muted-foreground">{{ entry.explicit || entry.invalid ? 'Set' : 'Default' }}</td>
          <td v-if="kubectl" class="px-3 py-2" :data-testid="`kubectl-cell-${visibilityRowKey(entry)}`">
            <template v-if="kubectlRow(entry)?.unsupported">
              <span
                class="rounded-xs bg-muted px-1.5 py-0.5 text-xs text-muted-foreground"
                :title="kubectlRow(entry)?.unsupportedReason"
              >Not supported</span>
            </template>
            <template v-else-if="kubectlRow(entry)">
              <span :title="kubectlRow(entry)!.rule.groups.join(', ') || undefined">{{ kubectlModeLabel(kubectlRow(entry)!.rule.mode) }}</span>
              <span v-if="!kubectlRow(entry)!.explicit" class="text-xs text-muted-foreground"> (default)</span>
            </template>
            <span
              v-else-if="entry.kubectlRule"
              title="The rule stays for a cluster that is only away. Reset removes it."
            >{{ kubectlRuleText(entry.kubectlRule) }}</span>
            <span v-else class="text-muted-foreground">—</span>
          </td>
          <td class="px-3 py-2 text-right">
            <Button
              v-if="entry.orphan"
              size="sm"
              :variant="confirming === visibilityRowKey(entry) ? 'destructive' : 'outline'"
              :disabled="busy"
              @click="resetOrphan(entry)"
            >
              {{ confirming === visibilityRowKey(entry) ? 'Confirm reset' : 'Reset' }}
            </Button>
            <Button v-else size="sm" variant="outline" :disabled="busy" @click="emit('edit', entry)">Edit</Button>
          </td>
        </tr>
      </tbody>
    </table>
  </div>
</template>
