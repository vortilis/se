<script setup lang="ts">
/**
 * AgentClustersTable — agent clusters on /admin/agents. Rows are the catalog's
 * agent records (clustersStore through agentsStore.agentClusters); phase and
 * health are separate columns, both projected by the core's lib/remoteClusterStatus. A row expands
 * into AgentClusterDetails. Nothing here adds or keeps a cluster the catalog
 * does not have.
 */
import { computed, ref } from 'vue'
import { useNow } from '@vueuse/core'
import { ChevronDown, ChevronRight, Server } from 'lucide-vue-next'
import { remoteClusterState as agentClusterState, type RemoteTone as AgentTone } from '@/lib/remoteClusterStatus'
import { clusterLabel } from '@/lib/clusterDisplay'
import { formatAge } from '@/utils/formatAge'
import { useAgentsStore } from '@/enterprise/stores/agentsStore'
import AgentClusterDetails from './AgentClusterDetails.vue'

const agents = useAgentsStore()
const now = useNow({ interval: 5000 })
const expanded = ref<string | null>(null)

const rows = computed(() =>
  [...agents.agentClusters]
    .sort((a, b) => clusterLabel(a).toLowerCase().localeCompare(clusterLabel(b).toLowerCase()))
    .map(cluster => ({ cluster, state: agentClusterState(cluster) })),
)

const TONE_CLASS: Record<AgentTone, string> = {
  success: 'text-status-success',
  warning: 'text-status-warning',
  danger: 'text-destructive',
  neutral: 'text-muted-foreground',
}

function toggle(context: string): void {
  expanded.value = expanded.value === context ? null : context
}

/** Open a row from outside (the onboarding dialog points at a new cluster). */
function expand(context: string): void {
  expanded.value = context
}

defineExpose({ expand })
</script>

<template>
  <div class="overflow-hidden rounded-lg border bg-card">
    <table class="w-full text-sm">
      <thead class="border-b bg-muted/40 text-left text-xs text-muted-foreground">
        <tr>
          <th class="w-6 px-2 py-2" />
          <th class="px-2 py-2 font-medium">Cluster</th>
          <th class="px-2 py-2 font-medium">Phase</th>
          <th class="px-2 py-2 font-medium">Health</th>
          <th class="px-2 py-2 font-medium">Checked</th>
          <th class="px-2 py-2 font-medium">Version</th>
        </tr>
      </thead>
      <tbody>
        <tr v-if="rows.length === 0">
          <td colspan="6" class="px-4 py-8 text-center text-sm text-muted-foreground">
            No agent-connected clusters yet. Use “Connect a cluster” to add one.
          </td>
        </tr>
        <template v-for="{ cluster, state } in rows" :key="cluster.context">
          <tr
            class="cursor-pointer border-b last:border-b-0 hover:bg-muted/40"
            :data-testid="`agent-row-${cluster.context}`"
            @click="toggle(cluster.context)"
          >
            <td class="px-2 py-2 text-muted-foreground">
              <ChevronDown v-if="expanded === cluster.context" class="size-4" />
              <ChevronRight v-else class="size-4" />
            </td>
            <td class="px-2 py-2">
              <div class="flex items-center gap-2">
                <Server class="size-4 shrink-0 text-muted-foreground" />
                <span class="truncate font-medium">{{ clusterLabel(cluster) }}</span>
              </div>
            </td>
            <td class="px-2 py-2" :class="state.phase === 'active' ? '' : TONE_CLASS[state.tone]">{{ state.phaseLabel }}</td>
            <td class="px-2 py-2" :class="TONE_CLASS[state.tone]" :title="cluster.errorMessage">
              {{ state.health === 'inactive' ? '—' : state.summary }}
            </td>
            <td class="px-2 py-2 text-muted-foreground">
              {{ agents.lastChecks.get(cluster.context) ? `${formatAge(now.getTime() - agents.lastChecks.get(cluster.context)!)} ago` : '—' }}
            </td>
            <td class="px-2 py-2 text-muted-foreground">{{ cluster.version || '—' }}</td>
          </tr>
          <tr v-if="expanded === cluster.context" class="border-b bg-muted/10 last:border-b-0">
            <td colspan="6">
              <AgentClusterDetails :cluster="cluster" />
            </td>
          </tr>
        </template>
      </tbody>
    </table>
  </div>
</template>
