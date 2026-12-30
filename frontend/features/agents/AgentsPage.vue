<script setup lang="ts">
/**
 * AgentsPage — the Cluster agents tab of the Admins area (/admin/agents),
 * admin onboarding and operation of agent-connected clusters:
 * connect a cluster (token → one helm install → READY),
 * agent clusters with phase and health, per-cluster revoke, recovery and
 * removal, the enrollment token inventory, and how a pipeline connects
 * clusters without this page (CiEnrollmentCard).
 *
 * Offered only in VorPilot Server deployments with agents enabled and to
 * OIDC admins (agentsStore.available); scout enforces admin on every call
 * regardless. The route guard redirects a known non-admin; while the session,
 * the server config or the license payload is still loading the page shows a
 * loading line instead of a refusal. Back and the title belong to the Admins
 * area (AdminAreaPage); this tab keeps only its own action.
 */
import { onMounted, onUnmounted, ref, watch } from 'vue'
import { Loader2, Plus } from 'lucide-vue-next'
import { Button } from '@/components/ui/button'
import { useAgentsStore } from '@/enterprise/stores/agentsStore'
import { useAgentOnboarding } from '@/enterprise/composables/useAgentOnboarding'
import AgentClustersTable from './components/AgentClustersTable.vue'
import CiEnrollmentCard from './components/CiEnrollmentCard.vue'
import EnrollmentTokensPanel from './components/EnrollmentTokensPanel.vue'
import ConnectClusterDialog from './components/ConnectClusterDialog.vue'

const agents = useAgentsStore()
const { resolving } = useAgentOnboarding()
const connectOpen = ref(false)
const table = ref<InstanceType<typeof AgentClustersTable> | null>(null)

let started = false
function start(): void {
  if (started || !agents.available) return
  started = true
  agents.startFreshness()
  void agents.loadInstallParameters()
  void agents.loadTokens()
}

// Losing availability (the real session says non-admin, agents turned off)
// stops the 30 s reads instead of polling until the page is left.
function stop(): void {
  if (!started) return
  started = false
  agents.stopFreshness()
}

onMounted(start)
watch(() => agents.available, (available) => (available ? start() : stop()))
onUnmounted(stop)
</script>

<template>
  <div class="flex h-full flex-col overflow-hidden bg-background">
    <div v-if="agents.available" class="flex items-center justify-end gap-3 px-4 pt-3">
      <Button size="sm" @click="connectOpen = true">
        <Plus class="mr-1 size-4" />
        Connect a cluster
      </Button>
    </div>

    <div
      v-if="!agents.available && resolving"
      class="flex items-center gap-2 p-6 text-sm text-muted-foreground"
      data-testid="agents-page-loading"
    >
      <Loader2 class="size-4 animate-spin" />
      Loading…
    </div>
    <div v-else-if="!agents.available" class="p-6 text-sm text-muted-foreground">
      Agent-connected clusters are managed by the hub's administrators, on a hub with agents enabled.
    </div>

    <div v-else class="flex-1 space-y-4 overflow-y-auto p-4">
      <p
        v-if="agents.installParams && !agents.installParams.ready"
        class="rounded-md border border-status-warning/50 bg-status-warning/5 px-3 py-2 text-sm"
      >
        New clusters cannot be connected yet: {{ agents.installParams.unavailableReason }}
      </p>
      <AgentClustersTable ref="table" />
      <EnrollmentTokensPanel />
      <CiEnrollmentCard />
    </div>

    <ConnectClusterDialog v-model:open="connectOpen" @show-cluster="table?.expand($event)" />
  </div>
</template>
