<script setup lang="ts">
/**
 * ConnectClusterAction — the cluster switcher's entry to agent onboarding:
 * offered to admins of a hub with agents enabled.
 * Rendered by the core's ClusterSwitcher as an extension action.
 */
import { Plus } from 'lucide-vue-next'
import { useRouter } from 'vue-router'
import { useAgentOnboarding } from '@/enterprise/composables/useAgentOnboarding'

const { close } = defineProps<{
  /** Closes the cluster switcher. */
  close: () => void
}>()

const router = useRouter()
const { offered } = useAgentOnboarding()

function openAgents() {
  close()
  router.push('/admin/agents')
}
</script>

<template>
  <button
    v-if="offered"
    type="button"
    class="flex w-full items-center gap-2 rounded-sm px-0.5 py-0.5 text-left text-xs text-muted-foreground hover:text-foreground"
    data-testid="cluster-switcher-connect"
    @click="openAgents"
  >
    <Plus class="size-4" />
    Connect a cluster…
  </button>
</template>
