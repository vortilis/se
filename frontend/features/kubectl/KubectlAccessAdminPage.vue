<script setup lang="ts">
/**
 * KubectlAccessAdminPage — the "kubectl access" tab of the Admins area:
 * two cards, "Leases and tokens" (KubectlLeaseSettingsCard: the
 * lease, its renewal by default, the expiries, the kubeconfig prefix, the
 * cluster rules' defaults read-only) and "Users" (KubectlUsersCard: every
 * user's tokens, lease and lease renewal, one user or many at once).
 * kubectl rules for clusters are set on the Cluster
 * visibility tab.
 *
 * The page loads the policy and the tokens once it knows the admin sees
 * visibility, and drops them when left.
 */
import { onMounted, onUnmounted, watch } from 'vue'
import { Loader2, RefreshCw } from 'lucide-vue-next'
import { Button } from '@/components/ui/button'
import { useAgentOnboarding } from '@/enterprise/composables/useAgentOnboarding'
import { KUBECTL_UNREADABLE_TEXT } from '@/enterprise/lib/kubectlPolicy'
import { useKubectlPolicyStore } from '@/enterprise/stores/kubectlPolicyStore'
import KubectlLeaseSettingsCard from './components/KubectlLeaseSettingsCard.vue'
import KubectlUsersCard from './components/KubectlUsersCard.vue'

const store = useKubectlPolicyStore()
const { visibilityOffered, resolving } = useAgentOnboarding()

let started = false
function start(): void {
  if (started || !visibilityOffered.value) return
  started = true
  void store.load(true)
}

onMounted(start)
watch(visibilityOffered, (offered) => { if (offered) start() })
onUnmounted(() => {
  started = false
  store.reset()
})
</script>

<template>
  <div class="flex h-full flex-col overflow-hidden bg-background">
    <div v-if="resolving && !visibilityOffered" class="flex items-center gap-2 p-6 text-sm text-muted-foreground">
      <Loader2 class="size-4 animate-spin" />
      Loading…
    </div>
    <div v-else-if="!visibilityOffered" class="p-6 text-sm text-muted-foreground">
      kubectl access is managed by the hub's administrators.
    </div>
    <div v-else-if="store.absent" class="p-6 text-sm text-muted-foreground" data-testid="kubectl-admin-absent">
      kubectl access is not enabled on this deployment. It is turned on with the hub chart value
      <code>scout.kubeAccess.enabled</code>.
    </div>

    <div v-else class="flex-1 space-y-4 overflow-y-auto p-4">
      <div class="flex items-start justify-between gap-4">
        <p class="max-w-3xl text-sm text-muted-foreground">
          Users download a kubeconfig in Settings and use kubectl through this hub with their own permissions, on the
          clusters they see and each cluster's kubectl rule allows.
        </p>
        <Button size="sm" variant="outline" :disabled="store.loading" @click="store.load(true)">
          <RefreshCw class="mr-1 size-4" :class="{ 'animate-spin': store.loading }" />
          Refresh
        </Button>
      </div>
      <p v-if="store.loadError" class="rounded-md border border-destructive/50 bg-destructive/5 px-3 py-2 text-sm">{{ store.loadError }}</p>
      <div v-if="!store.loaded && store.loading" class="flex items-center gap-2 text-sm text-muted-foreground">
        <Loader2 class="size-4 animate-spin" />
        Loading the policy…
      </div>

      <template v-if="store.loaded">
        <p
          v-if="store.unreadable"
          class="rounded-md border border-destructive/50 bg-destructive/5 px-3 py-2 text-sm"
          data-testid="kubectl-admin-unreadable"
        >
          {{ KUBECTL_UNREADABLE_TEXT }}
        </p>
        <KubectlLeaseSettingsCard />
        <KubectlUsersCard />
      </template>
    </div>
  </div>
</template>
