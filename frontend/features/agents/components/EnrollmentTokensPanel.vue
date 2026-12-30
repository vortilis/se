<script setup lang="ts">
/**
 * EnrollmentTokensPanel — the non-secret token inventory on /admin/agents:
 * kind, creator, age, expiry, installations used of the limit, recovery
 * target, and revoke. Values are never listed — scout keeps only their hash.
 * Expired tokens stay until scout's periodic cleanup and authorize nothing.
 */
import { computed, ref } from 'vue'
import { useNow } from '@vueuse/core'
import { RefreshCw, Trash2 } from 'lucide-vue-next'
import { Button } from '@/components/ui/button'
import { clusterDisplayName } from '@/lib/clusterDisplay'
import { formatAge } from '@/utils/formatAge'
import { useClustersStore } from '@/stores/clustersStore'
import { agentErrorText, useAgentsStore } from '@/enterprise/stores/agentsStore'

const agents = useAgentsStore()
const clustersStore = useClustersStore()
const now = useNow({ interval: 30_000 })

const confirming = ref<string | null>(null)
const revoking = ref<string | null>(null)
const revokeError = ref<string | null>(null)

const rows = computed(() => agents.tokens.map(token => ({
  token,
  expired: token.expiresAt <= now.value.getTime(),
  exhausted: token.usedInstallations >= token.maxInstallations,
})))

function expiry(expiresAt: number): string {
  const delta = expiresAt - now.value.getTime()
  return delta <= 0 ? 'Expired' : `in ${formatAge(delta)}`
}

async function revoke(tokenId: string): Promise<void> {
  if (confirming.value !== tokenId) { confirming.value = tokenId; return }
  revoking.value = tokenId
  revokeError.value = null
  try {
    await agents.revokeToken(tokenId)
  } catch (err) {
    revokeError.value = agentErrorText(err)
  } finally {
    revoking.value = null
    confirming.value = null
  }
}
</script>

<template>
  <div class="rounded-lg border bg-card">
    <div class="flex items-center gap-2 border-b px-4 py-2">
      <h2 class="flex-1 text-sm font-medium">Enrollment tokens</h2>
      <span v-if="agents.tokensError" class="text-xs text-destructive">{{ agents.tokensError }}</span>
      <span v-if="revokeError" class="text-xs text-destructive">{{ revokeError }}</span>
      <Button variant="ghost" size="sm" class="h-7 px-2" title="Reload" :disabled="agents.tokensLoading" @click="agents.loadTokens()">
        <RefreshCw class="size-3.5" :class="agents.tokensLoading && 'animate-spin'" />
      </Button>
    </div>
    <table class="w-full text-sm">
      <thead class="border-b bg-muted/40 text-left text-xs text-muted-foreground">
        <tr>
          <th class="px-3 py-2 font-medium">Token</th>
          <th class="px-3 py-2 font-medium">Kind</th>
          <th class="px-3 py-2 font-medium">Created</th>
          <th class="px-3 py-2 font-medium">Expires</th>
          <th class="px-3 py-2 font-medium">Installations</th>
          <th class="px-3 py-2" />
        </tr>
      </thead>
      <tbody>
        <tr v-if="rows.length === 0">
          <td colspan="6" class="px-4 py-6 text-center text-sm text-muted-foreground">
            {{ agents.tokensLoading ? 'Loading…' : 'No enrollment tokens.' }}
          </td>
        </tr>
        <tr
          v-for="{ token, expired, exhausted } in rows"
          :key="token.tokenId"
          class="border-b last:border-b-0"
          :class="expired && 'opacity-60'"
          :data-testid="`token-row-${token.tokenId}`"
        >
          <td class="px-3 py-2 font-mono text-xs">{{ token.tokenId.slice(0, 8) }}…</td>
          <td class="px-3 py-2 text-xs">
            <template v-if="token.recovery">
              Recovery · {{ clusterDisplayName(token.recoveryClusterId ?? '', clustersStore.clusters) }}
            </template>
            <template v-else>Enrollment</template>
          </td>
          <td class="px-3 py-2 text-xs text-muted-foreground">
            {{ formatAge(now.getTime() - token.createdAt) }} ago<template v-if="token.createdBy"> · {{ token.createdBy }}</template>
          </td>
          <td class="px-3 py-2 text-xs" :class="expired ? 'text-muted-foreground' : ''">{{ expiry(token.expiresAt) }}</td>
          <td class="px-3 py-2 text-xs" :class="exhausted && 'text-muted-foreground'">
            {{ token.usedInstallations }} / {{ token.maxInstallations }}
          </td>
          <td class="px-3 py-2 text-right">
            <Button
              :variant="confirming === token.tokenId ? 'destructive' : 'ghost'"
              size="sm"
              class="h-7 px-2 text-xs"
              :disabled="revoking === token.tokenId"
              :title="confirming === token.tokenId ? 'Click again to revoke' : 'Revoke token'"
              @click="revoke(token.tokenId)"
            >
              <Trash2 class="size-3.5" />
              <span v-if="confirming === token.tokenId" class="ml-1">Revoke</span>
            </Button>
          </td>
        </tr>
      </tbody>
    </table>
    <p class="border-t px-4 py-2 text-xs text-muted-foreground">
      Revoking a token stops new installations with it; clusters that already registered keep their own identity.
    </p>
  </div>
</template>
