<script setup lang="ts">
/**
 * GlobalVariablesPage — the Global variables tab of the Admins area
 * (/admin/variables): read-only hub settings. The important ones
 * (Scout marks them) come first; the rest sit in collapsed groups with a plain
 * description each. The values are those of the hub replica that answered
 * (named at the top); changing one means changing the hub chart values.
 *
 * Read only for an admin of VorPilot Server; while the session is still
 * loading the tab waits rather than calling Scout, which enforces admin anyway.
 */
import { onMounted, watch } from 'vue'
import { ChevronRight, Loader2, RefreshCw } from 'lucide-vue-next'
import { Button } from '@/components/ui/button'
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible'
import { useAgentOnboarding } from '@/enterprise/composables/useAgentOnboarding'
import { useGlobalVariables } from './useGlobalVariables'
import GlobalVariableCard from './GlobalVariableCard.vue'

const { visibilityOffered, resolving } = useAgentOnboarding()
const { important, groups, replica, loaded, loading, error, load } = useGlobalVariables()

function start(): void {
  if (visibilityOffered.value && !loaded.value && !loading.value) void load()
}

onMounted(start)
watch(visibilityOffered, start)
</script>

<template>
  <div class="flex h-full flex-col overflow-hidden bg-background">
    <div v-if="!visibilityOffered" class="flex items-center gap-2 p-6 text-sm text-muted-foreground">
      <template v-if="resolving">
        <Loader2 class="size-4 animate-spin" />
        Loading…
      </template>
      <template v-else>Only the hub's administrators see its settings.</template>
    </div>

    <div v-else class="flex-1 space-y-4 overflow-y-auto p-4">
      <div class="flex items-center gap-3">
        <p class="flex-1 text-sm text-muted-foreground">
          Settings of the VorPilot hub, read-only. Where a card names a hub chart value, change that value and
          upgrade the release.
          <span v-if="replica" data-testid="global-variables-replica">Values of replica <code>{{ replica }}</code>.</span>
        </p>
        <Button size="sm" variant="outline" :disabled="loading" @click="load()">
          <RefreshCw class="mr-1 size-4" :class="{ 'animate-spin': loading }" />
          Refresh
        </Button>
      </div>

      <p
        v-if="error"
        class="rounded-md border border-destructive/50 bg-destructive/5 px-3 py-2 text-sm"
        data-testid="global-variables-error"
      >
        {{ error }}
      </p>
      <div v-if="!loaded && loading" class="flex items-center gap-2 text-sm text-muted-foreground">
        <Loader2 class="size-4 animate-spin" />
        Loading the settings…
      </div>

      <template v-if="loaded">
        <section class="space-y-2" data-testid="global-variables-important">
          <h2 class="text-sm font-semibold">Important variables</h2>
          <GlobalVariableCard v-for="row in important" :key="row.name" :row="row" />
        </section>

        <section class="space-y-2">
          <h2 class="text-sm font-semibold">All settings</h2>
          <Collapsible
            v-for="group in groups"
            :key="group.name"
            class="group/collapsible overflow-hidden rounded-lg border bg-card"
            :data-testid="`global-variables-group-${group.name}`"
          >
            <CollapsibleTrigger class="flex w-full items-center gap-2 px-4 py-3 text-left hover:bg-muted/50">
              <ChevronRight class="size-4 transition-transform group-data-[state=open]/collapsible:rotate-90" />
              <span class="flex-1 text-sm font-medium">{{ group.name }}</span>
              <span class="text-xs text-muted-foreground">{{ group.rows.length }}</span>
            </CollapsibleTrigger>
            <CollapsibleContent>
              <div class="space-y-2 border-t p-3">
                <GlobalVariableCard v-for="row in group.rows" :key="row.name" :row="row" />
              </div>
            </CollapsibleContent>
          </Collapsible>
        </section>
      </template>
    </div>
  </div>
</template>
