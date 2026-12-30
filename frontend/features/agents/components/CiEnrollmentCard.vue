<script setup lang="ts">
/**
 * CiEnrollmentCard — how automation connects clusters without this page,
 * the last block on /admin/agents. Collapsed it says that
 * this is possible and whether it is on; the commands take a screen.
 *
 * On, it gives the two commands of a pipeline with this hub's own settings
 * filled in; off, the Helm values that turn it on. Nothing here is a secret:
 * the pipeline makes the token itself.
 */
import { computed, ref } from 'vue'
import { ChevronRight } from 'lucide-vue-next'
import { Checkbox } from '@/components/ui/checkbox'
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible'
import { useAgentsStore } from '@/enterprise/stores/agentsStore'
import {
  CI_REQUESTS_VALUES, CI_VARIABLES_HINT, accessHint, ciInstallCommand, ciRequestCommand, requestTtl,
} from '@/enterprise/lib/agentHelmCommands'
import SnippetBlock from './SnippetBlock.vue'

const agents = useAgentsStore()
const params = computed(() => agents.installParams)
const bindGroups = ref(false)
const accessText = computed(() => (params.value ? accessHint(params.value, bindGroups.value) : undefined))
const limitsText = computed(() => {
  if (!params.value) return ''
  const clusters = params.value.tokenMaxInstallations === 1 ? '1 cluster' : `${params.value.tokenMaxInstallations} clusters`
  return `${CI_VARIABLES_HINT} Run it as an identity listed in agents.gateway.enrollment.requests.subjects, or as a cluster admin. A token may last up to ${requestTtl(params.value.tokenMaxTtlSeconds)} and register up to ${clusters}; a request beyond that is refused at once, with the reason.`
})
</script>

<template>
  <Collapsible v-if="params" class="group/collapsible overflow-hidden rounded-lg border bg-card" data-testid="ci-enrollment">
    <CollapsibleTrigger class="flex w-full items-center gap-2 px-4 py-2 text-left hover:bg-muted/50">
      <div class="min-w-0 flex-1">
        <h2 class="text-sm font-medium">Connect clusters from CI</h2>
        <p class="text-xs text-muted-foreground">How a pipeline connects clusters with a token of its own, without this page</p>
      </div>
      <span class="text-xs" :class="params.enrollmentRequestsEnabled ? 'text-status-success' : 'text-muted-foreground'" data-testid="ci-enrollment-state">
        {{ params.enrollmentRequestsEnabled ? 'On' : 'Off' }}
      </span>
      <ChevronRight class="size-4 shrink-0 text-muted-foreground transition-transform duration-200 group-data-[state=open]/collapsible:rotate-90" />
    </CollapsibleTrigger>
    <CollapsibleContent>
      <div class="space-y-4 border-t p-4">
        <p class="text-sm text-muted-foreground">
          The pipeline makes a token, hands it to the hub as a Secret and installs the agent with it. The hub keeps only
          the token's hash and deletes the Secret.
        </p>

        <SnippetBlock
          v-if="!params.enrollmentRequestsEnabled"
          :text="CI_REQUESTS_VALUES"
          label="Turn it on in the hub's Helm values"
          hint="subjects are who may do this: they can connect clusters to this hub and read nothing. The commands for the pipeline then appear here."
        />
        <p v-else-if="!params.ready" class="text-sm text-muted-foreground">
          The commands appear here once new clusters can be connected.
        </p>
        <template v-else>
          <SnippetBlock :text="ciRequestCommand(params)" label="1 · On the hub's cluster: hand over a token" :hint="limitsText" />
          <div class="space-y-2">
            <SnippetBlock
              :text="ciInstallCommand(params, { bindGroups })"
              label="2 · On the new cluster: install the agent"
              hint="It uses the variables of the first step: in another job of the pipeline, set them again. If the agent starts before the hub has read the token, it tries again by itself. Make a new token for every cluster. On a cluster that already has the agent it restarts the agent and replaces the release's values, the group bindings below included."
            />
            <div class="flex items-center gap-2">
              <Checkbox id="ci-bind-groups" v-model="bindGroups" tabindex="0" />
              <label class="cursor-pointer text-xs" for="ci-bind-groups">Bind the hub's groups on this cluster</label>
            </div>
            <p v-if="accessText" class="text-xs text-muted-foreground">{{ accessText }}</p>
            <p v-if="params.imagePullSecrets.length" class="text-xs text-muted-foreground">
              The agent pulls its image with {{ params.imagePullSecrets.join(', ') }}: create
              {{ params.imagePullSecrets.length === 1 ? 'this Secret' : 'these Secrets' }} in the namespace
              {{ params.namespace }} on that cluster too.
            </p>
          </div>
          <p class="text-xs text-muted-foreground">
            The token is listed above as “enrollment request enroll-…” until it expires, and can be revoked there.
          </p>
        </template>
      </div>
    </CollapsibleContent>
  </Collapsible>
</template>
