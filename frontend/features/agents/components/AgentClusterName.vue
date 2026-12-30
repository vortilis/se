<script setup lang="ts">
/**
 * AgentClusterName — the name row of an expanded agent cluster on
 * /admin/agents: the published name, where it comes from (the hub's rename or
 * the agent's own agent.displayName), and an inline rename. Saving an empty
 * rename is not offered; "Use the agent's name" drops the hub's rename
 * instead. The new name reaches every cluster list through the catalog
 * stream; the registration answer updates the source shown here at once.
 * Rename waits for the registration: the catalog label alone may carry a
 * collision suffix, and saving it would pin a name nobody chose.
 */
import { computed, nextTick, ref } from 'vue'
import { Pencil } from 'lucide-vue-next'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import type { AgentRegistration } from '@/enterprise/services/adapters/types-agents'
import { displayNameError } from '@/enterprise/lib/agentHelmCommands'
import { agentErrorText, useAgentsStore } from '@/enterprise/stores/agentsStore'

const props = defineProps<{ clusterId: string; displayName: string; registration?: AgentRegistration }>()

const agents = useAgentsStore()

const editing = ref(false)
const draft = ref('')
const busy = ref(false)
const error = ref<string | null>(null)
const input = ref<InstanceType<typeof Input> | null>(null)

// The stored name: the catalog may label the cluster differently (a name
// shared with a direct context), and the registration answer of a rename
// lands before the catalog event.
const current = computed(() => props.registration?.displayName || props.displayName)
const source = computed(() => {
  const r = props.registration
  if (!r) return null
  if (r.displayNameOverridden) {
    return r.agentDisplayName ? `Renamed on the hub. The agent calls it ${r.agentDisplayName}.` : 'Renamed on the hub.'
  }
  return 'The agent’s own name (agent.displayName).'
})
const draftError = computed(() => (editing.value ? displayNameError(draft.value) : undefined))
const unchanged = computed(() => draft.value.trim() === current.value)

async function startEdit(): Promise<void> {
  if (!props.registration) return
  draft.value = current.value
  error.value = null
  editing.value = true
  await nextTick()
  ;(input.value?.$el as HTMLInputElement | undefined)?.focus()
}

async function save(name: string): Promise<void> {
  busy.value = true
  error.value = null
  try {
    await agents.renameCluster(props.clusterId, name)
    editing.value = false
  } catch (err) {
    error.value = agentErrorText(err)
  } finally {
    busy.value = false
  }
}

function submit(): void {
  if (draftError.value || unchanged.value || busy.value) return
  void save(draft.value.trim())
}
</script>

<template>
  <span class="text-muted-foreground">Name</span>
  <div class="space-y-1" data-testid="agent-cluster-name">
    <form v-if="editing" class="flex flex-wrap items-center gap-2" @submit.prevent="submit" @keydown.esc="editing = false">
      <Input
        ref="input"
        v-model="draft"
        class="h-7 max-w-xs text-xs"
        :class="{ 'border-destructive': draftError }"
        aria-label="Cluster name"
        data-testid="agent-cluster-name-input"
      />
      <Button type="submit" size="sm" class="h-7 text-xs" :disabled="busy || !!draftError || unchanged">Save</Button>
      <Button type="button" variant="ghost" size="sm" class="h-7 text-xs" :disabled="busy" @click="editing = false">
        Cancel
      </Button>
    </form>
    <div v-else class="flex flex-wrap items-center gap-2">
      <span class="font-medium">{{ current }}</span>
      <Button
        variant="ghost"
        size="sm"
        class="h-6 px-1.5 text-xs"
        :disabled="busy || !registration"
        :title="registration ? undefined : 'Loading the registration…'"
        data-testid="agent-cluster-rename"
        @click="startEdit"
      >
        <Pencil class="mr-1 size-3" />
        Rename
      </Button>
      <Button
        v-if="registration?.displayNameOverridden"
        variant="link"
        size="sm"
        class="h-auto p-0 text-xs"
        :disabled="busy"
        data-testid="agent-cluster-name-reset"
        @click="save('')"
      >
        Use the agent’s name
      </Button>
    </div>
    <p v-if="editing && draftError" class="text-xs text-destructive">{{ draftError }}</p>
    <p v-else-if="source && !editing" class="text-xs text-muted-foreground" data-testid="agent-cluster-name-source">
      {{ source }}
    </p>
    <p v-if="editing" class="text-xs text-muted-foreground">
      The hub shows this name instead of the agent’s own until you switch back.
    </p>
    <p v-if="error" class="text-xs text-destructive">{{ error }}</p>
  </div>
</template>
