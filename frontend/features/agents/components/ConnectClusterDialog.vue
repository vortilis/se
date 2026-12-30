<script setup lang="ts">
/**
 * ConnectClusterDialog — "Connect a cluster" on /admin/agents. The
 * acceptance path token → one `helm install` → READY:
 *
 *  1. name the cluster, choose how long the token lives and how many clusters
 *     it may register (one token may onboard several);
 *  2. one `helm install` to copy, every value inline (--set-string), the
 *     one-time token included and masked until Show — no token file, no
 *     values file; a checkbox, off by default,
 *     adds the hub's group prefix and admin/viewer groups as bindings on the
 *     cluster, and a line under it says who gets in;
 *  3. clusters registered since the token was made appear from the catalog and
 *     move Pending → Active → Healthy on their own: the agent creates its API
 *     route itself, so there is no second Helm step;
 *  4. READY = ACTIVE + HEALTHY (the core's lib/remoteClusterStatus), or the reason it is not.
 *
 * The token lives only in this dialog's state and is dropped on close; a token
 * whose creation finishes after the dialog closed is discarded, not kept for
 * the next opening. Every opening reads the install parameters itself and
 * builds commands only from a successful read (a page may stay open across a hub
 * upgrade, and what it read before names the previous image); a failed read offers
 * Retry, never "Create token".
 * "Registered since" is by catalog membership, not by token: scout does not say
 * which token registered a cluster, so with several dialogs open at once a
 * cluster can show up in each of them.
 */
import { computed, ref, watch, onUnmounted, useId } from 'vue'
import { CheckCircle2, Loader2 } from 'lucide-vue-next'
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Input } from '@/components/ui/input'
import type { AgentInstallParameters, CreatedEnrollmentToken } from '@/enterprise/services/adapters/types-agents'
import { remoteClusterState as agentClusterState } from '@/lib/remoteClusterStatus'
import { clusterLabel } from '@/lib/clusterDisplay'
import {
  SPOKE_CONTEXT_HINT, accessHint, displayNameError, installCommand,
} from '@/enterprise/lib/agentHelmCommands'
import { dateTimeText } from '@/enterprise/lib/dates'
import { agentErrorText, useAgentsStore } from '@/enterprise/stores/agentsStore'
import { useActionDialogsStore } from '@/stores/actionDialogsStore'
import { useDialogKeyboard } from '@/composables/keyboard/useDialogKeyboard'
import SnippetBlock from './SnippetBlock.vue'

const props = defineProps<{ open: boolean }>()
const emit = defineEmits<{
  'update:open': [value: boolean]
  /** A cluster registered through this dialog — the page can expand its row. */
  'show-cluster': [context: string]
}>()

const agents = useAgentsStore()

const name = ref('')
const ttlHours = ref(24)
const installations = ref(1)
const creating = ref(false)
const createError = ref<string | null>(null)
const created = ref<CreatedEnrollmentToken | null>(null)
const knownBefore = ref<Set<string>>(new Set())

// Bumped on every close: a CreateEnrollmentToken answer from an earlier
// opening must not bring its secret back into a later one.
let openings = 0
// This opening's own read of the install parameters. The dialog never builds a
// command from the page's cached copy: a failed read must not leave "Create
// token" active, or the one-time token is created and never shown.
const paramsState = ref<'loading' | 'ready' | 'failed'>('loading')
const freshParams = ref<AgentInstallParameters | null>(null)

const params = computed(() => freshParams.value)
const expiresText = computed(() => (created.value ? dateTimeText(created.value.expiresAt) : ''))
const installHint = computed(() => {
  const token = created.value
  if (!token) return undefined
  const reach = token.maxInstallations > 1
    ? `registers up to ${token.maxInstallations} clusters — change the name above for each next one`
    : 'registers one cluster'
  return `${SPOKE_CONTEXT_HINT} The command carries the one-time token: the hub keeps only its hash, so copy it now. It is valid until ${expiresText.value} and ${reach}.`
})
// Binding the hub's groups is the admin's conscious choice.
const bindGroups = ref(false)
// Who the command lets in.
const accessText = computed(() => (params.value ? accessHint(params.value, bindGroups.value) : undefined))
// Step 1 stays quiet on a pristine empty field; once the token exists the
// command needs a name, so an emptied field is an error there.
const nameError = computed(() => (name.value || created.value ? displayNameError(name.value) : undefined))
const maxTtlHours = computed(() => Math.max(1, Math.floor((params.value?.tokenMaxTtlSeconds ?? 86400) / 3600)))
const maxInstallations = computed(() => Math.max(1, params.value?.tokenMaxInstallations ?? 1))
const formValid = computed(() =>
  !!params.value?.ready
  && !displayNameError(name.value)
  && ttlHours.value >= 1 && ttlHours.value <= maxTtlHours.value
  && installations.value >= 1 && installations.value <= maxInstallations.value,
)

/** Agent clusters that were not in the catalog when the token was created. */
const registered = computed(() =>
  created.value
    ? agents.agentClusters
      .filter(c => !knownBefore.value.has(c.context))
      .map(cluster => ({ cluster, state: agentClusterState(cluster) }))
    : [],
)

/**
 * Read the parameters for this opening: the gateway serves the current file,
 * and a page left open across a hub upgrade must not hand out its old image.
 * Also the Retry of a failed read.
 */
async function loadParams(): Promise<void> {
  const opening = openings
  paramsState.value = 'loading'
  const loaded = await agents.loadInstallParameters()
  if (opening !== openings) return
  freshParams.value = loaded
  paramsState.value = loaded ? 'ready' : 'failed'
  if (loaded) ttlHours.value = Math.min(maxTtlHours.value, Math.max(1, Math.round(loaded.tokenDefaultTtlSeconds / 3600)))
}

watch(() => props.open, (open) => {
  if (open) {
    void loadParams()
  } else {
    // Drop the secret with the dialog.
    openings++
    freshParams.value = null
    paramsState.value = 'loading'
    created.value = null
    name.value = ''
    installations.value = 1
    bindGroups.value = false
    createError.value = null
    creating.value = false
  }
})

async function create(): Promise<void> {
  if (!formValid.value || creating.value) return
  const opening = openings
  creating.value = true
  createError.value = null
  try {
    knownBefore.value = new Set(agents.agentClusters.map(c => c.context))
    const token = await agents.createToken({ ttlSeconds: ttlHours.value * 3600, maxInstallations: installations.value })
    if (opening === openings) created.value = token
  } catch (err) {
    if (opening === openings) createError.value = agentErrorText(err)
  } finally {
    if (opening === openings) creating.value = false
  }
}

function close(): void {
  emit('update:open', false)
}

// Keyboard: Esc closes; Enter creates the token on the first step only.
const dialogs = useActionDialogsStore()
const dialogId = `connect-cluster-${useId()}`
watch(() => props.open, (open) => (open ? dialogs.pushDialog(dialogId) : dialogs.popDialog(dialogId)), { immediate: true })
onUnmounted(() => dialogs.popDialog(dialogId))
const { dialogRef } = useDialogKeyboard({
  open: computed(() => props.open),
  onCancel: close,
  onConfirm: () => { if (!created.value) void create() },
  depth: computed(() => dialogs.getDialogDepth(dialogId)),
})
</script>

<template>
  <Dialog :open="open" @update:open="emit('update:open', $event)">
    <DialogContent ref="dialogRef" class="max-h-[85vh] max-w-2xl overflow-y-auto">
      <DialogHeader class="border-b border-border pb-3">
        <DialogTitle class="font-medium">Connect a cluster</DialogTitle>
      </DialogHeader>

      <!-- Steps 2–4 come first: a created token is shown whatever happens to
           the parameters afterwards, because it cannot be fetched again. -->
      <div v-if="created" class="space-y-4">
        <section class="space-y-3">
          <h3 class="text-sm font-medium">1 · Install the agent</h3>
          <template v-if="params">
            <!-- One token may register several clusters: each gets its own name,
                 so the command follows this field, not the first step. -->
            <div class="flex items-center gap-2">
              <label class="shrink-0 text-xs text-muted-foreground" for="agent-command-name">Cluster name</label>
              <Input id="agent-command-name" v-model="name" class="h-7 text-xs" :class="{ 'border-destructive': nameError }" />
            </div>
            <div class="flex items-center gap-2">
              <Checkbox id="agent-bind-groups" v-model="bindGroups" tabindex="0" />
              <label class="cursor-pointer text-xs" for="agent-bind-groups">Bind the hub's groups on this cluster</label>
            </div>
            <SnippetBlock
              v-if="!nameError"
              :text="installCommand(params, name, created.token, { bindGroups })"
              :masked-text="installCommand(params, name, created.token, { masked: true, bindGroups })"
              label="helm install"
              secret
              :hint="installHint"
            />
            <p v-else class="text-xs text-destructive">{{ nameError }}</p>
            <p v-if="accessText" class="text-xs text-muted-foreground">{{ accessText }}</p>
            <p v-if="params.imagePullSecrets.length" class="text-xs text-muted-foreground" data-testid="agent-pull-secrets">
              The agent pulls its image with {{ params.imagePullSecrets.join(', ') }}: create
              {{ params.imagePullSecrets.length === 1 ? 'this Secret' : 'these Secrets' }} in the namespace
              {{ params.namespace }} on that cluster first.
            </p>
          </template>
          <!-- Parameters gone after the token was made: the token itself is
               the one thing that cannot be fetched again. -->
          <SnippetBlock
            v-else
            :text="created.token"
            label="Enrollment token"
            secret
            :hint="`The hub keeps only its hash, so it cannot be shown again. Valid until ${expiresText}.`"
          />
        </section>

        <section class="space-y-2">
          <h3 class="text-sm font-medium">2 · Wait for it to connect</h3>
          <p class="text-xs text-muted-foreground">
            Nothing else to run: the agent registers, sets up its route and opens its tunnel. Ready usually takes under a minute.
          </p>
          <div v-if="registered.length === 0" class="flex items-center gap-2 text-sm text-muted-foreground">
            <Loader2 class="size-4 animate-spin" />
            Waiting for the agent to register…
          </div>
          <div v-for="{ cluster, state } in registered" :key="cluster.context" class="space-y-1.5 rounded-md border p-3">
            <div class="flex items-center gap-2 text-sm">
              <span class="font-medium">{{ clusterLabel(cluster) }}</span>
              <span class="text-xs text-muted-foreground">{{ state.phaseLabel }}</span>
              <span v-if="state.ready" class="ml-auto flex items-center gap-1 text-xs text-status-success">
                <CheckCircle2 class="size-3.5" /> Ready
              </span>
              <span v-else-if="state.health !== 'inactive'" class="ml-auto text-xs" :class="state.tone === 'neutral' ? 'text-muted-foreground' : 'text-status-warning'">
                {{ state.summary }}
              </span>
            </div>
            <Button v-if="state.ready" variant="link" size="sm" class="h-auto p-0 text-xs" @click="emit('show-cluster', cluster.context); close()">
              Show in the table
            </Button>
          </div>
        </section>
      </div>

      <!-- This opening's read of the install parameters -->
      <p v-else-if="paramsState === 'loading'" class="text-sm text-muted-foreground">Loading install parameters…</p>
      <div v-else-if="paramsState === 'failed' || !params" class="flex items-center gap-3 text-sm" data-testid="connect-params-failed">
        <span class="text-destructive">{{ agents.installError || 'Install parameters are unavailable.' }}</span>
        <Button variant="outline" size="sm" class="h-7 text-xs" @click="loadParams">Retry</Button>
      </div>
      <div v-else-if="!params.ready" class="space-y-1 text-sm">
        <p class="font-medium">This hub cannot build an install command yet.</p>
        <p class="text-muted-foreground">{{ params.unavailableReason }}</p>
      </div>

      <!-- Step 1: token -->
      <form v-else class="space-y-3" @submit.prevent="create">
        <p class="text-sm text-muted-foreground">
          An agent runs in the cluster you connect and opens a tunnel to this hub. Its Kubernetes API is never exposed.
        </p>
        <div class="space-y-1">
          <label class="text-sm font-medium" for="agent-display-name">Cluster name</label>
          <Input id="agent-display-name" v-model="name" placeholder="prod-eu-1" :class="{ 'border-destructive': nameError }" />
          <p v-if="nameError" class="text-xs text-destructive">{{ nameError }}</p>
        </div>
        <div class="grid grid-cols-2 gap-3">
          <div class="space-y-1">
            <label class="text-sm font-medium" for="agent-token-ttl">Token valid for (hours)</label>
            <Input id="agent-token-ttl" v-model.number="ttlHours" type="number" min="1" :max="maxTtlHours" />
            <p class="text-xs text-muted-foreground">Up to {{ maxTtlHours }} h.</p>
          </div>
          <div class="space-y-1">
            <label class="text-sm font-medium" for="agent-token-installs">Clusters it may register</label>
            <Input id="agent-token-installs" v-model.number="installations" type="number" min="1" :max="maxInstallations" />
            <p class="text-xs text-muted-foreground">One token can connect several clusters.</p>
          </div>
        </div>
        <p v-if="createError" class="text-sm text-destructive">{{ createError }}</p>
      </form>

      <DialogFooter>
        <Button variant="ghost" @click="close">{{ created ? 'Done' : 'Cancel' }}</Button>
        <Button v-if="params?.ready && !created" :disabled="!formValid || creating" @click="create">
          <Loader2 v-if="creating" class="mr-1 size-4 animate-spin" />
          Create token
        </Button>
      </DialogFooter>
    </DialogContent>
  </Dialog>
</template>
