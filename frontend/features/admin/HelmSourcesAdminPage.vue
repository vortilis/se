<script setup lang="ts">
/**
 * HelmSourcesAdminPage — the Chart sources tab of the Admins area
 * (/admin/chart-sources): where the Helm releases pages look for newer chart
 * versions. The hub chart's values (scout.helmSources) are listed read-only;
 * the hub's own list is edited here and added after them, on every replica at
 * once, without a redeploy. A password only goes in: the form takes a new
 * one, never shows the stored one. A change shows the list the answering
 * replica holds (another replica's watch may lag a moment). "Internal
 * addresses" is offered only where the hub's values allow it; a source named
 * like a values source is marked as not used. The hub tries a source before
 * saving it (Test tries it alone); one that cannot be read is saved only on
 * "Save anyway". The Artifact Hub switch lets "Install chart" search the
 * public catalog; it is locked while the hub chart's values turn it on.
 *
 * For an admin of VorPilot Server; while the session is still loading
 * the tab waits rather than calling Scout, which enforces admin anyway.
 */
import { computed, onMounted, onUnmounted, ref, shallowRef, watch } from 'vue'
import { Code, ConnectError } from '@connectrpc/connect'
import { KeyRound, Loader2, Pencil, Plus, RefreshCw, Trash2, TriangleAlert } from 'lucide-vue-next'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Input } from '@/components/ui/input'
import HelmPicker from '@/features/reports/helm/HelmPicker.vue'
import { useScoutClient } from '@/services/scoutClient'
import { useAgentOnboarding } from '@/enterprise/composables/useAgentOnboarding'
import { hubErrorText } from '@/enterprise/lib/hubError'
import { checkFailedText, checkPassedText, formGeneration, type HelmSourceCheck } from '@/features/settings/helmSourceCheck'
import type { HubHelmSource, HubHelmSourceInput, HubHelmSources } from '@/enterprise/services/adapters/types-helm-sources'

const KINDS = [
  { value: 'http', label: 'HTTP repository (index.yaml)' },
  { value: 'oci', label: 'OCI registry' },
]

const client = useScoutClient()
const { visibilityOffered, resolving } = useAgentOnboarding()

const state = shallowRef<HubHelmSources | null>(null)
const loading = ref(false)
const loadError = ref('')

interface Form {
  previousName: string
  name: string
  kind: string
  url: string
  allowInternal: boolean
  username: string
  password: string
  forget: boolean
}
/** The form: null when closed; previousName '' adds a source. */
const form = ref<Form | null>(null)
const formError = ref('')
const saving = ref(false)
const removing = ref('')
/** The last check of the form as it stands: null before one, or after an edit. */
const check = ref<HelmSourceCheck | null>(null)
const testing = ref(false)

function helmSourcesErrorText(err: unknown): string {
  if (err instanceof ConnectError && err.code === Code.PermissionDenied) return 'Only VorPilot admins can change the chart sources.'
  return hubErrorText(err)
}

async function load(): Promise<void> {
  if (!client.helmSources || loading.value) return
  loading.value = true
  try {
    state.value = await client.helmSources.list()
    loadError.value = ''
  } catch (err) {
    loadError.value = helmSourcesErrorText(err)
  } finally {
    loading.value = false
  }
}

function start(): void {
  if (visibilityOffered.value && !state.value) void load()
}
onMounted(start)
watch(visibilityOffered, start)

function add(): void {
  form.value = { previousName: '', name: '', kind: 'http', url: '', allowInternal: false, username: '', password: '', forget: false }
  formError.value = ''
}

function edit(source: HubHelmSource): void {
  form.value = {
    previousName: source.name, name: source.name, kind: source.kind, url: source.url,
    allowInternal: source.allowInternal, username: source.username, password: '', forget: false,
  }
  formError.value = ''
}

const editing = computed(() => state.value?.added.find(s => s.name === form.value?.previousName))
const urlHint = computed(() => (form.value?.kind === 'oci' ? 'oci://registry.example.com/charts' : 'https://charts.example.com'))
const locked = computed(() => !!state.value?.unreadable)
// A check speaks of the form as it was: any edit makes it stale, and an
// answer still on its way when the form changed is dropped.
const generation = formGeneration()
watch(form, () => {
  check.value = null
  generation.bump()
}, { deep: true })
/** The form names no credentials: no user, no new password, none kept. */
const anonymous = computed(() => {
  const f = form.value
  return !!f && !f.username.trim() && !f.password && (!editing.value?.hasPassword || f.forget)
})

function input(skipCheck: boolean): HubHelmSourceInput {
  const f = form.value!
  return {
    previousName: f.previousName, name: f.name, kind: f.kind, url: f.url,
    allowInternal: f.allowInternal && !!state.value?.allowInternalPermitted,
    username: f.username, password: f.password, setPassword: f.password !== '' || f.forget, skipCheck,
  }
}

async function test(): Promise<void> {
  if (!form.value || testing.value || !client.helmSources) return
  testing.value = true
  formError.value = ''
  const fresh = generation.start()
  try {
    const result = await client.helmSources.check(input(false))
    if (fresh()) check.value = result
  } catch (err) {
    if (fresh()) formError.value = helmSourcesErrorText(err)
  } finally {
    testing.value = false
  }
}

async function save(skipCheck = false): Promise<void> {
  if (!form.value || saving.value || !client.helmSources) return
  saving.value = true
  formError.value = ''
  const fresh = generation.start()
  try {
    const saved = await client.helmSources.save(input(skipCheck))
    state.value = saved.sources
    if (saved.checkError) {
      // Not saved: "Save anyway" is offered — unless the form changed
      // meanwhile, when that answer is about a form that is gone.
      if (fresh()) check.value = { error: saved.checkError, charts: 0 }
      return
    }
    form.value = null
  } catch (err) {
    formError.value = helmSourcesErrorText(err)
  } finally {
    saving.value = false
  }
}

const switchingHub = ref(false)
const hubError = ref('')

async function setArtifactHub(enabled: boolean): Promise<void> {
  if (!client.helmSources || switchingHub.value) return
  switchingHub.value = true
  hubError.value = ''
  try {
    state.value = await client.helmSources.setArtifactHub(enabled)
  } catch (err) {
    hubError.value = helmSourcesErrorText(err)
  } finally {
    switchingHub.value = false
  }
}

let removingTimer: ReturnType<typeof setTimeout> | undefined

function disarmRemove(): void {
  clearTimeout(removingTimer)
  removing.value = ''
}
onUnmounted(disarmRemove)

async function remove(name: string): Promise<void> {
  if (!client.helmSources) return
  const confirmed = removing.value === name
  disarmRemove()
  if (!confirmed) {
    removing.value = name // a second click within 4 s confirms
    removingTimer = setTimeout(disarmRemove, 4000)
    return
  }
  try {
    state.value = await client.helmSources.remove(name)
  } catch (err) {
    loadError.value = helmSourcesErrorText(err)
  }
}
</script>

<template>
  <div class="flex h-full flex-col overflow-hidden bg-background">
    <div v-if="!visibilityOffered" class="flex items-center gap-2 p-6 text-sm text-muted-foreground">
      <template v-if="resolving">
        <Loader2 class="size-4 animate-spin" />
        Loading…
      </template>
      <template v-else>Chart sources are managed by the hub's administrators.</template>
    </div>

    <div v-else class="flex-1 space-y-5 overflow-y-auto p-4 text-sm" data-testid="hub-helm-sources">
      <div class="flex items-center gap-3">
        <p class="flex-1 text-muted-foreground">
          Where the Helm releases pages look for newer chart versions and "Install chart" looks for charts. Sources
          added here apply at once on every replica, after the ones the hub chart's values set.
        </p>
        <Button size="sm" variant="outline" :disabled="loading" @click="load()">
          <RefreshCw class="mr-1 size-4" :class="{ 'animate-spin': loading }" />
          Refresh
        </Button>
      </div>

      <p v-if="loadError" class="rounded-md border border-destructive/50 bg-destructive/5 px-3 py-2" data-testid="hub-helm-sources-error">
        {{ loadError }}
      </p>
      <div v-if="!state && loading" class="flex items-center gap-2 text-muted-foreground">
        <Loader2 class="size-4 animate-spin" />
        Loading the chart sources…
      </div>

      <template v-if="state">
        <section class="space-y-1">
          <h2 class="font-semibold">From the hub chart's values</h2>
          <p v-if="state.configured.length === 0" class="text-muted-foreground">None (scout.helmSources is empty).</p>
          <ul v-else class="space-y-0.5" data-testid="hub-helm-sources-configured">
            <li v-for="source in state.configured" :key="source.name" class="flex items-center gap-2">
              <span class="font-medium">{{ source.name }}</span>
              <span class="rounded-sm bg-muted px-1 text-xs uppercase">{{ source.kind }}</span>
              <span class="min-w-0 flex-1 truncate text-muted-foreground">{{ source.url }}</span>
              <span v-if="source.allowInternal" class="text-xs text-muted-foreground">internal addresses allowed</span>
              <span v-if="source.credentialsSecret" class="text-xs text-muted-foreground">credentials from Secret {{ source.credentialsSecret }}</span>
            </li>
          </ul>
          <p class="text-xs text-muted-foreground">Change these in the hub chart's values and upgrade the release.</p>
        </section>

        <section class="space-y-1">
          <h2 class="font-semibold">Added here</h2>
          <p v-if="state.loading" class="text-muted-foreground">This replica has not read the list yet. Refresh in a moment.</p>
          <p
            v-if="state.unreadable"
            class="rounded-md border border-destructive/50 bg-destructive/5 px-3 py-2"
            data-testid="hub-helm-sources-unreadable"
          >
            The stored list cannot be read, so none of it is used and it cannot be changed here: {{ state.unreadable }}.
            Fix or delete the Secret scout-helm-sources in the hub's namespace.
          </p>
          <p v-if="state.added.length === 0 && !form && !state.unreadable" class="text-muted-foreground">
            None yet. Add a repository or an OCI registry the hub's values do not list.
          </p>
          <ul class="space-y-1" data-testid="hub-helm-sources-added">
            <li v-for="source in state.added" :key="source.name" class="flex items-center gap-2">
              <span class="font-medium">{{ source.name }}</span>
              <span class="rounded-sm bg-muted px-1 text-xs uppercase">{{ source.kind }}</span>
              <span class="min-w-0 flex-1 truncate text-muted-foreground">{{ source.url }}</span>
              <span
                v-if="source.shadowed" class="flex items-center gap-1 text-xs text-status-warning"
                :data-testid="`hub-helm-source-shadowed-${source.name}`"
              >
                <TriangleAlert class="size-3.5" />
                Not used: the values have a source of this name
              </span>
              <span v-if="source.allowInternal" class="text-xs text-muted-foreground">
                {{ state.allowInternalPermitted ? 'internal addresses allowed' : 'internal addresses (not allowed by the hub\'s values)' }}
              </span>
              <span v-if="source.username" class="text-xs text-muted-foreground">{{ source.username }}</span>
              <KeyRound v-if="source.hasPassword" class="size-3.5 text-muted-foreground" title="A password is stored" />
              <Button variant="ghost" size="sm" class="h-7 px-2" title="Edit" :disabled="locked" @click="edit(source)">
                <Pencil class="size-3.5" />
              </Button>
              <Button
                variant="ghost" size="sm" class="h-7 px-2" :class="removing === source.name ? 'text-destructive' : ''"
                :title="removing === source.name ? 'Click again to remove' : 'Remove'" :disabled="locked"
                :data-testid="`hub-helm-source-remove-${source.name}`"
                @click="remove(source.name)"
              >
                <Trash2 class="size-3.5" />
                <span v-if="removing === source.name" class="ml-1 text-xs">Remove?</span>
              </Button>
            </li>
          </ul>

          <div v-if="form" class="mt-3 space-y-2 rounded-md border p-3" data-testid="hub-helm-source-form">
            <div class="flex flex-wrap items-center gap-2">
              <Input v-model="form.name" placeholder="Name" aria-label="Name" class="h-8 w-40" data-testid="hub-helm-source-name" />
              <HelmPicker v-model="form.kind" :options="KINDS" label="Source kind" />
            </div>
            <Input v-model="form.url" :placeholder="urlHint" aria-label="URL" class="h-8" data-testid="hub-helm-source-url" />
            <label v-if="state.allowInternalPermitted" class="flex items-center gap-1.5 text-xs text-muted-foreground">
              <Checkbox v-model="form.allowInternal" data-testid="hub-helm-source-internal" />
              The source is inside the cluster or a private network (allows internal addresses)
            </label>
            <p v-else class="text-xs text-muted-foreground" data-testid="hub-helm-source-internal-off">
              Sources added here reach public addresses only. The hub chart's scout.helmSourcesAdmin.allowInternal
              lets them reach a repository inside the cluster or your network.
            </p>
            <div class="flex flex-wrap items-center gap-2">
              <Input v-model="form.username" placeholder="User name (optional)" aria-label="User name" class="h-8 w-48" />
              <Input
                v-model="form.password" type="password" autocomplete="new-password" aria-label="Password" class="h-8 w-56" data-testid="hub-helm-source-password"
                :placeholder="editing?.hasPassword ? 'New password (empty keeps the stored one)' : 'Password or token (optional)'"
              />
              <label v-if="editing?.hasPassword" class="flex items-center gap-1.5 text-xs text-muted-foreground">
                <Checkbox v-model="form.forget" :disabled="form.password !== ''" />
                Forget the stored password
              </label>
            </div>
            <p class="text-xs text-muted-foreground">
              The password is kept in the Secret scout-helm-sources in the hub's namespace and never shown again.
            </p>
            <p v-if="formError" class="text-status-error" data-testid="hub-helm-source-error">{{ formError }}</p>
            <p v-if="check" :class="check.error ? 'text-status-warning' : 'text-status-success'" data-testid="hub-helm-source-check">
              {{ check.error ? checkFailedText(check) : checkPassedText(check, anonymous) }}
            </p>
            <div class="flex gap-2">
              <Button size="sm" :disabled="saving || !form.name.trim() || !form.url.trim()" data-testid="hub-helm-source-save" @click="save()">
                Save
              </Button>
              <Button
                v-if="check?.error" size="sm" variant="outline" :disabled="saving" data-testid="hub-helm-source-save-anyway"
                @click="save(true)"
              >
                Save anyway
              </Button>
              <Button
                size="sm" variant="outline" :disabled="testing || !form.name.trim() || !form.url.trim()" data-testid="hub-helm-source-test"
                @click="test"
              >
                {{ testing ? 'Testing…' : 'Test' }}
              </Button>
              <Button size="sm" variant="outline" @click="form = null">Cancel</Button>
            </div>
          </div>
          <Button v-if="!form && !locked" variant="outline" size="sm" class="mt-3" data-testid="hub-helm-source-add" @click="add">
            <Plus class="mr-1 size-4" />
            Add a source
          </Button>
        </section>

        <section class="space-y-1" data-testid="hub-artifact-hub">
          <h2 class="font-semibold">Artifact Hub</h2>
          <label class="flex items-center gap-1.5">
            <Checkbox
              :model-value="state.artifactHub || state.artifactHubByValues"
              :disabled="state.artifactHubByValues || switchingHub || !!state.loading"
              data-testid="hub-artifact-hub-switch"
              @update:model-value="setArtifactHub($event === true)"
            />
            Search Artifact Hub in "Install chart" and install the charts it lists
          </label>
          <p class="text-xs text-muted-foreground">
            A chart found there installs from the repository the catalog names, at public addresses only and never with
            credentials. Anyone can publish on Artifact Hub: users see where a chart comes from and whether its publisher
            is verified. Leave it off where the hub has no way out to the internet.
          </p>
          <p v-if="state.artifactHubByValues" class="text-xs text-muted-foreground" data-testid="hub-artifact-hub-by-values">
            On by the hub chart's values (scout.artifactHub.enabled): change it there.
          </p>
          <p v-if="hubError" class="text-status-error" data-testid="hub-artifact-hub-error">{{ hubError }}</p>
        </section>
      </template>
    </div>
  </div>
</template>
