<template>
  <Dialog :open="open" @update:open="emit('update:open', $event)">
    <DialogContent ref="dialogRef" class="max-w-2xl">
      <DialogHeader class="border-b border-border pb-3">
        <DialogTitle class="font-medium">Default access</DialogTitle>
      </DialogHeader>

      <div class="max-h-[65vh] space-y-4 overflow-y-auto pr-1">
        <p class="text-xs text-muted-foreground">
          For every cluster without a rule of its own, connected now or later. Admins always see every cluster.
        </p>
        <p
          v-if="visibility.defaultPolicy?.invalid"
          class="rounded-md border border-status-warning/50 bg-status-warning/5 px-3 py-2 text-xs"
          data-testid="default-access-invalid"
        >
          The stored default cannot be read, so only admins see clusters without a rule of their own. Saving replaces it.
        </p>

        <div class="grid gap-6 sm:grid-cols-2">
          <div class="space-y-2">
            <h3 class="text-sm font-medium">Who sees the cluster</h3>
            <VisibilityPolicyForm
              ref="policyForm"
              v-model:mode="mode"
              v-model:groups="groups"
              id-prefix="default-vis"
              role="group"
              aria-label="Who sees the cluster"
              :unset="{ label: 'Built-in', hint: BUILT_IN_VISIBILITY_TEXT }"
              @group-added="error = null"
            />
          </div>
          <div v-if="kubectl.available && kubectl.policy" class="space-y-2" data-testid="default-access-kubectl">
            <h3 class="text-sm font-medium">Who may use kubectl on it</h3>
            <KubectlRuleEditor
              ref="kubectlEditor"
              v-model="kubectlRule"
              id-prefix="default-kubectl"
              role="group"
              aria-label="Who may use kubectl on the cluster"
              default-title="Leave as is"
              :default-label="kubectlKeepLabel"
            />
          </div>
        </div>

        <div class="space-y-2 border-t pt-3" data-testid="default-access-changes">
          <h3 class="text-sm font-medium">What changes now</h3>
          <p v-if="blocked" class="text-xs text-muted-foreground" data-testid="default-access-blocked">{{ blocked }}</p>
          <p v-else-if="invalidForm" class="text-xs text-muted-foreground">{{ invalidForm }}</p>
          <p v-else-if="groupsOfChanges.length === 0" class="text-xs text-muted-foreground">
            Nothing for the clusters connected now.
          </p>
          <template v-else>
            <div v-for="part in groupsOfChanges" :key="part.title" class="space-y-1">
              <p class="text-xs font-medium text-muted-foreground">{{ part.title }}</p>
              <ul class="space-y-1">
                <li v-for="change in part.changes" :key="change.key" class="text-sm" :data-testid="`default-access-change-${part.id}`">
                  <span class="font-medium">{{ clusterCountText(change) }}:</span>
                  {{ change.from }} → {{ change.to }}
                  <span class="block text-xs text-muted-foreground">
                    {{ shownNames(part.id, change) }}
                    <button
                      v-if="change.clusters.length > LISTED && !expanded.has(part.id + change.key)"
                      type="button"
                      class="text-primary underline-offset-4 hover:underline"
                      @click="expand(part.id + change.key)"
                    >and {{ change.clusters.length - LISTED }} more</button>
                  </span>
                </li>
              </ul>
            </div>
            <p v-if="narrows" class="text-xs text-status-warning" data-testid="default-access-narrows">
              {{ narrows }}
            </p>
          </template>
        </div>
        <p v-if="error" class="text-sm text-destructive" data-testid="default-access-error">{{ error }}</p>
      </div>

      <DialogFooter>
        <Button variant="ghost" tabindex="-1" @click="emit('update:open', false)">
          Cancel
          <KeyboardHint>Esc</KeyboardHint>
        </Button>
        <Button
          tabindex="-1"
          :disabled="!!blocked || visibility.saving || kubectl.saving"
          data-testid="default-access-save"
          @click="handleConfirm"
        >
          Save
          <KeyboardHint>Enter</KeyboardHint>
        </Button>
      </DialogFooter>
    </DialogContent>
  </Dialog>
</template>

<script setup lang="ts">
/**
 * DefaultAccessDialog — the hub-wide default: who sees a
 * cluster without a rule of its own and who may use kubectl on it, saved in
 * one write.
 *
 * It changes clusters that are connected already, so it says which and how
 * before saving (lib/defaultAccess). That is only true of one state of the
 * policy: the visibility and the kubectl halves are read apart, and Save waits
 * until both are of one revision. A policy that moves while the dialog is open
 * fills the form again, as after a refused write: the admin decides anew.
 *
 * The two stored kubectl defaults (kubeconfig, agent) become one with the
 * first change of the kubectl half. Until then "Leave as is" keeps them, and
 * the kubectl policy is not written.
 */
import { computed, nextTick, onUnmounted, ref, shallowRef, useId, watch } from 'vue'
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Button } from '@/components/ui/button'
import { KeyboardHint } from '@/components/ui/kbd'
import { useDialogKeyboard } from '@/composables/keyboard/useDialogKeyboard'
import { useActionDialogsStore } from '@/stores/actionDialogsStore'
import { useClusterVisibilityStore } from '@/enterprise/stores/clusterVisibilityStore'
import { useKubectlPolicyStore } from '@/enterprise/stores/kubectlPolicyStore'
import { VISIBILITY_CONFLICT_TEXT, validateVisibilityPolicy } from '@/enterprise/lib/clusterVisibility'
import { kubectlDefaultsText, validateKubectlRule } from '@/enterprise/lib/kubectlPolicy'
import { BUILT_IN_VISIBILITY_TEXT, clusterCountText, defaultAccessChanges, type AccessChange } from '@/enterprise/lib/defaultAccess'
import KubectlRuleEditor from '@/enterprise/features/kubectl/components/KubectlRuleEditor.vue'
import VisibilityPolicyForm from './VisibilityPolicyForm.vue'
import type { ClusterVisibilityMode, ClusterVisibilityPolicy } from '@/enterprise/services/adapters/types-visibility'
import type { KubectlRule } from '@/enterprise/services/adapters/types-kube-access'

const props = defineProps<{ open: boolean }>()
const emit = defineEmits<{ 'update:open': [value: boolean] }>()

const LISTED = 5
/** Reads of both halves in a row that may still come back apart. */
const MAX_REREADS = 3
const UNSET: ClusterVisibilityMode = 'CLUSTER_VISIBILITY_MODE_UNSPECIFIED'

const visibility = useClusterVisibilityStore()
const kubectl = useKubectlPolicyStore()

const mode = ref<ClusterVisibilityMode>(UNSET)
const groups = ref<string[]>([])
/** null = "Leave as is". */
const kubectlRule = ref<KubectlRule | null>(null)
const policyForm = ref<InstanceType<typeof VisibilityPolicyForm> | null>(null)
const kubectlEditor = ref<InstanceType<typeof KubectlRuleEditor> | null>(null)
const error = ref<string | null>(null)
/** The revision the form was filled from. */
const basedOn = ref('')
const rereads = ref(0)
/** This dialog's own write moves the revision too. */
let writing = false
const expanded = shallowRef(new Set<string>())

const policy = computed<ClusterVisibilityPolicy | null>(() =>
  mode.value === UNSET ? null : { mode: mode.value, groups: mode.value === 'CLUSTER_VISIBILITY_MODE_GROUPS' ? groups.value : [] })

const kubectlKeepLabel = computed(() =>
  kubectl.policy ? `Now: ${kubectlDefaultsText(kubectl.policy, { direct: true, agent: true })}.` : '')

/** Both halves were read, but of two revisions. */
const apart = computed(() => kubectl.available && kubectl.loaded && kubectl.revision !== visibility.revision)

/** Why the consequences cannot be told, and so nothing may be saved. */
const blocked = computed(() => {
  if (visibility.loadError) return `The current rules could not be read: ${visibility.loadError}`
  // A default newer than this page would read as "Built-in", and saving would remove it.
  if (visibility.defaultPolicy?.policy?.mode === UNSET) return 'The hub has a default this page does not know. Reload the page.'
  if (!kubectl.available) return null
  if (kubectl.loadError) return `The kubectl rules could not be read: ${kubectl.loadError}`
  if (apart.value && rereads.value >= MAX_REREADS) return 'The rules keep changing. Close this dialog and open it again.'
  return !kubectl.loaded || apart.value ? 'Reading the current rules…' : null
})

const invalidForm = computed(() =>
  (policy.value && validateVisibilityPolicy(policy.value)) ?? (kubectlRule.value && validateKubectlRule(kubectlRule.value)))

const changes = computed(() => defaultAccessChanges(
  visibility.rows, kubectl.available ? kubectl.rowsByKey : undefined, policy.value, kubectlRule.value ?? undefined))
const groupsOfChanges = computed(() => [
  { id: 'visibility', title: 'Who sees the cluster', changes: changes.value.visibility },
  { id: 'kubectl', title: 'Who has kubectl on it', changes: changes.value.kubectl },
].filter(part => part.changes.length > 0))
const narrows = computed(() => {
  if (changes.value.visibility.some(change => change.narrows)) {
    return 'Users who lose access are cut off at once: their open terminals, port forwards and kubectl on these clusters close.'
  }
  return changes.value.kubectl.some(change => change.narrows)
    ? 'Users who lose kubectl are cut off at once: their running kubectl commands on these clusters end.'
    : null
})

function shownNames(part: string, change: AccessChange): string {
  return (expanded.value.has(part + change.key) ? change.clusters : change.clusters.slice(0, LISTED)).join(', ')
}

function expand(key: string): void {
  expanded.value = new Set([...expanded.value, key])
}

/** What the stored default is, as the form shows it. */
function storedPolicy(): ClusterVisibilityPolicy {
  const stored = visibility.defaultPolicy
  // A default nobody can read closes: the form starts from what applies.
  if (stored?.invalid) return { mode: 'CLUSTER_VISIBILITY_MODE_ADMIN_ONLY', groups: [] }
  return stored?.policy ?? { mode: UNSET, groups: [] }
}

/** What the form was filled with, to tell an edit from none. */
let filled = ''

function policyTouched(): boolean {
  return JSON.stringify(policy.value) !== filled
}

function fillForm(): void {
  const stored = storedPolicy()
  mode.value = stored.mode
  groups.value = [...stored.groups]
  filled = JSON.stringify(policy.value)
  kubectlRule.value = null
  basedOn.value = visibility.revision
  expanded.value = new Set()
  policyForm.value?.clearInput()
}

watch(() => props.open, (open) => {
  if (!open) return
  fillForm()
  error.value = null
  rereads.value = 0
}, { immediate: true })

// A write on this page or by another admin may move one half only.
watch(apart, (value) => { if (!value) rereads.value = 0 })
watch(() => props.open && apart.value && !visibility.loading && !kubectl.loading, (reread) => {
  if (!reread || rereads.value >= MAX_REREADS) return
  rereads.value++
  void visibility.load()
  void kubectl.load()
}, { immediate: true })

// An untouched form follows the policy; a touched one was decided on other facts.
watch(() => visibility.revision, (revision) => {
  if (!props.open || writing || revision === basedOn.value) return
  const touched = policyTouched() || kubectlRule.value !== null
  fillForm()
  if (touched) error.value = VISIBILITY_CONFLICT_TEXT
})

async function handleSave(): Promise<void> {
  if (blocked.value || writing || visibility.saving || kubectl.saving) return
  if (invalidForm.value) {
    error.value = invalidForm.value
    return
  }
  if (!policyTouched() && !visibility.defaultPolicy?.invalid && !kubectlRule.value) {
    emit('update:open', false)
    return
  }
  writing = true
  const result = await visibility.setDefault(policy.value, kubectlRule.value ?? undefined, basedOn.value)
  // Both halves live in one document: the kubectl view is of an older revision now.
  void kubectl.load()
  if (result.ok) {
    emit('update:open', false)
  } else {
    if (result.conflict) fillForm()
    error.value = result.error ?? 'The change was not saved.'
  }
  // The watch on the revision runs after this tick.
  await nextTick()
  writing = false
}

// Enter and Save add a typed group first, and save when nothing is typed: the
// consequences on the screen are without that group.
function handleConfirm(): void {
  if (kubectlEditor.value?.commitPendingGroup()) return
  if (policyForm.value?.commitPendingGroup()) return
  void handleSave()
}

const dialogs = useActionDialogsStore()
const dialogId = `default-access-${useId()}`
watch(() => props.open, (open) => (open ? dialogs.pushDialog(dialogId) : dialogs.popDialog(dialogId)), { immediate: true })
onUnmounted(() => dialogs.popDialog(dialogId))

const { dialogRef } = useDialogKeyboard({
  open: computed(() => props.open),
  onCancel: () => emit('update:open', false),
  onConfirm: handleConfirm,
  depth: computed(() => dialogs.getDialogDepth(dialogId)),
})

defineExpose({ handleConfirm })
</script>
