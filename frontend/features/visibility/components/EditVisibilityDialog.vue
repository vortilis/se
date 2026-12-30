<template>
  <Dialog :open="open" @update:open="emit('update:open', $event)">
    <DialogContent ref="dialogRef" class="max-w-lg">
      <DialogHeader class="border-b border-border pb-3">
        <DialogTitle class="font-medium">Visibility of {{ title }}</DialogTitle>
      </DialogHeader>

      <div class="max-h-[70vh] space-y-4 overflow-y-auto pr-1">
        <p v-if="entry?.invalid" class="rounded-md border border-status-warning/50 bg-status-warning/5 px-3 py-2 text-xs">
          The stored entry is invalid, so only admins see this cluster now. Set a policy or reset it.
        </p>

        <VisibilityPolicyForm
          ref="policyForm"
          v-model:mode="mode"
          v-model:groups="groups"
          id-prefix="vis"
          role="group"
          aria-label="Who sees the cluster"
          :unset="{ label: 'Default', hint: visibilityDefaultHint }"
          @group-added="error = null"
        />

        <p class="text-xs text-muted-foreground">
          Admins always see every cluster. Visibility does not change Kubernetes permissions: what a user may
          do inside a cluster still comes from RBAC.
        </p>

        <div v-if="kubectlRow" class="space-y-2 border-t pt-3" data-testid="visibility-kubectl">
          <h3 class="text-sm font-medium">kubectl through VorPilot</h3>
          <p v-if="kubectlRow.unsupported" class="text-xs text-muted-foreground">
            Not supported for this cluster: {{ kubectlRow.unsupportedReason }}.
          </p>
          <KubectlRuleEditor
            v-else
            ref="kubectlEditor"
            v-model="kubectlRule"
            id-prefix="vis-kubectl"
            role="group"
            aria-label="Who may use kubectl on the cluster"
            :default-label="kubectlDefaultLabel"
          />
          <p class="text-xs text-muted-foreground">Only users who see the cluster can use kubectl on it.</p>
        </div>
        <p v-if="error" class="text-sm text-destructive" data-testid="visibility-dialog-error">{{ error }}</p>
      </div>

      <DialogFooter>
        <Button
          v-if="entry && hasOwn(entry)"
          variant="ghost"
          class="mr-auto"
          tabindex="-1"
          :disabled="saving || visibility.saving"
          @click="handleReset"
        >
          Reset to default
        </Button>
        <Button variant="ghost" tabindex="-1" @click="emit('update:open', false)">
          Cancel
          <KeyboardHint>Esc</KeyboardHint>
        </Button>
        <Button tabindex="-1" :disabled="saving || visibility.saving" @click="handleConfirm">
          Save
          <KeyboardHint>Enter</KeyboardHint>
        </Button>
      </DialogFooter>
    </DialogContent>
  </Dialog>
</template>

<script setup lang="ts">
/**
 * EditVisibilityDialog — sets who sees one catalog member
 * with the shared VisibilityPolicyForm, or resets the cluster to its default.
 *
 * Enter adds the typed group when the input holds one and saves otherwise.
 * After a conflict the store has re-read the policy; the dialog stays open with
 * the message and shows the re-read policy, so the admin reviews the other
 * change and applies theirs again.
 *
 * On a hub with kubectl access a kubectl field sets the cluster's
 * own kubectl rule or leaves it on the default. Save writes visibility first,
 * then the kubectl rule (two writes to the one policy document; the second
 * reads the fresh revision).
 *
 * "Default" is a choice of its own in the form: a cluster
 * that follows the default and one with a rule that says the same today part
 * ways when the default changes. Saving a cluster left on "Default" writes no
 * rule for it.
 */
import { computed, nextTick, onUnmounted, ref, useId, watch } from 'vue'
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Button } from '@/components/ui/button'
import { KeyboardHint } from '@/components/ui/kbd'
import { useDialogKeyboard } from '@/composables/keyboard/useDialogKeyboard'
import { useActionDialogsStore } from '@/stores/actionDialogsStore'
import { useClusterVisibilityStore } from '@/enterprise/stores/clusterVisibilityStore'
import { kubectlRowKey, useKubectlPolicyStore } from '@/enterprise/stores/kubectlPolicyStore'
import { VISIBILITY_CONFLICT_TEXT, visibilityEntryLabel } from '@/enterprise/lib/clusterVisibility'
import { defaultVisibilityText } from '@/enterprise/lib/defaultAccess'
import { kubectlRuleText } from '@/enterprise/lib/kubectlPolicy'
import KubectlRuleEditor from '@/enterprise/features/kubectl/components/KubectlRuleEditor.vue'
import VisibilityPolicyForm from './VisibilityPolicyForm.vue'
import type { ClusterVisibilityEntry, ClusterVisibilityMode } from '@/enterprise/services/adapters/types-visibility'
import type { KubectlRule } from '@/enterprise/services/adapters/types-kube-access'

const props = defineProps<{
  open: boolean
  entry: ClusterVisibilityEntry | null
}>()

const emit = defineEmits<{
  'update:open': [value: boolean]
}>()

const visibility = useClusterVisibilityStore()

/** The form's "Default": no entry of the cluster's own. */
const DEFAULT_MODE: ClusterVisibilityMode = 'CLUSTER_VISIBILITY_MODE_UNSPECIFIED'
const mode = ref<ClusterVisibilityMode>(DEFAULT_MODE)
const groups = ref<string[]>([])
const policyForm = ref<InstanceType<typeof VisibilityPolicyForm> | null>(null)
const error = ref<string | null>(null)

const title = computed(() => (props.entry ? visibilityEntryLabel(props.entry) : ''))

const kubectl = useKubectlPolicyStore()
const kubectlEditor = ref<InstanceType<typeof KubectlRuleEditor> | null>(null)
/** The cluster's own kubectl rule in the form; null = the default. */
const kubectlRule = ref<KubectlRule | null>(null)
/** The rule the form was filled with (JSON), to tell an edit from none. */
const kubectlInitial = ref('null')
/** One Save at a time across both writes and their reloads. */
const saving = ref(false)

const kubectlRow = computed(() => {
  if (!props.entry || !kubectl.available || !kubectl.loaded) return null
  return kubectl.rowsByKey.get(kubectlRowKey(props.entry.provider, props.entry.clusterId)) ?? null
})

const kubectlDefaultLabel = computed(() => {
  const policy = kubectl.policy
  if (!policy || !props.entry) return ''
  return `Now: ${kubectlRuleText(props.entry.provider === 'CLUSTER_PROVIDER_REMOTE' ? policy.agentDefault : policy.directDefault)}.`
})
const visibilityDefaultHint = computed(() => `Now: ${defaultVisibilityText(visibility.defaultPolicy, props.entry?.provider)}.`)

const kubectlChanged = computed(() => JSON.stringify(kubectlRule.value) !== kubectlInitial.value)
/** Who sees the cluster, as the form has it now and as it was filled. */
const visibilityForm = computed(() =>
  JSON.stringify([mode.value, mode.value === 'CLUSTER_VISIBILITY_MODE_GROUPS' ? groups.value : []]))
const visibilityInitial = ref('')
const visibilityTouched = computed(() => visibilityForm.value !== visibilityInitial.value)

function fillKubectl(): void {
  const row = kubectlRow.value
  kubectlRule.value = row?.explicit ? { mode: row.rule.mode, groups: [...row.rule.groups] } : null
  kubectlInitial.value = JSON.stringify(kubectlRule.value)
}

/** The cluster has an entry of its own, readable or not. */
const hasOwn = (entry: ClusterVisibilityEntry) => entry.explicit || entry.invalid

const ownRule = computed(() =>
  props.entry && hasOwn(props.entry) ? JSON.stringify([props.entry.policy, props.entry.invalid]) : 'default')
/** The rule the form was filled from. */
let filledFrom = ''

// Fill the form from the row; an invalid entry or a mode newer than this
// client starts from the current effective mode only.
function fillVisibility(): void {
  if (!props.entry) return
  const policy = props.entry.policy
  if (!hasOwn(props.entry)) mode.value = DEFAULT_MODE
  else mode.value = policy.mode === 'CLUSTER_VISIBILITY_MODE_UNSPECIFIED' ? 'CLUSTER_VISIBILITY_MODE_ADMIN_ONLY' : policy.mode
  groups.value = [...policy.groups]
  policyForm.value?.clearInput()
  visibilityInitial.value = visibilityForm.value
  filledFrom = ownRule.value
}

function fillForm(): void {
  if (!props.entry) return
  fillVisibility()
  fillKubectl()
}

// The page re-reads the policy while the dialog is open: on a new cluster, on
// Refresh. A write then goes out with the fresh revision, so a form that still
// showed the old rule would undo what another admin set meanwhile, and no
// conflict would say so. An untouched form follows; a touched one starts over.
watch(ownRule, () => {
  if (props.open && !saving.value) followRow()
})

function followRow(): void {
  if (ownRule.value === filledFrom) return
  if (!visibilityTouched.value) {
    fillVisibility()
    return
  }
  fillForm()
  error.value = VISIBILITY_CONFLICT_TEXT
}

// The kubectl policy loads alongside visibility: when the dialog opened first,
// fill the kubectl field once its row arrives, unless the admin already
// touched it — a "Default" shown for an explicit rule would delete it on Save.
watch(kubectlRow, (row, previous) => {
  if (props.open && row && !previous && !kubectlChanged.value) fillKubectl()
})

watch(
  () => props.open,
  (open) => {
    if (!open) return
    fillForm()
    error.value = null
  },
  { immediate: true },
)

// After a conflict the store has re-read the policy and the page passes the
// fresh row: show it, so "review and apply again" reviews the other admin's
// change instead of re-sending this form over it.
async function showReloadedPolicy(): Promise<void> {
  await nextTick()
  fillForm()
}

function handleSave(): Promise<void> {
  return writing(save)
}

/**
 * Runs one write of the dialog. The watch on the row stays quiet meanwhile:
 * the write moves the row itself. A failed one leaves the form open over
 * whatever was read after it, which may be another admin's rule.
 */
async function writing(run: (entry: ClusterVisibilityEntry) => Promise<boolean>): Promise<void> {
  if (!props.entry || saving.value || visibility.saving || kubectl.saving) return
  saving.value = true
  try {
    const saved = await run(props.entry)
    await nextTick()
    if (!saved) followRow()
  } finally {
    saving.value = false
  }
}

/** True when everything was saved and the dialog closes. */
async function save(entry: ClusterVisibilityEntry): Promise<boolean> {
  const kubectlEdit = kubectlRow.value && !kubectlRow.value.unsupported && kubectlChanged.value
  const toDefault = mode.value === DEFAULT_MODE
  const writeVisibility = toDefault ? visibilityTouched.value && hasOwn(entry) : !kubectlEdit || visibilityTouched.value
  if (writeVisibility) {
    const result = toDefault
      ? await visibility.resetToDefault(entry.clusterId)
      : await visibility.setPolicy(entry.clusterId, { mode: mode.value, groups: groups.value })
    if (!result.ok) {
      error.value = result.error ?? 'The change was not saved.'
      if (result.conflict) await showReloadedPolicy()
      return false
    }
  }
  if (kubectlEdit) {
    const result = await kubectl.setClusterRule(entry.clusterId, kubectlRule.value)
    // The kubectl write moved the revision both policies share: the visibility
    // store must read it, or its next write is refused as a conflict.
    void visibility.load()
    if (!result.ok) {
      const reason = result.error ?? 'unknown error'
      error.value = writeVisibility
        ? `Visibility was saved; the kubectl rule was not: ${reason}`
        : `The kubectl rule was not saved: ${reason}`
      // What was saved is no longer an edit of this form.
      if (writeVisibility) {
        await nextTick()
        fillVisibility()
      }
      return false
    }
  }
  emit('update:open', false)
  return true
}

function handleReset(): Promise<void> {
  return writing(async (entry) => {
    const result = await visibility.resetToDefault(entry.clusterId)
    if (result.ok) {
      emit('update:open', false)
      return true
    }
    error.value = result.error ?? 'The cluster was not reset.'
    if (result.conflict) await showReloadedPolicy()
    return false
  })
}

// Enter and Save add a typed group (visibility or kubectl) first, and save when nothing is typed.
function handleConfirm(): void {
  if (kubectlEditor.value?.commitPendingGroup()) return
  if (policyForm.value?.commitPendingGroup()) return
  void handleSave()
}

const dialogs = useActionDialogsStore()
const dialogId = `edit-visibility-${useId()}`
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
