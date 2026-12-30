<template>
  <Dialog :open="open" @update:open="emit('update:open', $event)">
    <DialogContent ref="dialogRef" class="max-w-lg">
      <DialogHeader class="border-b border-border pb-3">
        <DialogTitle class="font-medium">Visibility of {{ countText }}</DialogTitle>
      </DialogHeader>

      <div class="space-y-4">
        <p class="text-xs text-muted-foreground" data-testid="bulk-visibility-targets">{{ targetsText }}</p>

        <VisibilityPolicyForm
          ref="policyForm"
          v-model:mode="mode"
          v-model:groups="groups"
          id-prefix="bulk-vis"
          @group-added="error = null"
        />

        <p class="text-xs text-muted-foreground">
          One change for all of them: if any is no longer in the catalog, none is changed. kubectl rules stay as
          they are.
        </p>
        <div v-if="error" class="space-y-1 text-sm text-destructive" data-testid="bulk-visibility-error">
          <p>{{ error }}</p>
          <p v-if="changed.length > 0" class="text-xs">Changed meanwhile: {{ changed.join(', ') }}.</p>
        </div>
      </div>

      <DialogFooter>
        <Button variant="ghost" tabindex="-1" @click="emit('update:open', false)">
          Cancel
          <KeyboardHint>Esc</KeyboardHint>
        </Button>
        <Button tabindex="-1" :disabled="visibility.saving || clusterIds.length === 0" data-testid="bulk-visibility-apply" @click="handleConfirm">
          Apply to {{ countText }}
          <KeyboardHint>Enter</KeyboardHint>
        </Button>
      </DialogFooter>
    </DialogContent>
  </Dialog>
</template>

<script setup lang="ts">
/**
 * BulkVisibilityDialog — one policy for many catalog members at once:
 * the shared VisibilityPolicyForm and one bulk write — all
 * or nothing, one revision. The form starts from the first row's policy when
 * every selected row has the same one, else from "Admins only".
 *
 * After a conflict the store has re-read the view; the dialog stays open, says
 * which of the selected clusters changed meanwhile and keeps the form, so the
 * admin reviews and applies again. A cluster that left the catalog is named
 * by Scout's refusal. Enter adds the typed group and applies otherwise.
 */
import { computed, onUnmounted, ref, useId, watch } from 'vue'
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Button } from '@/components/ui/button'
import { KeyboardHint } from '@/components/ui/kbd'
import { useDialogKeyboard } from '@/composables/keyboard/useDialogKeyboard'
import { useActionDialogsStore } from '@/stores/actionDialogsStore'
import { useClusterVisibilityStore } from '@/enterprise/stores/clusterVisibilityStore'
import { visibilityEntryLabel } from '@/enterprise/lib/clusterVisibility'
import type { ClusterVisibilityEntry, ClusterVisibilityMode } from '@/enterprise/services/adapters/types-visibility'
import VisibilityPolicyForm from './VisibilityPolicyForm.vue'

const props = defineProps<{
  open: boolean
  /** The selected catalog members (never orphans). */
  entries: ClusterVisibilityEntry[]
}>()

const emit = defineEmits<{
  'update:open': [value: boolean]
  /** The change was applied; the page clears its selection. */
  applied: []
}>()

/** How many names the dialog lists before "and N more". */
const LISTED = 5

const visibility = useClusterVisibilityStore()
const mode = ref<ClusterVisibilityMode>('CLUSTER_VISIBILITY_MODE_ADMIN_ONLY')
const groups = ref<string[]>([])
const policyForm = ref<InstanceType<typeof VisibilityPolicyForm> | null>(null)
const error = ref<string | null>(null)
const changed = ref<string[]>([])

const clusterIds = computed(() => props.entries.map(e => e.clusterId))
const countText = computed(() => `${props.entries.length} ${props.entries.length === 1 ? 'cluster' : 'clusters'}`)
const targetsText = computed(() => {
  const names = props.entries.slice(0, LISTED).map(visibilityEntryLabel)
  const more = props.entries.length - names.length
  return more > 0 ? `${names.join(', ')} and ${more} more.` : `${names.join(', ')}.`
})

function fillForm(): void {
  const policies = new Set(props.entries.map(e => JSON.stringify([e.policy.mode, e.policy.groups])))
  const first = props.entries[0]?.policy
  const shared = policies.size === 1 && first && first.mode !== 'CLUSTER_VISIBILITY_MODE_UNSPECIFIED'
  mode.value = shared ? first.mode : 'CLUSTER_VISIBILITY_MODE_ADMIN_ONLY'
  groups.value = shared ? [...first.groups] : []
  policyForm.value?.clearInput()
}

watch(() => props.open, (open) => {
  if (!open) return
  fillForm()
  error.value = null
  changed.value = []
}, { immediate: true })

async function handleSave(): Promise<void> {
  if (visibility.saving || clusterIds.value.length === 0) return
  const result = await visibility.setPolicyMany(clusterIds.value, { mode: mode.value, groups: groups.value })
  if (result.ok) {
    emit('applied')
    emit('update:open', false)
    return
  }
  error.value = result.error ?? 'The change was not saved.'
  changed.value = result.changed ?? []
}

function handleConfirm(): void {
  if (policyForm.value?.commitPendingGroup()) return
  void handleSave()
}

const dialogs = useActionDialogsStore()
const dialogId = `bulk-visibility-${useId()}`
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
