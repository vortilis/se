<template>
  <Dialog :open="open" @update:open="emit('update:open', $event)">
    <DialogContent ref="dialogRef" class="max-w-lg">
      <DialogHeader class="border-b border-border pb-3">
        <DialogTitle class="font-medium">kubectl on {{ countText }}</DialogTitle>
      </DialogHeader>

      <div class="space-y-4">
        <p class="text-xs text-muted-foreground" data-testid="bulk-kubectl-targets">{{ targetsText }}</p>
        <p v-if="skipped.length > 0" class="text-xs text-muted-foreground" data-testid="bulk-kubectl-skipped">
          Skipped, kubectl cannot serve {{ skipped.length === 1 ? 'it' : 'them' }}: {{ skipped.map(visibilityEntryLabel).join(', ') }}.
        </p>

        <KubectlRuleEditor ref="ruleEditor" v-model="rule" id-prefix="bulk-kubectl" :default-label="defaultLabel" />

        <p class="text-xs text-muted-foreground">
          One change for all of them. Only users who see a cluster can use kubectl on it; visibility stays as it is.
        </p>
        <p v-if="error" class="text-sm text-destructive" data-testid="bulk-kubectl-error">{{ error }}</p>
      </div>

      <DialogFooter>
        <Button variant="ghost" tabindex="-1" @click="emit('update:open', false)">
          Cancel
          <KeyboardHint>Esc</KeyboardHint>
        </Button>
        <Button
          tabindex="-1"
          :disabled="kubectl.saving || targets.length === 0"
          data-testid="bulk-kubectl-apply"
          @click="handleConfirm"
        >
          Apply to {{ countText }}
          <KeyboardHint>Enter</KeyboardHint>
        </Button>
      </DialogFooter>
    </DialogContent>
  </Dialog>
</template>

<script setup lang="ts">
/**
 * BulkKubectlDialog — one kubectl rule for many catalog members at once,
 * or "Default": back to the default (DefaultAccessDialog
 * sets it). One write of the freshest kubectl policy (all or
 * nothing; other admins' changes in between are kept). Clusters kubectl
 * cannot serve (unsupported credentials) are skipped and named. The form
 * starts from the rule all targets share, else from "Admins only".
 *
 * kubectl rules live in the visibility document, so the visibility view is
 * read again after the write: its next write would otherwise meet a moved
 * revision. Enter adds a typed group and applies otherwise.
 */
import { computed, onUnmounted, ref, useId, watch } from 'vue'
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Button } from '@/components/ui/button'
import { KeyboardHint } from '@/components/ui/kbd'
import { useDialogKeyboard } from '@/composables/keyboard/useDialogKeyboard'
import { useActionDialogsStore } from '@/stores/actionDialogsStore'
import { useClusterVisibilityStore } from '@/enterprise/stores/clusterVisibilityStore'
import { kubectlRowKey, useKubectlPolicyStore } from '@/enterprise/stores/kubectlPolicyStore'
import { visibilityEntryLabel } from '@/enterprise/lib/clusterVisibility'
import { kubectlDefaultsText } from '@/enterprise/lib/kubectlPolicy'
import KubectlRuleEditor from '@/enterprise/features/kubectl/components/KubectlRuleEditor.vue'
import type { ClusterVisibilityEntry } from '@/enterprise/services/adapters/types-visibility'
import type { KubectlRule } from '@/enterprise/services/adapters/types-kube-access'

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

const LISTED = 5

const kubectl = useKubectlPolicyStore()
const visibility = useClusterVisibilityStore()
/** null = the default. */
const rule = ref<KubectlRule | null>(null)
const ruleEditor = ref<InstanceType<typeof KubectlRuleEditor> | null>(null)
const error = ref<string | null>(null)

const unsupported = (entry: ClusterVisibilityEntry) =>
  kubectl.rowsByKey.get(kubectlRowKey(entry.provider, entry.clusterId))?.unsupported === true
const targets = computed(() => props.entries.filter(e => !unsupported(e)))
const skipped = computed(() => props.entries.filter(unsupported))

const countText = computed(() => `${targets.value.length} ${targets.value.length === 1 ? 'cluster' : 'clusters'}`)
const targetsText = computed(() => {
  const names = targets.value.slice(0, LISTED).map(visibilityEntryLabel)
  const more = targets.value.length - names.length
  if (names.length === 0) return 'None of the selected clusters can use kubectl.'
  return more > 0 ? `${names.join(', ')} and ${more} more.` : `${names.join(', ')}.`
})
const defaultLabel = computed(() => {
  const policy = kubectl.policy
  if (!policy) return 'The default rule.'
  const text = kubectlDefaultsText(policy, {
    direct: targets.value.some(e => e.provider !== 'CLUSTER_PROVIDER_REMOTE'),
    agent: targets.value.some(e => e.provider === 'CLUSTER_PROVIDER_REMOTE'),
  })
  return `Removes their own rules: ${text}.`
})

// Starts from the rule every target shares (their own, or all on the
// default), else from "Admins only": Apply right away never widens access
// or drops rules nobody chose to drop.
function fillForm(): void {
  const rows = targets.value.map(e => kubectl.rowsByKey.get(kubectlRowKey(e.provider, e.clusterId)))
  const states = new Set(rows.map(r => (r?.explicit ? JSON.stringify([r.rule.mode, r.rule.groups]) : 'default')))
  const first = rows[0]
  if (states.size === 1 && first) {
    rule.value = first.explicit ? { mode: first.rule.mode, groups: [...first.rule.groups] } : null
  } else {
    rule.value = { mode: 'admin-only', groups: [] }
  }
}

watch(() => props.open, (open) => {
  if (!open) return
  fillForm()
  error.value = null
}, { immediate: true })

async function handleSave(): Promise<void> {
  if (kubectl.saving || targets.value.length === 0) return
  const result = await kubectl.setClusterRules(targets.value.map(e => e.clusterId), rule.value)
  // The kubectl write moved the revision both policies share.
  void visibility.load()
  if (result.ok) {
    emit('applied')
    emit('update:open', false)
    return
  }
  error.value = result.error ?? 'The kubectl rule was not saved.'
}

function handleConfirm(): void {
  if (ruleEditor.value?.commitPendingGroup()) return
  void handleSave()
}

const dialogs = useActionDialogsStore()
const dialogId = `bulk-kubectl-${useId()}`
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
