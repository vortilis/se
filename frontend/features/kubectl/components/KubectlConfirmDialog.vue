<script setup lang="ts">
/**
 * KubectlConfirmDialog — the confirmation of a kubectl access action that
 * changes other people's access (reset, revoke, extend, renewal), naming
 * every user it touches: a list, not a count, so a bulk action shows whom it
 * reaches before it runs. Enter confirms,
 * Escape cancels; the dialog closes itself once the action resolves and stays
 * open with the reason when it fails.
 */
import { computed, onUnmounted, ref, useId, watch } from 'vue'
import { Loader2 } from 'lucide-vue-next'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { useDialogKeyboard } from '@/composables/keyboard/useDialogKeyboard'
import { useActionDialogsStore } from '@/stores/actionDialogsStore'

const props = defineProps<{
  open: boolean
  title: string
  description: string
  /** The users the action touches; empty for "everyone". */
  users: string[]
  confirmLabel: string
  destructive?: boolean
  /** Runs the action; an error keeps the dialog open with it. */
  run: () => Promise<{ ok: boolean; error?: string }>
}>()
const emit = defineEmits<{ 'update:open': [open: boolean] }>()

const running = ref(false)
const error = ref<string | null>(null)
watch(() => props.open, (open) => { if (open) error.value = null })

function close(): void {
  if (!running.value) emit('update:open', false)
}

async function confirm(): Promise<void> {
  if (running.value) return
  running.value = true
  try {
    const result = await props.run()
    if (result.ok) emit('update:open', false)
    else error.value = result.error ?? 'The action failed.'
  } finally {
    running.value = false
  }
}

const dialogs = useActionDialogsStore()
const dialogId = `kubectl-confirm-${useId()}`
watch(() => props.open, (open) => (open ? dialogs.pushDialog(dialogId) : dialogs.popDialog(dialogId)), { immediate: true })
onUnmounted(() => dialogs.popDialog(dialogId))
const { dialogRef } = useDialogKeyboard({
  open: computed(() => props.open),
  onCancel: close,
  onConfirm: () => { void confirm() },
  depth: computed(() => dialogs.getDialogDepth(dialogId)),
})
</script>

<template>
  <Dialog :open="open" @update:open="(value: boolean) => { if (!value) close() }">
    <DialogContent ref="dialogRef" class="max-w-md" data-testid="kubectl-confirm">
      <DialogHeader class="border-b border-border pb-3">
        <DialogTitle class="font-medium">{{ title }}</DialogTitle>
        <DialogDescription>{{ description }}</DialogDescription>
      </DialogHeader>
      <ul v-if="users.length > 0" class="max-h-48 space-y-1 overflow-y-auto text-sm" data-testid="kubectl-confirm-users">
        <li v-for="user in users" :key="user" class="truncate">{{ user }}</li>
      </ul>
      <p v-if="error" class="text-sm text-destructive" data-testid="kubectl-confirm-error">{{ error }}</p>
      <DialogFooter>
        <Button variant="outline" :disabled="running" @click="close">Cancel</Button>
        <Button :variant="destructive ? 'destructive' : 'default'" :disabled="running" data-testid="kubectl-confirm-run" @click="confirm">
          <Loader2 v-if="running" class="mr-1 size-4 animate-spin" />
          {{ confirmLabel }}
        </Button>
      </DialogFooter>
    </DialogContent>
  </Dialog>
</template>
