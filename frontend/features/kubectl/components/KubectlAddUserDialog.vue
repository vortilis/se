<script setup lang="ts">
/**
 * KubectlAddUserDialog — sets the lease renewal of a user who may have no
 * tokens yet, by the name Scout knows them by (usually the email of the
 * sign-in), so a newcomer starts with the admin's choice instead of the
 * default. The entry stays when the user's
 * tokens go.
 */
import { computed, onUnmounted, ref, useId, watch } from 'vue'
import { Loader2 } from 'lucide-vue-next'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { RadioGroup, RadioGroupItem } from '@/components/ui/radio-group'
import { useDialogKeyboard } from '@/composables/keyboard/useDialogKeyboard'
import { useActionDialogsStore } from '@/stores/actionDialogsStore'
import type { KubeLeaseRenewal } from '@/enterprise/services/adapters/types-kube-access'
import { LEASE_RENEWAL_OPTIONS } from './kubectlUsers'

const props = defineProps<{
  open: boolean
  /** Stores the entry; an error keeps the dialog open with it. */
  add: (user: string, mode: KubeLeaseRenewal) => Promise<{ ok: boolean; error?: string }>
}>()
const emit = defineEmits<{ 'update:open': [open: boolean] }>()

const user = ref('')
const mode = ref<KubeLeaseRenewal>('kubectl-use')
const error = ref<string | null>(null)
const running = ref(false)

watch(() => props.open, (open) => {
  if (!open) return
  user.value = ''
  mode.value = 'kubectl-use'
  error.value = null
})
watch(user, () => { error.value = null })

function close(): void {
  if (!running.value) emit('update:open', false)
}

async function save(): Promise<void> {
  if (running.value) return
  const name = user.value.trim()
  if (!name) {
    error.value = 'Enter the user\'s name or email.'
    return
  }
  if (/\s/.test(name) || name.length > 320) {
    error.value = 'Enter one name or email, without spaces.'
    return
  }
  running.value = true
  try {
    const result = await props.add(name, mode.value)
    if (result.ok) emit('update:open', false)
    else error.value = result.error ?? 'The user was not added.'
  } finally {
    running.value = false
  }
}

const dialogs = useActionDialogsStore()
const dialogId = `kubectl-add-user-${useId()}`
watch(() => props.open, (open) => (open ? dialogs.pushDialog(dialogId) : dialogs.popDialog(dialogId)), { immediate: true })
onUnmounted(() => dialogs.popDialog(dialogId))
const { dialogRef } = useDialogKeyboard({
  open: computed(() => props.open),
  onCancel: close,
  onConfirm: () => { void save() },
  depth: computed(() => dialogs.getDialogDepth(dialogId)),
})
</script>

<template>
  <Dialog :open="open" @update:open="(value: boolean) => { if (!value) close() }">
    <DialogContent ref="dialogRef" class="max-w-md" data-testid="kubectl-add-user">
      <DialogHeader class="border-b border-border pb-3">
        <DialogTitle class="font-medium">Add user</DialogTitle>
        <DialogDescription>
          Set how this user's lease is renewed before they have a token. The setting stays when their tokens go.
        </DialogDescription>
      </DialogHeader>
      <label class="space-y-1 text-sm">
        <span class="font-medium">User</span>
        <Input v-model="user" placeholder="name@example.com" autocomplete="off" data-testid="kubectl-add-user-name" />
        <span class="block text-xs text-muted-foreground">The name VorPilot shows for them, usually the email they sign in with.</span>
      </label>
      <RadioGroup :model-value="mode" class="gap-2" @update:model-value="(v: string | number) => { mode = String(v) === 'sign-in' ? 'sign-in' : 'kubectl-use' }">
        <div v-for="option in LEASE_RENEWAL_OPTIONS" :key="option.mode" class="flex items-start gap-2">
          <RadioGroupItem :id="`kubectl-add-user-${option.mode}`" :value="option.mode" class="mt-0.5" />
          <label :for="`kubectl-add-user-${option.mode}`" class="cursor-pointer text-sm">
            <span class="font-medium">{{ option.label }}</span>
            <span class="block text-xs text-muted-foreground">{{ option.hint }}</span>
          </label>
        </div>
      </RadioGroup>
      <p v-if="error" class="text-sm text-destructive" data-testid="kubectl-add-user-error">{{ error }}</p>
      <DialogFooter>
        <Button variant="outline" :disabled="running" @click="close">Cancel</Button>
        <Button :disabled="running" data-testid="kubectl-add-user-save" @click="save">
          <Loader2 v-if="running" class="mr-1 size-4 animate-spin" />
          Add user
        </Button>
      </DialogFooter>
    </DialogContent>
  </Dialog>
</template>
