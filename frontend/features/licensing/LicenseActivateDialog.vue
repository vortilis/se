<template>
  <Dialog :open="open" @update:open="emit('update:open', $event)">
    <DialogContent ref="dialogRef" class="max-w-sm">
      <DialogHeader class="pb-3 border-b border-border">
        <DialogTitle class="font-medium">Activate license</DialogTitle>
        <DialogDescription class="sr-only">Enter your license key to activate</DialogDescription>
      </DialogHeader>

      <div class="space-y-3">
        <div class="space-y-1">
          <label class="text-sm font-medium">License key:</label>
          <Input
            ref="inputRef"
            v-model="keyInput"
            placeholder="vorp.pd.…"
            :disabled="licenseStore.activating"
          />
        </div>

        <!-- Air-gapped license file (.lic) — Server only. Scout
             checks it before writing anything, so a wrong file never replaces a license. -->
        <div v-if="canUploadFile" class="space-y-1">
          <div class="flex items-center gap-2 text-xs text-muted-foreground">
            <span class="h-px flex-1 bg-border" />or<span class="h-px flex-1 bg-border" />
          </div>
          <input
            ref="fileInputRef"
            type="file"
            accept=".lic,.pem,application/x-pem-file"
            class="hidden"
            data-testid="license-file-input"
            @change="handleFileChosen"
          >
          <Button
            variant="outline"
            class="w-full"
            :disabled="licenseStore.activating"
            @click="fileInputRef?.click()"
          >
            <Upload class="size-4 mr-2" />
            Upload a license file
          </Button>
          <p class="text-xs text-muted-foreground">
            For an air-gapped installation: the file issued for this hub's HWID.
          </p>
        </div>

        <p class="text-xs text-muted-foreground" data-testid="activate-terms">
          By activating a license you accept the <LicenseKeyTermsLink />.
        </p>

        <!-- Replace warning -->
        <p
          v-if="licenseStore.isActive"
          class="text-xs text-status-warning"
        >
          The new license will replace the one this hub has now.
        </p>

        <!-- Success message -->
        <p v-if="successMessage" class="text-sm text-status-success">
          {{ successMessage }}
        </p>

        <!-- Error message -->
        <p v-if="errorMessage" class="text-sm text-destructive">
          {{ errorMessage }}
        </p>
      </div>

      <DialogFooter>
        <Button
          variant="ghost"
          tabindex="-1"
          :disabled="licenseStore.activating"
          @click="emit('update:open', false)"
        >
          Cancel
          <KeyboardHint>Esc</KeyboardHint>
        </Button>
        <Button
          tabindex="-1"
          :disabled="!canActivate || licenseStore.activating"
          @click="handleActivate"
        >
          <template v-if="licenseStore.activating">
            Activating...
          </template>
          <template v-else>
            Activate
            <KeyboardHint>Enter</KeyboardHint>
          </template>
        </Button>
      </DialogFooter>
    </DialogContent>
  </Dialog>
</template>

<script setup lang="ts">
/**
 * LicenseActivateDialog - Dialog for license key activation.
 *
 * Single input, license key only.
 *
 * Pre-filled from the key entered in this browser when one is stored and still
 * matches — see the open watcher. Shows loading during activation, error on failure.
 * Closes automatically on success.
 *
 * It also takes an air-gapped license file: the file is read in the
 * browser and sent to Scout's ImportLicense, which verifies it (signature, server plan,
 * this hub's HWID, expiry) before storing it; its refusal text is shown as is.
 *
 * Keyboard: Enter confirms, Escape cancels (via useDialogKeyboard).
 */
import { ref, computed, watch, onUnmounted, useId } from 'vue'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { KeyboardHint } from '@/components/ui/kbd'
import { useDialogKeyboard } from '@/composables/keyboard/useDialogKeyboard'
import { useActionDialogsStore } from '@/stores/actionDialogsStore'
import { useScoutClient } from '@/services/scoutClient'
import { useLicenseStore } from '@/enterprise/stores/licenseStore'
import { useSessionStore } from '@/enterprise/stores/sessionStore'
import { Upload } from 'lucide-vue-next'
import LicenseKeyTermsLink from './LicenseKeyTermsLink.vue'

const props = defineProps<{
  open: boolean
}>()

const emit = defineEmits<{
  'update:open': [value: boolean]
}>()

const licenseStore = useLicenseStore()
const sessionStore = useSessionStore()
const scoutClient = useScoutClient()
const keyInput = ref('')
const errorMessage = ref('')
const successMessage = ref('')
const inputRef = ref<InstanceType<typeof Input> | null>(null)
const fileInputRef = ref<HTMLInputElement | null>(null)
/** Scout judges ImportLicense by its OIDC admin groups, and it has them only on a hub with
 *  licensing — a perimeter-less standalone refuses every upload, so the button is not
 *  offered there. */
const canUploadFile = computed(() => licenseStore.licensingRequired) // the dialog is web-only

const canActivate = computed(() => keyInput.value.trim().length > 0)

let closeTimer: ReturnType<typeof setTimeout> | undefined

/** Shows the message for a moment, then closes the dialog. */
function succeed(message: string): void {
  successMessage.value = message
  closeTimer = setTimeout(() => emit('update:open', false), 1500)
}

/** A file was picked: send it to Scout, then clear the input so the same file can be
 *  picked again after fixing whatever Scout refused. */
async function handleFileChosen(event: Event) {
  const input = event.target as HTMLInputElement
  const file = input.files?.[0]
  input.value = ''
  if (!file || licenseStore.activating) return
  errorMessage.value = ''
  successMessage.value = ''
  const result = await licenseStore.importLicenseFile(new Uint8Array(await file.arrayBuffer()))
  if (result.ok) {
    void sessionStore.fetchSession(scoutClient) // the seat limit has changed
    succeed('License installed')
  } else {
    errorMessage.value = result.error ?? 'The license file was not accepted'
  }
}

// --- Keyboard Integration (same pattern as SaveTemplateDialog) ---
const store = useActionDialogsStore()
const dialogId = `license-activate-${useId()}`

watch(
  () => props.open,
  (open) => {
    if (open) {
      store.pushDialog(dialogId)
    } else {
      store.popDialog(dialogId)
      clearTimeout(closeTimer) // closed by hand: opened again, it stays open
    }
  },
  { immediate: true },
)

onUnmounted(() => {
  store.popDialog(dialogId)
  clearTimeout(closeTimer)
})

const { dialogRef } = useDialogKeyboard({
  open: computed(() => props.open),
  onCancel: () => emit('update:open', false),
  onConfirm: () => handleActivate(),
  depth: computed(() => store.getDialogDepth(dialogId)),
})

// --- Focus on open, reset on close ---
watch(
  () => props.open,
  (open) => {
    if (open) {
      errorMessage.value = ''
      successMessage.value = ''
      // Pre-fill with the key entered in this browser, when we still have it and it
      // matches the license Scout reports. Empty when there is nothing stored.
      keyInput.value = licenseStore.licenseKeyFull ?? ''
      setTimeout(() => {
        const el = (inputRef.value as InstanceType<typeof Input> & { $el?: HTMLElement })?.$el ?? inputRef.value
        if (el instanceof HTMLElement) el.focus()
        else if (el) (el as HTMLElement).querySelector?.('input')?.focus()
      }, 100)
    }
  },
)

async function handleActivate() {
  if (!canActivate.value || licenseStore.activating) return
  errorMessage.value = ''
  successMessage.value = ''

  const result = await licenseStore.activate(keyInput.value.trim())
  if (result.ok) {
    void sessionStore.fetchSession(scoutClient) // the seat limit has changed
    succeed('License activated successfully')
  } else {
    errorMessage.value = result.error ?? 'Activation failed'
  }
}
</script>
