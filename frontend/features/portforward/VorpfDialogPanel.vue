<script setup lang="ts">
/**
 * VorpfDialogPanel — the port-forward dialog's body once a remote session
 * exists (extensions/types.ts portForward dialogPanel). On mount it hands the session to vorpf; while
 * the session waits it polls Scout every second, and after four seconds
 * without the helper it offers the installer. "Open in vorpf" retries the
 * handoff with a direct user gesture (a browser may deny the automatic one).
 */
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import { AlertCircle, Check, ExternalLink, Loader2 } from 'lucide-vue-next'
import { Button } from '@/components/ui/button'
import { usePortForwardStore, type PortForwardSession } from '@/stores/portForwardStore'
import VorpfInstallPrompt from '@/enterprise/components/VorpfInstallPrompt.vue'
import { timeText } from '@/enterprise/lib/dates'
import { canOpenInVorpf, handoffExpiresAt, openInVorpf } from './vorpfHandoff'

const props = defineProps<{
  session: PortForwardSession
  clusterId: string
}>()

/** How often the waiting session's state is read from Scout. */
const POLL_INTERVAL_MS = 1000
/** How long the helper may take before the installer is offered. */
const HELPER_WAIT_MS = 4000

const portForwardStore = usePortForwardStore()

const status = computed(() => portForwardStore.sessions.get(props.session.sessionId)?.status ?? props.session.status)
const attached = computed(() => status.value === 'attached')
const pending = computed(() => status.value === 'pending-helper')
const wasAttached = ref(false)
watch(attached, (value) => { if (value) wasAttached.value = true }, { immediate: true })

const canOpen = computed(() => canOpenInVorpf(props.session.sessionId))
// Read once: the expiry of this session's handoff does not change.
const expiresAt = handoffExpiresAt(props.session.sessionId)
const helperWaitExpired = ref(false)

let waitTimer: ReturnType<typeof setTimeout> | null = null
let pollTimer: ReturnType<typeof setInterval> | null = null
let syncing = false

function stopMonitoring() {
  if (waitTimer) clearTimeout(waitTimer)
  if (pollTimer) clearInterval(pollTimer)
  waitTimer = null
  pollTimer = null
}

async function sync() {
  if (!pending.value || syncing) return
  syncing = true
  try {
    await portForwardStore.syncWithBackend(props.clusterId)
  } catch (error) {
    console.warn('[VorpfDialogPanel] Failed to refresh helper state:', error)
  } finally {
    syncing = false
  }
  if (!pending.value) stopMonitoring()
}

// A launch the browser refuses (e.g. an invalid vorpf URL) must not reach the
// app's error boundary: it offers the installer instead, as a missing handoff does.
function open() {
  try {
    if (!openInVorpf(props.session.sessionId)) helperWaitExpired.value = true
  } catch (error) {
    console.warn('[VorpfDialogPanel] Failed to launch vorpf:', error)
    helperWaitExpired.value = true
  }
}

// Once the session no longer waits (by this poll or the store's own), stop.
watch(pending, (value) => { if (!value) stopMonitoring() })

onMounted(() => {
  waitTimer = setTimeout(() => { if (pending.value) helperWaitExpired.value = true }, HELPER_WAIT_MS)
  pollTimer = setInterval(() => void sync(), POLL_INTERVAL_MS)
  // The automatic handoff is the normal path; the button stays for a retry.
  open()
})

onUnmounted(stopMonitoring)
</script>

<template>
  <div class="space-y-4">
    <div v-if="attached" class="flex items-start gap-3 rounded-md bg-status-success/10 p-4">
      <Check class="mt-0.5 size-5 shrink-0 text-status-success" />
      <div class="space-y-1 text-sm">
        <p class="font-medium text-foreground">Port forward active</p>
        <p class="text-muted-foreground">vorpf is listening on localhost:{{ session.localPort }}.</p>
      </div>
    </div>

    <div v-else-if="pending" class="flex items-start gap-3 rounded-md bg-status-info/10 p-4">
      <Loader2 class="mt-0.5 size-5 shrink-0 animate-spin text-status-info" />
      <div class="space-y-1 text-sm">
        <p class="font-medium text-foreground">Waiting for vorpf…</p>
        <p class="text-muted-foreground">
          VorPilot asked vorpf to open localhost:{{ session.localPort }}. If vorpf asks about this server, allow it there.
        </p>
        <p v-if="expiresAt" class="text-xs text-muted-foreground">
          The handoff expires at {{ timeText(expiresAt) }}.
        </p>
      </div>
    </div>

    <div v-else class="flex items-start gap-3 rounded-md bg-destructive/10 p-4">
      <AlertCircle class="mt-0.5 size-5 shrink-0 text-destructive" />
      <p class="text-sm text-destructive">
        {{ wasAttached
          ? 'The active port forward ended. Check vorpf for details, then create a new port forward.'
          : 'The remote port forward ended. Check vorpf for details, then create a new port forward.' }}
      </p>
    </div>

    <VorpfInstallPrompt
      v-if="helperWaitExpired && pending"
      message="vorpf has not connected yet. If its window is open, allow this server there. If not, install vorpf, then choose Open in vorpf again."
    />

    <div v-if="pending && canOpen" class="flex justify-end">
      <Button tabindex="-1" @click="open">
        <ExternalLink class="mr-2 size-4" />
        Open in vorpf
      </Button>
    </div>
  </div>
</template>
