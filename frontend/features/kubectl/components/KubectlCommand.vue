<script setup lang="ts">
/**
 * KubectlCommand — one command of the kubectl access section: the text
 * in a monospace block with a copy icon beside it, a check for a moment after
 * the copy. Copy never throws (utils/clipboard); when the browser refuses the
 * clipboard the block says so, and the text stays selectable.
 */
import { ref } from 'vue'
import { Check, Copy } from 'lucide-vue-next'
import { useTimeout } from '@/composables/useTimeout'
import { copyToClipboard } from '@/utils/clipboard'

const props = withDefaults(defineProps<{
  text: string
  /** The block's background: muted on the card, background inside a muted box. */
  surface?: 'muted' | 'background'
}>(), { surface: 'muted' })

const copied = ref(false)
const blocked = ref(false)
const resetCopied = useTimeout()

async function copy(): Promise<void> {
  if (await copyToClipboard(props.text)) {
    blocked.value = false
    copied.value = true
    resetCopied.set(() => { copied.value = false }, 1500)
    return
  }
  blocked.value = true
}
</script>

<template>
  <div class="space-y-1" data-testid="kubectl-command">
    <div class="flex items-start gap-1 rounded p-2" :class="surface === 'muted' ? 'bg-muted/40' : 'bg-background'">
      <pre class="min-w-0 flex-1 overflow-x-auto text-xs" data-testid="kubectl-command-text">{{ text }}</pre>
      <button
        type="button"
        class="shrink-0 rounded-xs p-0.5 text-muted-foreground hover:bg-muted hover:text-foreground"
        :aria-label="copied ? 'Copied' : 'Copy the command'"
        :title="copied ? 'Copied' : 'Copy'"
        data-testid="kubectl-command-copy"
        @click="copy"
      >
        <Check v-if="copied" class="size-3.5 text-status-success" />
        <Copy v-else class="size-3.5" />
      </button>
    </div>
    <p v-if="blocked" class="text-xs text-status-warning" data-testid="kubectl-command-blocked">
      This browser blocked the clipboard. Select the command and copy it.
    </p>
  </div>
</template>
