<script setup lang="ts">
/**
 * SnippetBlock — the one block for every text of the agent onboarding flow:
 * the Helm commands. Label above, monospace body, actions as
 * same-size outline buttons in a footer bar (Show · Copy), an optional hint
 * below. No Download: the install is one command, not a file.
 *
 * `secret` marks a text that carries the enrollment/recovery token: amber
 * frame, "shown once", masked until Show (with `maskedText`, a readable form
 * with the token masked). The value lives only in the parent's state, which
 * drops it when the dialog or row closes; nothing here stores or logs it.
 *
 * Copy never throws (utils/clipboard). When the browser refuses the clipboard, as an
 * embedded one may, the block says so and, for a secret, reveals it for manual
 * selection.
 */
import { computed, ref } from 'vue'
import { Check, Copy, Eye, EyeOff, KeyRound } from 'lucide-vue-next'
import { Button } from '@/components/ui/button'
import { useTimeout } from '@/composables/useTimeout'
import { copyToClipboard } from '@/utils/clipboard'

const props = defineProps<{
  text: string
  label: string
  /** One-time token: masked, amber, "shown once". */
  secret?: boolean
  /**
   * What a masked secret shows instead of bullets — a command with its token
   * masked stays readable. Copy always takes `text`.
   */
  maskedText?: string
  hint?: string
}>()

const revealed = ref(false)
const copied = ref(false)
const copyBlocked = ref(false)
const resetCopied = useTimeout()

const masked = computed(() => props.secret && !revealed.value)
const shown = computed(() => {
  if (!masked.value) return props.text
  return props.maskedText ?? '•'.repeat(Math.min(48, props.text.length))
})

async function copy(): Promise<void> {
  if (await copyToClipboard(props.text)) {
    copyBlocked.value = false
    copied.value = true
    resetCopied.set(() => { copied.value = false }, 1500)
    return
  }
  copyBlocked.value = true
  if (props.secret) revealed.value = true
}
</script>

<template>
  <div class="space-y-1">
    <div class="flex items-center gap-1.5 text-xs font-medium">
      <KeyRound v-if="secret" class="size-3.5 text-status-warning" />
      <span>{{ label }}</span>
      <span v-if="secret" class="font-normal text-status-warning">· shown once</span>
    </div>
    <div class="overflow-hidden rounded-md border" :class="secret ? 'border-status-warning/60' : 'border-border'">
      <pre
        class="max-h-64 overflow-auto px-3 py-2 font-mono text-xs leading-5"
        :class="[secret ? 'bg-status-warning/5' : 'bg-muted/30', revealed ? 'whitespace-pre-wrap break-all select-all' : 'whitespace-pre']"
        data-testid="snippet-text"
      >{{ shown }}</pre>
      <div class="flex items-center justify-end gap-2 border-t px-2 py-1.5" :class="secret ? 'border-status-warning/40' : 'border-border'">
        <Button v-if="secret" variant="outline" size="sm" class="h-7 px-2 text-xs" @click="revealed = !revealed">
          <EyeOff v-if="revealed" class="size-3.5" />
          <Eye v-else class="size-3.5" />
          {{ revealed ? 'Hide' : 'Show' }}
        </Button>
        <Button variant="outline" size="sm" class="h-7 px-2 text-xs" @click="copy">
          <Check v-if="copied" class="size-3.5 text-status-success" />
          <Copy v-else class="size-3.5" />
          {{ copied ? 'Copied' : 'Copy' }}
        </Button>
      </div>
    </div>
    <p v-if="copyBlocked" class="text-xs text-status-warning" data-testid="snippet-copy-blocked">
      This browser blocked the clipboard. Select the text above and copy it.
    </p>
    <p v-if="hint" class="text-xs text-muted-foreground">{{ hint }}</p>
  </div>
</template>
