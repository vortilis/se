<!--
  LicenseKeyTermsLink.vue — a link that opens the License Key Terms in a dialog. The text is
  the hub's own copy (legal/license-key-terms.md), so it opens without internet and is exactly
  the version sent with a request for a free key. The slot is the link's text.
-->
<template>
  <button
    type="button"
    class="underline underline-offset-2 hover:text-primary"
    data-own-enter
    @click="open = true"
  >
    <slot>License Key Terms</slot>
  </button>

  <Dialog v-model:open="open">
    <DialogScrollContent class="max-w-2xl">
      <DialogHeader class="text-center sm:text-center">
        <DialogTitle>License Key Terms</DialogTitle>
        <p class="font-mono text-xs text-muted-foreground">
          Version {{ licenseKeyTerms.version }} · Effective {{ utcDayText(licenseKeyTerms.effectiveDate) }}
        </p>
      </DialogHeader>
      <MarkdownLite :source="licenseKeyTerms.body" />
    </DialogScrollContent>
  </Dialog>
</template>

<script setup lang="ts">
import { onUnmounted, ref, useId, watch } from 'vue'
import { Dialog, DialogHeader, DialogScrollContent, DialogTitle } from '@/components/ui/dialog'
import { useKeyboardManagerOptional } from '@/composables/keyboard/useKeyboardManager'
import MarkdownLite from '@/enterprise/components/MarkdownLite.vue'
import { licenseKeyTerms } from '@/enterprise/legal/licenseKeyTerms'
import { utcDayText } from '@/enterprise/lib/dates'

defineOptions({ inheritAttrs: false })

const open = ref(false)

// While the text is open, every key is its own: Escape closes it and the arrows scroll it, and
// none reaches the page or the dialog under it, where Escape goes back and Enter activates.
const manager = useKeyboardManagerOptional()
const layer = `license-key-terms-${useId()}`
watch(open, (value) => {
  if (value) manager?.registerLayer({ id: layer, priority: 53, enabled: true, handlers: new Map([['*', () => 'pass']]) })
  else manager?.unregisterLayer(layer)
})
onUnmounted(() => manager?.unregisterLayer(layer))
</script>
