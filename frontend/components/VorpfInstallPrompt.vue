<script setup lang="ts">
/**
 * VorpfInstallPrompt — tells a Server user that vorpf must own the local port
 * and offers it: the download menu (every platform has an installer) and,
 * where vorpf may already be installed, a link that opens it.
 */
import VorpfDownloadLink from '@/enterprise/components/VorpfDownloadLink.vue'
import VorpfOpenLink from '@/enterprise/components/VorpfOpenLink.vue'

defineProps<{
  message?: string
  showOpen?: boolean
}>()
</script>

<template>
  <div class="flex flex-wrap items-center gap-3 rounded-md border border-border bg-muted/40 p-3">
    <p class="min-w-48 flex-1 text-sm text-muted-foreground">
      {{ message || 'vorpf is required to own local ports for Server port forwards.' }}
    </p>
    <VorpfOpenLink v-if="showOpen" />
    <VorpfDownloadLink />
  </div>
</template>
