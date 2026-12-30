<script setup lang="ts">
/**
 * VorpfSessionsPanel — the sessions page on a server (extensions/types.ts
 * portForward sessionsPanel): the sessions belong to vorpf, so the page says so
 * and opens it: the heading and the open link only.
 */
import VorpfOpenLink from '@/enterprise/components/VorpfOpenLink.vue'
</script>

<template>
  <section class="mx-auto flex max-w-3xl items-center gap-4 rounded-lg border border-border bg-muted/20 p-4">
    <h2 class="min-w-0 flex-1 text-sm font-medium">Port forwards are managed by vorpf</h2>
    <VorpfOpenLink />
  </section>
</template>
