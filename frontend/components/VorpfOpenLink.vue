<!--
  VorpfOpenLink.vue — a button that opens the vorpf helper through its URL scheme
  (vorpf://open), for port-forward views that point the user at vorpf.
-->
<script setup lang="ts">
import { ExternalLink } from 'lucide-vue-next'
import { Button } from '@/components/ui/button'
import { launchVorpfUrl, VORPF_OPEN_URL } from '@/enterprise/lib/vorpf'

defineProps<{
  label?: string
}>()

function openVorpf() {
  launchVorpfUrl(VORPF_OPEN_URL)
}
</script>

<template>
  <Button size="sm" class="shrink-0" @click="openVorpf">
    <ExternalLink class="size-4" />
    {{ label || 'Open vorpf' }}
  </Button>
</template>
