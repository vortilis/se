<script setup lang="ts">
/**
 * VorpfDownloadLink — the vorpf download button of Server: a menu with this
 * computer's installers first (its OS; on Linux its architecture once known)
 * and every other installer under "Other platforms", for another machine.
 * Each item is a plain link to the published file (lib/vorpf.ts).
 */
import { ChevronDown, Download } from 'lucide-vue-next'
import { Button } from '@/components/ui/button'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { useVorpfDownloadMenu } from '@/enterprise/composables/useVorpfDownloadMenu'

defineProps<{
  /** Shorter visible text; the accessible name stays platform-specific. */
  label?: string
}>()

const menu = useVorpfDownloadMenu()
</script>

<template>
  <DropdownMenu>
    <DropdownMenuTrigger as-child>
      <Button
        size="sm"
        variant="outline"
        class="shrink-0"
        :aria-label="menu.label"
        :title="menu.label"
      >
        <Download class="size-4" />
        {{ label || menu.label }}
        <ChevronDown class="size-4 opacity-60" />
      </Button>
    </DropdownMenuTrigger>
    <DropdownMenuContent align="end" class="w-80">
      <DropdownMenuItem v-for="item in menu.primary" :key="item.url" as-child>
        <a :href="item.url" target="_blank" rel="noopener noreferrer" data-vorpf-download="primary">
          {{ item.label }}
        </a>
      </DropdownMenuItem>
      <template v-if="menu.other.length > 0">
        <DropdownMenuSeparator />
        <DropdownMenuLabel class="text-xs font-normal text-muted-foreground">
          Other platforms
        </DropdownMenuLabel>
        <DropdownMenuItem v-for="item in menu.other" :key="item.url" as-child>
          <a :href="item.url" target="_blank" rel="noopener noreferrer" data-vorpf-download="other">
            {{ item.label }}
          </a>
        </DropdownMenuItem>
      </template>
    </DropdownMenuContent>
  </DropdownMenu>
</template>
