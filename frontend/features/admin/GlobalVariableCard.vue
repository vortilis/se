<script setup lang="ts">
/**
 * GlobalVariableCard — one hub setting of the Global variables tab:
 * the value in use, where it comes from (the environment or Scout's default,
 * and whether Scout adjusted it), the Scout and chart defaults, a description
 * and how to change it through the hub chart.
 */
import { computed } from 'vue'
import type { GlobalVariableRow } from './useGlobalVariables'

const { row } = defineProps<{ row: GlobalVariableRow }>()

function shown(value: string): string {
  return value === '' ? '(empty)' : value
}

const source = computed(() => {
  if (row.adjusted) return 'Adjusted'
  return row.inEnvironment ? 'Set in the environment' : 'Default'
})

const howToChange = computed(() => {
  const keys = row.chart.keys
  if (keys.length === 0) return null
  return keys.join(', else ')
})
</script>

<template>
  <div class="space-y-2 rounded-lg border bg-card p-3" :data-testid="`global-variable-${row.name}`">
    <div class="flex flex-wrap items-baseline gap-x-3 gap-y-1">
      <code class="text-sm font-semibold">{{ row.name }}</code>
      <span class="font-mono text-sm" data-testid="global-variable-value">{{ shown(row.value) }}</span>
      <span
        class="rounded-xs px-1.5 py-0.5 text-xs"
        :class="row.adjusted ? 'bg-status-warning/15 text-status-warning' : 'bg-muted text-muted-foreground'"
        data-testid="global-variable-source"
      >
        {{ source }}
      </span>
    </div>
    <p v-if="row.adjusted" class="text-xs text-status-warning">
      The variable is set, but Scout uses another value: the one set was out of range or could not be read.
    </p>
    <p class="text-sm text-muted-foreground">{{ row.description }}</p>
    <p v-if="row.allowedValues.length" class="text-xs text-muted-foreground">
      Allowed values: {{ row.allowedValues.join(', ') }}
    </p>
    <dl class="grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5 text-xs">
      <dt class="text-muted-foreground">Scout default</dt>
      <dd class="font-mono">{{ row.defaultValue === '' ? '(none)' : row.defaultValue }}</dd>
      <template v-if="row.chart.chartDefault !== null">
        <dt class="text-muted-foreground">Chart default</dt>
        <dd class="font-mono" data-testid="global-variable-chart-default">{{ shown(row.chart.chartDefault) }}</dd>
      </template>
      <dt class="text-muted-foreground">How to change</dt>
      <dd data-testid="global-variable-how">
        <template v-if="howToChange">
          Hub chart value <code>{{ howToChange }}</code>
          <span v-if="row.chart.condition" class="text-muted-foreground"> (applies {{ row.chart.condition }})</span>
        </template>
        <template v-else>Not settable through the hub chart</template>
      </dd>
    </dl>
  </div>
</template>
