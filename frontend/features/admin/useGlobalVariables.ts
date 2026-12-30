/**
 * useGlobalVariables.ts — state of the Global variables tab of the Admins area:
 * the hub settings from HubAdminService.ListGlobalVariables, joined
 * with how the hub chart sets each one (admin-variables.json next to this file,
 * checked against the chart by a test).
 *
 * Reads only for an admin of VorPilot Server (`visibilityOffered`); a read
 * that lands after a newer one is dropped by a generation counter.
 */
import { computed, ref, shallowRef } from 'vue'
import { Code, ConnectError } from '@connectrpc/connect'
import { useScoutClient } from '@/services/scoutClient'
import { hubErrorText } from '@/enterprise/lib/hubError'
import type { GlobalVariable } from '@/enterprise/services/adapters/types-admin'
import chartMap from './admin-variables.json'

/** How the hub chart sets a variable. */
export interface ChartSetting {
  /** Chart keys in priority order; empty: the chart does not set it. */
  keys: string[]
  /** Rendered by default without a condition; null otherwise. */
  chartDefault: string | null
  conditional: boolean
  /** What a conditional key needs to be rendered, when the map names it. */
  condition?: string
}

export interface GlobalVariableRow extends GlobalVariable {
  chart: ChartSetting
}

export interface GlobalVariableGroup {
  name: string
  rows: GlobalVariableRow[]
}

const NOT_IN_CHART: ChartSetting = { keys: [], chartDefault: null, conditional: false }

export function chartSetting(name: string): ChartSetting {
  const entry = (chartMap.variables as Record<string, ChartSetting | undefined>)[name]
  return entry ?? NOT_IN_CHART
}

export function globalVariablesErrorText(err: unknown): string {
  if (err instanceof ConnectError && err.code === Code.PermissionDenied) return 'Only VorPilot admins can see the hub settings.'
  return hubErrorText(err)
}

/** Groups in the order Scout lists them. */
export function groupVariables(rows: GlobalVariableRow[]): GlobalVariableGroup[] {
  const groups: GlobalVariableGroup[] = []
  for (const row of rows) {
    let group = groups.find(g => g.name === row.group)
    if (!group) {
      group = { name: row.group, rows: [] }
      groups.push(group)
    }
    group.rows.push(row)
  }
  return groups
}

export function useGlobalVariables() {
  const client = useScoutClient()
  const rows = shallowRef<GlobalVariableRow[]>([])
  const replica = ref('')
  const loaded = ref(false)
  const loading = ref(false)
  const error = ref<string | null>(null)
  let generation = 0

  async function load(): Promise<void> {
    if (!client.admin) return
    const started = ++generation
    loading.value = true
    try {
      const result = await client.admin.listGlobalVariables()
      if (started !== generation) return
      rows.value = result.variables.map(v => ({ ...v, chart: chartSetting(v.name) }))
      replica.value = result.replica
      loaded.value = true
      error.value = null
    } catch (err) {
      if (started === generation) error.value = globalVariablesErrorText(err)
    } finally {
      if (started === generation) loading.value = false
    }
  }

  const important = computed(() => rows.value.filter(r => r.important))
  const groups = computed(() => groupVariables(rows.value.filter(r => !r.important)))

  return { important, groups, replica, loaded, loading, error, load }
}
