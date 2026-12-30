<script setup lang="ts">
/**
 * KubectlUsersCard — "Users" on Admins → kubectl access: every user with
 * tokens or with a lease renewal of their own (kubectlUsers.ts), with search,
 * "Add user" by name, and actions for one user (the row's menu) or for the
 * selected ones (the bar above the table): lease renewal, extend, reset,
 * revoke. A user whose groups come from a
 * UserGroups object, or whom it turned kubectl off for, is marked;
 * the hub refuses to extend such a lease, so the row does
 * not offer it. Every action that changes someone's access is
 * confirmed in a dialog naming the users it touches;
 * "Reset everyone's lease" sits in the card's menu.
 *
 * The selection is by row key and drops users that leave the table on a
 * reload; there is no "select all matching the search".
 */
import { computed, ref, watch } from 'vue'
import { Ellipsis, Info, Plus, Search } from 'lucide-vue-next'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Input } from '@/components/ui/input'
import {
  DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuLabel, DropdownMenuSeparator, DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { useKubectlPolicyStore } from '@/enterprise/stores/kubectlPolicyStore'
import { dateTimeText, shortDateTimeText } from '@/enterprise/lib/dates'
import type { KubeLeaseRenewal } from '@/enterprise/services/adapters/types-kube-access'
import KubectlAddUserDialog from './KubectlAddUserDialog.vue'
import KubectlConfirmDialog from './KubectlConfirmDialog.vue'
import { kubectlUserRows, lastUsedText, renewalLabel, type KubectlUserRow } from './kubectlUsers'

const store = useKubectlPolicyStore()

const rows = computed(() => kubectlUserRows(store.tokens, store.policy))
const search = ref('')
const visible = computed(() => {
  const needle = search.value.trim().toLowerCase()
  return needle ? rows.value.filter(row => row.key.includes(needle)) : rows.value
})

const selected = ref<Set<string>>(new Set())
watch(rows, (current) => {
  const keys = new Set(current.map(row => row.key))
  selected.value = new Set([...selected.value].filter(key => keys.has(key)))
})
const selectedRows = computed(() => rows.value.filter(row => selected.value.has(row.key)))
const allVisibleSelected = computed(() => visible.value.length > 0 && visible.value.every(row => selected.value.has(row.key)))

function toggle(key: string, on: boolean | 'indeterminate'): void {
  const next = new Set(selected.value)
  if (on === true) next.add(key)
  else next.delete(key)
  selected.value = next
}

function toggleVisible(on: boolean | 'indeterminate'): void {
  const next = new Set(selected.value)
  for (const row of visible.value) {
    if (on === true) next.add(row.key)
    else next.delete(row.key)
  }
  selected.value = next
}

function leaseText(row: KubectlUserRow): string {
  if (row.tokens.length === 0) return '—'
  if (row.disabled) return 'kubectl off'
  return row.leaseExpiresAt ? shortDateTimeText(row.leaseExpiresAt) : 'Renewal needed'
}

// --- confirmation --------------------------------------------------------------

interface Pending {
  title: string
  description: string
  users: string[]
  confirmLabel: string
  destructive: boolean
  run: () => Promise<{ ok: boolean; error?: string }>
}

const pending = ref<Pending | null>(null)
const confirmOpen = ref(false)

/** Opens the confirmation; a completed action clears the selection. */
function ask(next: Pending): void {
  pending.value = {
    ...next,
    run: async () => {
      const result = await next.run()
      if (result.ok) selected.value = new Set()
      return result
    },
  }
  confirmOpen.value = true
}

const leaseHours = computed(() => {
  const hours = store.policy?.leaseHours ?? 24
  return store.leaseCapHours > 0 ? Math.min(hours, store.leaseCapHours) : hours
})

/** There is a lease to extend: a user without tokens has none, and the hub refuses for one whose
 *  UserGroups object turned kubectl off. */
const canExtend = (row: KubectlUserRow) => row.tokens.length > 0 && !row.disabled

function askExtend(selection: KubectlUserRow[]): void {
  const targets = selection.filter(canExtend)
  const skipped = targets.length < selection.length ? ' Selected users without tokens, or with kubectl off, are left out.' : ''
  ask({
    title: targets.length === 1 ? 'Extend lease' : `Extend ${targets.length} leases`,
    description: `Each lease gets ${leaseHours.value} hours from now with the groups it already has. A group change in the identity provider reaches kubectl only when the user signs in again.${skipped}`,
    users: targets.map(row => row.user),
    confirmLabel: 'Extend lease',
    destructive: false,
    run: () => store.extendLeases(targets.map(row => row.user)),
  })
}

function askReset(targets: KubectlUserRow[]): void {
  ask({
    title: targets.length === 1 ? 'Reset lease' : `Reset ${targets.length} leases`,
    description: 'kubectl stops until each user\'s groups are read again; someone with VorPilot open gets it back within a minute, if there is a seat for them.',
    users: targets.map(row => row.user),
    confirmLabel: 'Reset lease',
    destructive: true,
    run: () => store.resetUserLeases(targets.map(row => row.user)),
  })
}

function askRevoke(targets: KubectlUserRow[]): void {
  ask({
    title: targets.length === 1 ? 'Revoke tokens' : `Revoke tokens of ${targets.length} users`,
    description: 'Every kubectl token of these users ends now. They can download a new kubeconfig: to stop a person, block them on the Users tab.',
    users: targets.map(row => row.user),
    confirmLabel: 'Revoke tokens',
    destructive: true,
    run: () => store.revokeUsersTokens(targets.map(row => row.user)),
  })
}

function askRenewal(targets: KubectlUserRow[], mode: KubeLeaseRenewal | null): void {
  const renewal = mode ?? store.policy?.leaseRenewalDefault ?? 'sign-in'
  const description = renewal === 'kubectl-use'
    ? 'kubectl use will renew these users\' leases with the groups they have: a user removed from the identity provider or a group keeps those permissions in kubectl while they keep using it.'
    : 'Only VorPilot or the renewal page will renew these users\' leases, with fresh groups from the identity provider.'
  ask({
    title: 'Change lease renewal',
    description: mode === null ? `The default now: ${description}` : description,
    users: targets.map(row => row.user),
    confirmLabel: 'Change renewal',
    destructive: false,
    run: () => store.setUsersRenewal(targets.map(row => row.key), mode),
  })
}

function askResetEveryone(): void {
  ask({
    title: 'Reset everyone\'s lease',
    description: 'kubectl stops for every user until their groups are read again; someone with VorPilot open gets it back within a minute, if there is a seat for them.',
    users: [],
    confirmLabel: 'Reset every lease',
    destructive: true,
    run: () => store.resetLeases({ all: true }),
  })
}

const addOpen = ref(false)
const addUser = (user: string, mode: KubeLeaseRenewal) => store.setUsersRenewal([user], mode)
</script>

<template>
  <section class="rounded-lg border bg-card" data-testid="kubectl-admin-tokens">
    <header class="flex flex-wrap items-center justify-between gap-3 border-b px-4 py-3">
      <h2 class="font-medium">Users</h2>
      <div class="flex items-center gap-2">
        <div class="relative">
          <Search class="pointer-events-none absolute top-1/2 left-2 size-4 -translate-y-1/2 text-muted-foreground" />
          <Input v-model="search" class="h-8 w-52 pl-8" placeholder="Search users" data-testid="kubectl-users-search" />
        </div>
        <Button size="sm" variant="outline" data-testid="kubectl-add-user-open" @click="addOpen = true">
          <Plus class="size-4" />
          Add user
        </Button>
        <DropdownMenu>
          <DropdownMenuTrigger as-child>
            <Button size="icon-sm" variant="ghost" aria-label="More actions" data-testid="kubectl-users-menu">
              <Ellipsis class="size-4" />
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end">
            <DropdownMenuItem class="text-destructive" data-testid="kubectl-reset-everyone" @select="askResetEveryone">
              Reset everyone's lease
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      </div>
    </header>

    <div v-if="selectedRows.length > 0" class="flex flex-wrap items-center gap-2 border-b bg-muted/40 px-4 py-2" data-testid="kubectl-bulk-bar">
      <span class="text-sm font-medium">{{ selectedRows.length }} selected</span>
      <span class="flex-1" />
      <DropdownMenu>
        <DropdownMenuTrigger as-child>
          <Button size="sm" variant="outline" data-testid="kubectl-bulk-renewal">Renewal</Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end">
          <DropdownMenuItem @select="askRenewal(selectedRows, 'kubectl-use')">Renew on kubectl use</DropdownMenuItem>
          <DropdownMenuItem @select="askRenewal(selectedRows, 'sign-in')">Sign in again</DropdownMenuItem>
          <DropdownMenuSeparator />
          <DropdownMenuItem @select="askRenewal(selectedRows, null)">Use the default</DropdownMenuItem>
        </DropdownMenuContent>
      </DropdownMenu>
      <Button size="sm" variant="outline" :disabled="!selectedRows.some(canExtend)" data-testid="kubectl-bulk-extend" @click="askExtend(selectedRows)">Extend lease</Button>
      <Button size="sm" variant="outline" data-testid="kubectl-bulk-reset" @click="askReset(selectedRows)">Reset lease</Button>
      <Button size="sm" variant="outline" class="text-destructive" data-testid="kubectl-bulk-revoke" @click="askRevoke(selectedRows)">Revoke tokens</Button>
    </div>

    <p v-if="rows.length === 0" class="px-4 py-6 text-sm text-muted-foreground">
      No one has a kubectl token yet. Users download a kubeconfig in Settings.
    </p>
    <p v-else-if="visible.length === 0" class="px-4 py-6 text-sm text-muted-foreground">No users match the search.</p>
    <div v-else class="overflow-x-auto">
      <table class="w-full text-sm">
        <thead class="border-b text-left text-xs text-muted-foreground">
          <tr>
            <th class="w-10 px-4 py-2">
              <Checkbox :model-value="allVisibleSelected" aria-label="Select all shown" @update:model-value="toggleVisible" />
            </th>
            <th class="px-2 py-2 font-medium">User</th>
            <th class="w-20 px-2 py-2 font-medium">Tokens</th>
            <th class="w-32 px-2 py-2 font-medium">Last used</th>
            <th class="w-48 px-2 py-2 font-medium">Lease ends</th>
            <th class="w-44 px-2 py-2 font-medium">Renewal</th>
            <th class="w-12 px-2 py-2" />
          </tr>
        </thead>
        <tbody>
          <tr v-for="row in visible" :key="row.key" class="border-b last:border-b-0" :data-testid="`kubectl-user-${row.user}`">
            <td class="px-4 py-2">
              <Checkbox :model-value="selected.has(row.key)" :aria-label="`Select ${row.user}`" @update:model-value="(on) => toggle(row.key, on)" />
            </td>
            <td class="max-w-0 px-2 py-2">
              <div class="truncate font-medium" :title="row.user">{{ row.user }}</div>
              <div v-if="row.groupsFromObject || row.disabled" class="mt-0.5 flex flex-wrap gap-1" :data-testid="`kubectl-object-${row.user}`">
                <span
                  v-if="row.groupsFromObject"
                  class="inline-flex items-center rounded-sm bg-muted px-1.5 py-0.5 text-xs text-muted-foreground"
                  title="kubectl groups come from the user's UserGroups object, not from sign-ins"
                >
                  Groups from object
                </span>
                <span
                  v-if="row.disabled"
                  class="inline-flex items-center rounded-sm bg-destructive/10 px-1.5 py-0.5 text-xs text-destructive"
                  title="The user's UserGroups object turned kubectl off; change the object to turn it back on"
                >
                  kubectl off
                </span>
              </div>
            </td>
            <td class="px-2 py-2 text-muted-foreground" :title="row.tokens.map(t => t.label || t.id).join(', ')">{{ row.tokens.length }}</td>
            <td class="px-2 py-2 text-muted-foreground" :title="row.lastUsedAt ? dateTimeText(row.lastUsedAt) : ''">{{ lastUsedText(row.lastUsedAt) }}</td>
            <td
              class="px-2 py-2"
              :class="row.disabled ? 'text-destructive' : row.tokens.length > 0 && !row.leaseExpiresAt ? 'text-amber-600 dark:text-amber-400' : 'text-muted-foreground'"
              :data-testid="`kubectl-lease-${row.user}`"
            >
              {{ leaseText(row) }}
            </td>
            <td class="px-2 py-2" :data-testid="`kubectl-renewal-${row.user}`">
              <span
                class="inline-flex items-center rounded-sm px-1.5 py-0.5 text-xs"
                :class="row.renewal === 'kubectl-use' ? 'bg-primary/10 text-primary' : 'bg-muted text-muted-foreground'"
              >
                {{ renewalLabel(row.renewal) }}{{ row.ownRenewal ? '' : ' (default)' }}
              </span>
            </td>
            <td class="px-2 py-2 text-right">
              <DropdownMenu>
                <DropdownMenuTrigger as-child>
                  <Button size="icon-sm" variant="ghost" :aria-label="`Actions for ${row.user}`" :data-testid="`kubectl-row-menu-${row.user}`">
                    <Ellipsis class="size-4" />
                  </Button>
                </DropdownMenuTrigger>
                <DropdownMenuContent align="end">
                  <DropdownMenuItem :disabled="!canExtend(row)" @select="askExtend([row])">Extend lease</DropdownMenuItem>
                  <DropdownMenuItem :disabled="row.tokens.length === 0" @select="askReset([row])">Reset lease</DropdownMenuItem>
                  <DropdownMenuSeparator />
                  <DropdownMenuLabel class="text-xs font-normal text-muted-foreground">Renewal</DropdownMenuLabel>
                  <DropdownMenuItem @select="askRenewal([row], 'kubectl-use')">Renew on kubectl use</DropdownMenuItem>
                  <DropdownMenuItem @select="askRenewal([row], 'sign-in')">Sign in again</DropdownMenuItem>
                  <DropdownMenuItem :disabled="!row.ownRenewal" @select="askRenewal([row], null)">Use the default</DropdownMenuItem>
                  <DropdownMenuSeparator />
                  <DropdownMenuItem class="text-destructive" :disabled="row.tokens.length === 0" @select="askRevoke([row])">Revoke tokens</DropdownMenuItem>
                </DropdownMenuContent>
              </DropdownMenu>
            </td>
          </tr>
        </tbody>
      </table>
    </div>

    <p class="flex items-start gap-1.5 border-t px-4 py-3 text-xs text-muted-foreground">
      <Info class="mt-0.5 size-3.5 shrink-0" />
      Reset ends a lease now; Extend gives it a full lease with the same groups; Revoke ends the tokens, though the user
      can download a new kubeconfig. To stop a person, block them on the Users tab; to remove them for good, also
      disable them in the identity provider.
    </p>

    <KubectlConfirmDialog
      v-if="pending"
      v-model:open="confirmOpen"
      :title="pending.title"
      :description="pending.description"
      :users="pending.users"
      :confirm-label="pending.confirmLabel"
      :destructive="pending.destructive"
      :run="pending.run"
    />
    <KubectlAddUserDialog v-model:open="addOpen" :add="addUser" />
  </section>
</template>
