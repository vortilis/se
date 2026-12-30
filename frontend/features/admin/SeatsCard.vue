<script setup lang="ts">
/**
 * SeatsCard — who holds a seat of the hub now and with what:
 * the web UI, a port-forward or kubectl; freeing seats, one or several, and
 * blocking a user. Every action that ends someone's work is confirmed in a
 * dialog naming the people it touches.
 *
 * Two places show it: the Users tab of the Admins area, and
 * SeatManagementOverlay for an administrator without a seat (`management`). There
 * it says how many seats to free for them to get one — several when the limit
 * has dropped below the people working — and offers no block, which the seat
 * guard would refuse.
 *
 * Below the seats, while there are any: the people whose seat was freed and who
 * cannot come back yet — they hold no seat, and without this
 * nobody would see why they cannot sign in.
 *
 * The list is read on mount and every SEATS_REFRESH_MS while the tab is seen.
 */
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import { Ellipsis } from 'lucide-vue-next'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import { useScoutClient } from '@/services/scoutClient'
import { useSeatStore } from '@/enterprise/stores/seatStore'
import { useSessionStore } from '@/enterprise/stores/sessionStore'
import type { SeatInfo } from '@/enterprise/services/adapters/types-licensing'
import KubectlConfirmDialog from '@/enterprise/features/kubectl/components/KubectlConfirmDialog.vue'
import { lastUsedText } from '@/enterprise/features/kubectl/components/kubectlUsers'
import { getSeatCountClass, holdEndText } from '@/enterprise/features/licensing/seatUtils'

const SEATS_REFRESH_MS = 30_000

const props = defineProps<{ management?: boolean }>()

const seatStore = useSeatStore()
const sessionStore = useSessionStore()
const scoutClient = useScoutClient()

const seats = computed(() => seatStore.seats ?? [])
const isSelf = (seat: SeatInfo) => seat.email === sessionStore.user.toLowerCase()
/** Seats to free before the administrator gets one: they need a place too, unless their kubectl
 *  holds one already. None while theirs was just freed: another free one would not help. */
const toFree = computed(() => {
  if (sessionStore.seatHold) return 0
  const people = seats.value.length + (seats.value.some(isSelf) ? 0 : 1)
  return props.management && seatStore.seatLimit > 0 ? Math.max(0, people - seatStore.seatLimit) : 0
})

function usedBy(seat: SeatInfo): string[] {
  return [
    ...(seat.ui ? ['Web UI'] : []),
    ...(seat.portForward ? ['Port forward'] : []),
    ...(seat.kubectl ? ['kubectl'] : []),
  ]
}

const selected = ref<Set<string>>(new Set())
watch(seats, (current) => {
  const present = new Set(current.map(seat => seat.email))
  selected.value = new Set([...selected.value].filter(email => present.has(email)))
})
function toggle(email: string, on: boolean | 'indeterminate'): void {
  const next = new Set(selected.value)
  if (on === true) next.add(email)
  else next.delete(email)
  selected.value = next
}

async function refresh(): Promise<void> {
  await seatStore.fetchSeats(scoutClient)
}
let timer: ReturnType<typeof setInterval> | null = null
onMounted(() => {
  void refresh()
  timer = setInterval(() => { if (!document.hidden) void refresh() }, SEATS_REFRESH_MS)
})
onUnmounted(() => { if (timer) clearInterval(timer) })

// --- confirmation --------------------------------------------------------------

interface Pending {
  title: string
  description: string
  users: string[]
  confirmLabel: string
  run: () => Promise<{ ok: boolean; error?: string }>
}
const pending = ref<Pending | null>(null)
const confirmOpen = ref(false)

/** Opens the confirmation. Whatever the outcome, the list is read again; the session only when
 *  all went well: an administrator who got a seat by it has the page reloaded, and the reason of
 *  what failed would go with it. The session poll does it a minute later. */
function ask(next: Pending): void {
  pending.value = {
    ...next,
    run: async () => {
      const result = await next.run()
      await Promise.all([refresh(), ...(result.ok ? [sessionStore.fetchSession(scoutClient)] : [])])
      return result
    },
  }
  confirmOpen.value = true
}

/** One after another: what failed stops the rest, named in the dialog. */
async function each(
  users: string[],
  act: (email: string) => Promise<{ success: boolean; error?: string }> | undefined,
): Promise<{ ok: boolean; error?: string }> {
  for (const email of users) {
    const result = await act(email)
    if (!result?.success) return { ok: false, error: `${email}: ${result?.error ?? 'not available on this hub'}` }
  }
  return { ok: true }
}

function askFree(users: string[]): void {
  ask({
    title: users.length === 1 ? 'Free this seat?' : `Free ${users.length} seats?`,
    description: 'Their web session, port forwards and kubectl access end now. They can come back in 5 minutes if a seat is free.',
    users,
    confirmLabel: users.length === 1 ? 'Free seat' : 'Free seats',
    run: () => each(users, email => scoutClient.releaseSeat?.(email)),
  })
}

function askBlock(email: string): void {
  ask({
    title: 'Block this user?',
    description: 'Their web session, port forwards and kubectl access end now, and they cannot come back until you unblock them. To remove someone for good, also disable them in your identity provider.',
    users: [email],
    confirmLabel: 'Block',
    run: async () => {
      const result = await each([email], user => scoutClient.kickUser?.(user))
      await seatStore.fetchBlockedUsers(scoutClient)
      return result
    },
  })
}
</script>

<template>
  <section class="rounded-lg border bg-card" data-testid="seats-card">
    <header class="flex flex-wrap items-center justify-between gap-3 border-b px-4 py-3">
      <div>
        <h2 class="font-medium">Seats</h2>
        <p class="text-sm text-muted-foreground" data-testid="seats-count">
          <template v-if="seatStore.seats">
            <span :class="getSeatCountClass(seats.length, seatStore.seatLimit)">{{ seats.length }}</span>
            {{ seatStore.seatLimit > 0 ? ` of ${seatStore.seatLimit} taken` : ' taken, no limit' }}
          </template>
          <template v-else>Loading…</template>
        </p>
      </div>
      <Button
        size="sm"
        variant="outline"
        class="text-destructive"
        :disabled="selected.size === 0"
        data-testid="seats-free-selected"
        @click="askFree([...selected])"
      >
        {{ selected.size > 1 ? `Free ${selected.size} seats` : 'Free seat' }}
      </Button>
    </header>

    <p v-if="toFree > 0" class="border-b bg-muted/40 px-4 py-2 text-sm" data-testid="seats-to-free">
      {{ toFree === 1 ? 'Free 1 seat to take it yourself.' : `More people are working than the hub allows. Free ${toFree} seats to take one yourself.` }}
    </p>
    <p v-if="seatStore.seatsError" class="border-b px-4 py-2 text-sm text-destructive" data-testid="seats-error">
      {{ seatStore.seatsError }}
    </p>

    <p v-if="seatStore.seats && seats.length === 0" class="px-4 py-6 text-sm text-muted-foreground">Nobody holds a seat now.</p>
    <table v-else-if="seats.length > 0" class="w-full text-sm">
      <thead class="border-b text-left text-xs text-muted-foreground">
        <tr>
          <th class="w-10 px-4 py-2" />
          <th class="px-2 py-2 font-medium">User</th>
          <th class="w-64 px-2 py-2 font-medium">Uses</th>
          <th class="w-32 px-2 py-2 font-medium">Last seen</th>
          <th class="w-12 px-2 py-2" />
        </tr>
      </thead>
      <tbody>
        <tr v-for="seat in seats" :key="seat.email" class="border-b last:border-b-0" :data-testid="`seat-${seat.email}`">
          <td class="px-4 py-2">
            <Checkbox
              v-if="!isSelf(seat)"
              :model-value="selected.has(seat.email)"
              :aria-label="`Select ${seat.email}`"
              @update:model-value="(on) => toggle(seat.email, on)"
            />
          </td>
          <td class="max-w-0 px-2 py-2">
            <div class="truncate font-medium" :title="seat.email">{{ seat.email }}{{ isSelf(seat) ? ' (you)' : '' }}</div>
          </td>
          <td class="px-2 py-2">
            <span class="flex flex-wrap gap-1">
              <span v-for="use in usedBy(seat)" :key="use" class="inline-flex items-center rounded-sm bg-muted px-1.5 py-0.5 text-xs text-muted-foreground">{{ use }}</span>
            </span>
          </td>
          <td class="px-2 py-2 text-muted-foreground">{{ lastUsedText(seat.lastSeenUnix * 1000) }}</td>
          <td class="px-2 py-2 text-right">
            <DropdownMenu v-if="!isSelf(seat)">
              <DropdownMenuTrigger as-child>
                <Button size="icon-sm" variant="ghost" :aria-label="`Actions for ${seat.email}`">
                  <Ellipsis class="size-4" />
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end">
                <DropdownMenuItem @select="askFree([seat.email])">Free seat</DropdownMenuItem>
                <DropdownMenuItem v-if="!management" class="text-destructive" @select="askBlock(seat.email)">Block user</DropdownMenuItem>
              </DropdownMenuContent>
            </DropdownMenu>
          </td>
        </tr>
      </tbody>
    </table>

    <div v-if="seatStore.heldUsers.length > 0" class="border-t px-4 py-3 text-sm" data-testid="seats-held">
      <h3 class="font-medium">Seat freed, cannot come back yet</h3>
      <ul class="mt-1 space-y-1">
        <li v-for="user in seatStore.heldUsers" :key="user.email" class="flex items-center gap-3">
          <span class="min-w-0 flex-1 truncate" :title="user.email">{{ user.email }}{{ user.email === sessionStore.user.toLowerCase() ? ' (you)' : '' }}</span>
          <span class="max-w-[60%] min-w-0 truncate text-muted-foreground">until {{ holdEndText(user.untilUnix) }}{{ user.freedBy ? `, freed by ${user.freedBy}` : '' }}</span>
        </li>
      </ul>
    </div>

    <p class="border-t px-4 py-3 text-xs text-muted-foreground">
      One person holds one seat, whatever they use, and keeps it for 15 to 20 minutes after the last use, unless the
      hub sets another time. kubectl also holds a seat while a stream such as logs -f stays open.
    </p>

    <KubectlConfirmDialog
      v-if="pending"
      v-model:open="confirmOpen"
      :title="pending.title"
      :description="pending.description"
      :users="pending.users"
      :confirm-label="pending.confirmLabel"
      destructive
      :run="pending.run"
    />
  </section>
</template>
