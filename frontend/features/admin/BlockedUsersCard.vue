<script setup lang="ts">
/**
 * BlockedUsersCard — the users an administrator has blocked (KickUser), when
 * and by whom, and lifting a block: it has no end of its own and outlives a
 * restart of the hub. Shown on the Users tab while somebody is
 * blocked, and when the list cannot be read: an empty one would say that nobody
 * is.
 */
import { onMounted, ref } from 'vue'
import { Button } from '@/components/ui/button'
import { useScoutClient } from '@/services/scoutClient'
import { dateTimeText } from '@/enterprise/lib/dates'
import type { BlockedUserInfo } from '@/enterprise/services/adapters/types-licensing'
import { useSeatStore } from '@/enterprise/stores/seatStore'

const seatStore = useSeatStore()
const scoutClient = useScoutClient()

const unblocking = ref<string | null>(null)
const error = ref('')

onMounted(() => { void seatStore.fetchBlockedUsers(scoutClient) })

/** What the record says: one written by hand may name neither the time nor the administrator. */
function blockedText(user: BlockedUserInfo): string {
  return [
    'blocked',
    ...(user.blockedAtUnix > 0 ? [dateTimeText(user.blockedAtUnix * 1000)] : []),
    ...(user.blockedBy ? [`by ${user.blockedBy}`] : []),
  ].join(' ')
}

async function unblock(email: string): Promise<void> {
  unblocking.value = email
  error.value = ''
  const result = await scoutClient.unblockUser?.(email)
  if (!result?.success) error.value = `${email}: ${result?.error ?? 'not available on this hub'}`
  await seatStore.fetchBlockedUsers(scoutClient)
  unblocking.value = null
}
</script>

<template>
  <section
    v-if="seatStore.blockedUsers.length > 0 || seatStore.blockedUsersError"
    class="rounded-lg border bg-card"
    data-testid="blocked-users-card"
  >
    <header class="border-b px-4 py-3">
      <h2 class="font-medium">Blocked users</h2>
      <p class="text-sm text-muted-foreground">They can use neither the web UI nor kubectl until you unblock them.</p>
    </header>
    <p v-if="seatStore.blockedUsersError" class="border-b px-4 py-2 text-sm text-destructive last:border-b-0" data-testid="blocked-users-error">
      The list could not be read: {{ seatStore.blockedUsersError }}
    </p>
    <ul v-if="seatStore.blockedUsers.length > 0" class="text-sm">
      <li v-for="user in seatStore.blockedUsers" :key="user.email" class="flex items-center gap-3 border-b px-4 py-2 last:border-b-0">
        <span class="min-w-0 flex-1 truncate font-medium" :title="user.email">{{ user.email }}</span>
        <span class="max-w-[60%] min-w-0 truncate text-muted-foreground" :title="blockedText(user)">{{ blockedText(user) }}</span>
        <Button size="sm" variant="outline" :disabled="unblocking !== null" @click="unblock(user.email)">Unblock</Button>
      </li>
    </ul>
    <p v-if="error" class="border-t px-4 py-2 text-sm text-destructive" data-testid="unblock-error">{{ error }}</p>
  </section>
</template>
