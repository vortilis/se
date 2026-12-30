<template>
  <Teleport to="body">
    <div
      v-if="seatStore.seatBlocked"
      class="fixed inset-0 z-50 flex items-center justify-center bg-background/95 backdrop-blur-xs"
    >
      <div class="flex flex-col items-center gap-6 max-w-sm px-6 text-center">
        <div class="flex size-16 items-center justify-center rounded-full bg-destructive/15">
          <Users v-if="isSeats" class="size-8 text-status-warning" />
          <UserX v-else class="size-8 text-destructive" />
        </div>

        <div class="space-y-2">
          <h2 class="text-xl font-semibold text-foreground" data-testid="seat-blocked-title">
            {{ title }}
          </h2>
          <p class="text-sm text-muted-foreground" data-testid="seat-blocked-message">
            {{ message }}
          </p>
        </div>

        <Button variant="outline" data-testid="seat-blocked-sign-out" @click="signOut()">
          Sign out
        </Button>
      </div>
    </div>
  </Teleport>
</template>

<script setup lang="ts">
/**
 * SeatBlockedOverlay.vue -- Full-screen overlay for a person the hub does not let in now
 * (seatStore.seatBlocked): every seat is taken, an administrator freed theirs or blocked them, or
 * the hub refuses their UserGroups object.
 *
 * It stays, with a Sign out button, and goes away with the first session check that passes: the
 * check runs every minute. It does not sign them out itself: with a live session at the identity
 * provider that comes straight back here, over and over.
 *
 * An administrator without a seat gets SeatManagementOverlay.
 */
import { computed } from 'vue'
import { useSeatStore } from '@/enterprise/stores/seatStore'
import { signOut } from '@/lib/signOut'
import { Button } from '@/components/ui/button'
import { UserX, Users } from 'lucide-vue-next'

const seatStore = useSeatStore()

const isSeats = computed(() => seatStore.seatBlockReason === 'exhausted' || seatStore.seatBlockReason === 'released')

const title = computed(() => {
  switch (seatStore.seatBlockReason) {
    case 'released': return 'Your seat was freed'
    case 'blocked': return 'Access blocked'
    case 'no-groups': return 'Not set up yet'
    case 'invalid-groups': return 'Groups need fixing'
    default: return 'No free seats'
  }
})

const message = computed(() => {
  switch (seatStore.seatBlockReason) {
    case 'released': return 'An administrator freed your seat for someone else. VorPilot opens here by itself once a seat is free, in 5 minutes at the earliest.'
    case 'blocked': return 'An administrator has blocked your access. VorPilot opens here by itself once they unblock you.'
    case 'no-groups': return 'You can sign in once an administrator has set your groups. Ask an administrator.'
    case 'invalid-groups': return 'The groups an administrator set for you are invalid. Ask an administrator to fix them.'
    default: {
      const taken = seatStore.seatsTaken
      return `All seats are taken${taken ? ` (${taken.occupied} of ${taken.limit})` : ''}. VorPilot opens here by itself once one is free. An administrator can free one.`
    }
  }
})
</script>
