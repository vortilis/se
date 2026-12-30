<script setup lang="ts">
/**
 * SeatManagementOverlay — what an administrator without a seat sees instead of
 * the app (sessionStore.management): the people holding the
 * seats, to free one, and the license, to raise the limit. The license only
 * where licensing is not kept out of the UI (licenseStore.uiHidden) and once
 * that is known.
 *
 * The seat freed goes to them in the same step on the hub; the session poll does
 * the same when a seat frees itself. Either way sessionStore reloads the page.
 *
 * Why they have none is one of two things, and the screen says which: every seat
 * is taken, or another administrator freed theirs a moment ago
 * (sessionStore.seatHold). The session is asked for again when
 * that hold ends, not a poll later.
 */
import { computed, onUnmounted, ref, watch } from 'vue'
import { Users } from 'lucide-vue-next'
import { Button } from '@/components/ui/button'
import { signOut } from '@/lib/signOut'
import { useScoutClient } from '@/services/scoutClient'
import { useLicenseStore } from '@/enterprise/stores/licenseStore'
import { useSessionStore } from '@/enterprise/stores/sessionStore'
import SeatsCard from '@/enterprise/features/admin/SeatsCard.vue'
import LicenseSettings from './LicenseSettings.vue'
import { holdEndText, holdLeftText } from './seatUtils'

const CLOCK_MS = 10_000

const sessionStore = useSessionStore()
const licenseStore = useLicenseStore()
const scoutClient = useScoutClient()
const licenseShown = computed(() => licenseStore.state !== 'unknown' && !licenseStore.uiHidden)
const manages = computed(() => `manage seats${licenseShown.value ? ' and the license' : ''}`)

const now = ref(Date.now())
let clock: ReturnType<typeof setInterval> | undefined
let ended: ReturnType<typeof setTimeout> | undefined
function stopTimers(): void {
  clearInterval(clock)
  clearTimeout(ended)
}
watch(() => sessionStore.seatHold?.untilUnix, (until) => {
  stopTimers()
  if (!until) return
  now.value = Date.now()
  clock = setInterval(() => { now.value = Date.now() }, CLOCK_MS)
  // A second later than the hub counts, so that it is over there too.
  const left = until * 1000 + 1000 - now.value
  if (left > 0) ended = setTimeout(() => { void sessionStore.fetchSession(scoutClient) }, left)
}, { immediate: true })
onUnmounted(stopTimers)

const freedText = computed(() => {
  const hold = sessionStore.seatHold
  if (!hold) return ''
  const left = holdLeftText(hold.untilUnix, now.value)
  return `${hold.freedBy || 'An administrator'} freed your seat. You can have one again at ${holdEndText(hold.untilUnix)}${left && `, ${left}`}, at the earliest. VorPilot opens by itself once a seat is free. Until then you can still ${manages.value}.`
})
</script>

<template>
  <Teleport to="body">
    <div v-if="sessionStore.management" class="fixed inset-0 z-50 overflow-auto bg-background" data-testid="seat-management">
      <div class="mx-auto max-w-4xl space-y-4 px-6 py-10">
        <header class="flex items-start gap-4">
          <Users class="mt-1 size-6 shrink-0 text-status-warning" />
          <div class="flex-1 space-y-1">
            <h1 class="text-xl font-semibold">{{ freedText ? 'Your seat was freed' : 'You have no seat' }}</h1>
            <p class="text-sm break-words text-muted-foreground" data-testid="seat-management-reason">
              <template v-if="freedText">{{ freedText }}</template>
              <template v-else>
                Every seat of this hub is taken. Free seats below to take one. As an administrator you can still
                {{ manages }}. VorPilot opens as soon as you get a seat.
              </template>
            </p>
          </div>
          <Button variant="outline" size="sm" @click="signOut()">Sign out</Button>
        </header>
        <SeatsCard management />
        <LicenseSettings v-if="licenseShown" />
      </div>
    </div>
  </Teleport>
</template>
