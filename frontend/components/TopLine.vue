<!--
  TopLine.vue — the one line at the top of every page for administrators:
  important announcements, the warning about the license (useLicenseEndText), a
  newer version, other announcements. One is shown, the arrows go through the
  rest, and "2 new" says that some of them have not been on the screen yet. A
  line cannot be closed: it goes when its reason does — the hub was upgraded,
  the announcement is over. The hub learns the announcements from its
  daily update check and gives them in this order (sessionStore.announcements).
-->
<template>
  <div
    v-if="line"
    class="flex items-center border-b px-4 py-1.5 text-sm"
    :class="line.important ? 'bg-status-warning/10' : 'bg-status-info/10'"
    data-testid="top-line"
  >
    <div class="flex flex-1 flex-wrap items-center justify-center gap-x-2 text-center" role="status">
      <Info class="size-4 shrink-0" aria-hidden="true" />
      <span>{{ line.text }}</span>
      <RouterLink v-if="line.id === LICENSE" to="/admin/license" :class="LINK">Open the License tab</RouterLink>
      <a v-else-if="line.link" :href="line.link.url" target="_blank" rel="noopener noreferrer" :class="LINK">{{ line.link.text }}</a>
    </div>
    <div v-if="lines.length > 1" class="ml-2 flex shrink-0 items-center text-muted-foreground">
      <button
        v-if="unseen.length"
        type="button"
        class="mr-1 rounded-full bg-primary px-2 text-xs font-medium text-primary-foreground hover:bg-primary/90"
        data-testid="top-line-new"
        @click="chosen = unseen[0].id"
      >
        {{ unseen.length }} new
      </button>
      <button type="button" class="rounded-sm p-0.5 hover:text-foreground" aria-label="Previous" @click="step(-1)">
        <ChevronLeft class="size-4" />
      </button>
      <span class="text-xs tabular-nums" data-testid="top-line-position">{{ index + 1 }}/{{ lines.length }}</span>
      <button type="button" class="rounded-sm p-0.5 hover:text-foreground" aria-label="Next" @click="step(1)">
        <ChevronRight class="size-4" />
      </button>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { RouterLink } from 'vue-router'
import { ChevronLeft, ChevronRight, Info } from 'lucide-vue-next'
import type { Announcement } from '@/enterprise/services/adapters/types-session'
import { useLicenseEndText } from '../composables/useLicenseEndText'
import { useSeenAnnouncements } from '../composables/useSeenAnnouncements'
import { useSessionStore } from '../stores/sessionStore'

const LINK = 'font-medium underline underline-offset-4 hover:text-primary'
/** The id of the license warning; an announcement's has no capitals. */
const LICENSE = 'LICENSE'

const sessionStore = useSessionStore()
const licenseEndText = useLicenseEndText()
const { known, seen, markSeen } = useSeenAnnouncements()

const lines = computed<Announcement[]>(() => {
  const announcements = sessionStore.isAdmin ? sessionStore.announcements : []
  return [
    ...announcements.filter((a) => a.important),
    ...(licenseEndText.value ? [{ id: LICENSE, text: licenseEndText.value, link: null, important: true }] : []),
    ...announcements.filter((a) => !a.important),
  ]
})

/** The line somebody went to, by id: the list is a new one with every session poll. */
const chosen = ref<string>()
const index = computed(() => Math.max(0, lines.value.findIndex((l) => l.id === chosen.value)))
const line = computed<Announcement | undefined>(() => lines.value[index.value])
// A new first line is news: it is shown, whatever was open.
watch(() => lines.value[0]?.id, () => { chosen.value = undefined })

/** Announcements this person has not had on the screen yet. The license warning is no news. */
const unseen = computed(() =>
  known.value ? lines.value.filter((l) => l.id !== LICENSE && l.id !== line.value?.id && !seen.value.includes(l.id)) : []
)
watch([() => line.value?.id, known], ([id]) => { if (id && id !== LICENSE) markSeen(id) }, { immediate: true })

function step(by: number): void {
  const count = lines.value.length
  chosen.value = lines.value[(index.value + by + count) % count].id
}
</script>
