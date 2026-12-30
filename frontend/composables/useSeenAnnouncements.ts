/**
 * useSeenAnnouncements — which announcements this person has had on the screen
 * in this browser, so that TopLine can say how many are new. Only the ids are
 * kept, the latest ones.
 */
import { computed, onScopeDispose, ref, watch } from 'vue'
import { useUserScopedKey } from '@/composables/useUserScopedKey'

const STORAGE_KEY = 'vorp:seen-announcements'
const KEPT = 50

function read(key: string): string[] {
  try {
    const stored: unknown = JSON.parse(localStorage.getItem(key) ?? '[]')
    return Array.isArray(stored) ? stored.filter((id) => typeof id === 'string') : []
  } catch {
    return [] // storage unavailable, or not ours
  }
}

export function useSeenAnnouncements() {
  const storageKey = useUserScopedKey(STORAGE_KEY)
  const seen = ref<string[]>([])
  const load = () => { seen.value = storageKey.value ? read(storageKey.value) : [] }
  watch(storageKey, load, { immediate: true })

  // Another tab showed one (the browser tells the other tabs only).
  const onStorage = (event: StorageEvent) => { if (event.key === storageKey.value) load() }
  window.addEventListener('storage', onStorage)
  onScopeDispose(() => window.removeEventListener('storage', onStorage))

  /** False until the person is known: nothing is new before that. */
  const known = computed(() => storageKey.value !== null)

  function markSeen(id: string): void {
    const key = storageKey.value
    if (!key || seen.value.includes(id)) return
    // Read again: another tab may have written meanwhile.
    seen.value = [...read(key).filter((other) => other !== id), id].slice(-KEPT)
    try {
      localStorage.setItem(key, JSON.stringify(seen.value))
    } catch {
      // Storage unavailable or full: seen until the page is reloaded.
    }
  }

  return { known, seen, markSeen }
}
