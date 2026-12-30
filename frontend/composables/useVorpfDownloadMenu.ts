/**
 * useVorpfDownloadMenu — the vorpf download menu for this browser's host
 * (lib/vorpf.ts), refined once a Linux host's architecture is known: client
 * hints answer asynchronously, so the menu first lists both architectures and
 * then narrows. One lookup per caller; nothing outlives the component but a
 * settled promise.
 */
import { computed, ref, type ComputedRef } from 'vue'
import {
  detectVorpfHostPlatform,
  detectVorpfLinuxArch,
  vorpfDownloadMenu,
  type VorpfDownloadMenu,
  type VorpfLinuxArch,
} from '@/enterprise/lib/vorpf'

export function useVorpfDownloadMenu(nav: Navigator = navigator): ComputedRef<VorpfDownloadMenu> {
  const platform = detectVorpfHostPlatform(nav)
  const linuxArch = ref<VorpfLinuxArch | null>(null)
  if (platform === 'linux') {
    void detectVorpfLinuxArch(nav).then(arch => { linuxArch.value = arch })
  }
  return computed(() => vorpfDownloadMenu(platform, linuxArch.value))
}
