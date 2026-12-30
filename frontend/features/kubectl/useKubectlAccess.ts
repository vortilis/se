/**
 * useKubectlAccess.ts — the user's side of kubectl access through the hub,
 * for the "kubectl access" section of Settings.
 *
 * - `offered`: the UI may ask — VorPilot Server (an OIDC-managed
 *   deployment whose session Scout already answered), never Desktop or CE.
 * - `available`: the hub answered. A hub without kubectl access (an older
 *   Scout, or the feature off) hides the section for good in this page visit;
 *   other errors show. A refusal of this user (an administrator turned kubectl
 *   off for them) shows alone, without commands and buttons that cannot work.
 * - Download issues a token named after the browser and the day, then takes
 *   the kubeconfig from the hub with it (/kube/-/kubeconfig — the same file
 *   the one-command setup gets) and hands it over at once: the
 *   secret lives only in that file, never in the page's state or the
 *   browser's storage. The file is used on its own with --kubeconfig; merging
 *   into the user's kubeconfig is the setup script's job.
 * - When the hub's token limit refuses Download, the error points at the
 *   token list below it.
 */
import { computed, ref, shallowRef } from 'vue'
import { parse } from 'yaml'
import { isDesktopMode } from '@/composables/usePlatform'
import { useServerEdition } from '@/enterprise/edition'
import { useSessionStore } from '@/enterprise/stores/sessionStore'
import { useScoutClient } from '@/services/scoutClient'
import { isKubeAccessAbsent, isKubectlRefused, isTokenLimit, kubeAccessErrorText, needsSignIn } from '@/enterprise/lib/kubectlPolicy'
import type { KubeconfigClusters, MyKubeTokens } from '@/enterprise/services/adapters/types-kube-access'

/** The kubeconfig the hub serves for a token (kube-proxy, /kube/-/). */
export const KUBECONFIG_PATH = '/kube/-/kubeconfig'

/** The file just saved, for the instructions under the button. */
export interface SavedKubeconfig {
  fileName: string
  /** Context names in file order; the first is the current context. */
  contexts: string[]
}

/** "kubeconfig-<host>-YYYYMMDD-HHMMSS.yaml": a later file never takes an earlier one's name. */
export function kubeconfigFileName(host: string, at: Date): string {
  const two = (n: number) => String(n).padStart(2, '0')
  const stamp = `${at.getFullYear()}${two(at.getMonth() + 1)}${two(at.getDate())}-${two(at.getHours())}${two(at.getMinutes())}${two(at.getSeconds())}`
  const safeHost = host.replace(/[^A-Za-z0-9._-]+/g, '-').replace(/^[-.]+|[-.]+$/g, '') || 'hub'
  return `kubeconfig-${safeHost}-${stamp}.yaml`
}

/** Context names of a kubeconfig, the current one first. */
export function kubeconfigContexts(content: string): string[] {
  const doc = parse(content) as { contexts?: { name?: string }[]; 'current-context'?: string } | null
  const names = (doc?.contexts ?? []).map(c => c.name ?? '').filter(Boolean)
  const current = doc?.['current-context']
  return current && names.includes(current) ? [current, ...names.filter(n => n !== current)] : names
}

/** A refusal of /kube/-/kubeconfig; the message is the hub's. */
export class KubeconfigFetchError extends Error {
  override name = 'KubeconfigFetchError'
}

/** GET /kube/-/kubeconfig with the token. */
async function fetchKubeconfig(token: string): Promise<string> {
  const response = await fetch(KUBECONFIG_PATH, { headers: { Authorization: `Bearer ${token}` }, cache: 'no-store' })
  const body = await response.text()
  if (response.ok) return body
  let message = `the hub answered ${response.status}`
  try {
    message = (JSON.parse(body) as { message?: string }).message || message
  } catch {
    // Not a Status object: keep the code.
  }
  throw new KubeconfigFetchError(message.charAt(0).toUpperCase() + message.slice(1))
}

/**
 * Hands a text file to the browser as a download. The blob URL is released a
 * minute later, not at once: some browsers start reading it after the click
 * returns.
 */
export function saveTextFile(fileName: string, content: string): void {
  const url = URL.createObjectURL(new Blob([content], { type: 'application/yaml' }))
  const a = document.createElement('a')
  a.href = url
  a.download = fileName
  document.body.appendChild(a)
  a.click()
  document.body.removeChild(a)
  setTimeout(() => URL.revokeObjectURL(url), 60_000)
}

/** "Chrome on macOS · Nov 9, 2026": tells tokens apart in the user's list. */
export function tokenLabel(userAgent: string, now: Date): string {
  const browser =
    /Edg\//.test(userAgent) ? 'Edge'
      : /Firefox\//.test(userAgent) ? 'Firefox'
        : /Chrome\//.test(userAgent) ? 'Chrome'
          : /Safari\//.test(userAgent) ? 'Safari'
            : 'Browser'
  const os =
    /Mac OS X|Macintosh/.test(userAgent) ? 'macOS'
      : /Windows/.test(userAgent) ? 'Windows'
        : /Linux/.test(userAgent) ? 'Linux'
          : ''
  const day = now.toLocaleDateString('en-US', { dateStyle: 'medium' })
  return `${browser}${os ? ` on ${os}` : ''} · ${day}`
}

export function useKubectlAccess() {
  const client = useScoutClient()
  const sessionStore = useSessionStore()
  const { oidcManaged } = useServerEdition()

  const offered = computed(() =>
    !isDesktopMode() && oidcManaged.value && sessionStore.serverSessionKnown && !!client.kubeAccess,
  )

  const absent = ref(false)
  const loading = ref(false)
  const loaded = ref(false)
  const busy = ref(false)
  // Kept apart: the reload after every action must not wipe the action's error,
  // and the section shows each where it happened — the load's at the top, an
  // action's under the Download button the user just clicked.
  const loadError = ref<string | null>(null)
  const actionError = ref<string | null>(null)
  /** The last action's error asks the user to sign in again. */
  const signInNeeded = ref(false)
  const clusters = shallowRef<KubeconfigClusters | null>(null)
  const mine = shallowRef<MyKubeTokens | null>(null)
  /**
   * Name and contexts of the file just handed over, for the instructions under
   * the button — never its content, which holds the token.
   */
  const lastFile = shallowRef<SavedKubeconfig | null>(null)

  const available = computed(() => offered.value && !absent.value)
  const canDownload = computed(() => (clusters.value?.clusters.length ?? 0) > 0)

  async function load(): Promise<void> {
    if (!available.value || !client.kubeAccess) return
    loading.value = true
    try {
      const [view, tokens] = await Promise.all([client.kubeAccess.listKubeconfigClusters(), client.kubeAccess.listMyTokens()])
      clusters.value = view
      mine.value = tokens
      loaded.value = true
      loadError.value = null
    } catch (err) {
      if (isKubeAccessAbsent(err)) absent.value = true
      else loadError.value = kubeAccessErrorText(err)
      if (isKubectlRefused(err)) loaded.value = false
    } finally {
      loading.value = false
    }
  }

  /** `issues`: the action issues a token, so the hub's token limit may refuse it. */
  async function run(action: () => Promise<void>, issues = false): Promise<boolean> {
    if (busy.value || !client.kubeAccess) return false
    busy.value = true
    try {
      await action()
      actionError.value = null
      signInNeeded.value = false
      return true
    } catch (err) {
      const text = kubeAccessErrorText(err)
      // The token list sits under the error: the way out of the limit is there.
      actionError.value = issues && isTokenLimit(err) ? `${text.replace(/\.$/, '')}. Revoke a token you no longer use below.` : text
      signInNeeded.value = needsSignIn(err)
      return false
    } finally {
      busy.value = false
      void load()
    }
  }

  /** Issues a token and saves the kubeconfig the hub builds for it. */
  function download(): Promise<boolean> {
    return run(async () => {
      const now = new Date()
      const issued = await client.kubeAccess!.issueToken(tokenLabel(navigator.userAgent, now))
      let content: string
      try {
        content = await fetchKubeconfig(issued.token)
      } catch (err) {
        // The secret is gone with this page: a token nobody holds would only
        // count against the user's limit. Best effort.
        await client.kubeAccess!.revokeMyToken(issued.info.id).catch(() => undefined)
        throw err
      }
      const fileName = kubeconfigFileName(window.location.host, now)
      saveTextFile(fileName, content)
      lastFile.value = { fileName, contexts: kubeconfigContexts(content) }
    }, true)
  }

  function revoke(id: string): Promise<boolean> {
    return run(() => client.kubeAccess!.revokeMyToken(id))
  }

  return {
    offered, available, loading, loaded, busy, loadError, actionError, signInNeeded, clusters, mine, lastFile, canDownload,
    load, download, revoke,
  }
}
