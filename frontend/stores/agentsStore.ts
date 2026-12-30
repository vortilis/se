/**
 * agentsStore.ts — admin agent onboarding state for the /admin/agents tab.
 *
 * What it owns and what it does not:
 * - The list of agent clusters is the catalog (clustersStore). This store adds
 *   only what the catalog withholds or refreshes lazily: one registration's
 *   route host, the token inventory, the install parameters, and a current
 *   `lastCheck` per cluster.
 * - `lastCheck` reaches WatchClusters only with a status change, so
 *   "checked N ago" comes from a ListClusters read every 30 s while the page
 *   is visible. Only clusters present in the catalog are
 *   kept: a ListClusters answer never creates a cluster here or anywhere.
 * - Per-cluster maps are pruned to the catalog and cleared when the page
 *   stops using them, so nothing grows with clusters that went away. A
 *   generation counter drops answers that land after that reset, so a slow
 *   read cannot refill state the page already let go of.
 * - Install parameters are cached for display only; the dialog and Recover
 *   re-read them before use, because the gateway serves the current file and
 *   a page can outlive a hub upgrade: a cached image tag would be the old one.
 *
 * Server authority: every call is admin-only on scout's side; `available` only
 * decides whether the UI offers the page (cloud platform, OIDC admin, agents
 * enabled on the server, gRPC-Web adapter with the agents block). Token values
 * are returned to the caller once and never stored here.
 */
import { defineStore } from 'pinia'
import { computed, ref, shallowRef, watch } from 'vue'
import { ConnectError, Code } from '@connectrpc/connect'
import { useScoutClient } from '@/services/scoutClient'
import { useAgentOnboarding } from '@/enterprise/composables/useAgentOnboarding'
import { hubErrorText } from '@/enterprise/lib/hubError'
import { useClustersStore } from '@/stores/clustersStore'
import { isRemoteCluster as isAgentCluster } from '@/lib/clusterDisplay'
import type {
  AgentInstallParameters,
  AgentProbeResult,
  AgentRegistration,
  CreatedEnrollmentToken,
  CreateEnrollmentTokenOptions,
  EnrollmentTokenInfo,
} from '@/enterprise/services/adapters/types-agents'

/** Freshness read of the catalog while /admin/agents is visible. */
export const LAST_CHECK_REFRESH_MS = 30_000

/** English text for a failed admin call; never derived into a cluster status. */
export function agentErrorText(err: unknown): string {
  if (err instanceof ConnectError) {
    switch (err.code) {
      case Code.PermissionDenied: return 'Admin access is required.'
      case Code.Unimplemented: return 'Agents are not enabled on this hub.'
      case Code.NotFound: return 'The agent registration no longer exists.'
    }
  }
  return hubErrorText(err)
}

export const useAgentsStore = defineStore('agents', () => {
  const client = useScoutClient()
  const clustersStore = useClustersStore()
  const { offered } = useAgentOnboarding()

  const available = computed(() => offered.value && !!client.agents)

  const agentClusters = computed(() => clustersStore.clusters.filter(isAgentCluster))

  // Bumped by reset(); an answer started under an older generation is dropped.
  let generation = 0

  // --- Install parameters -------------------------------------------------
  const installParams = ref<AgentInstallParameters | null>(null)
  const installError = ref<string | null>(null)

  /**
   * Fresh parameters, or null when this read failed. The cached copy stays
   * for display, but callers that build a command from the answer must not
   * fall back to it: a token created on stale or unknown parameters is a
   * one-time secret nobody can use.
   */
  async function loadInstallParameters(): Promise<AgentInstallParameters | null> {
    if (!client.agents) return null
    try {
      const fresh = await client.agents.getInstallParameters()
      installParams.value = fresh
      installError.value = null
      return fresh
    } catch (err) {
      installError.value = agentErrorText(err)
      return null
    }
  }

  // --- Token inventory -----------------------------------------------------
  const tokens = ref<EnrollmentTokenInfo[]>([])
  const tokensLoading = ref(false)
  const tokensError = ref<string | null>(null)

  async function loadTokens(): Promise<void> {
    if (!client.agents) return
    const started = generation
    tokensLoading.value = true
    try {
      const list = await client.agents.listEnrollmentTokens()
      if (started !== generation) return
      tokens.value = list.sort((a, b) => b.createdAt - a.createdAt)
      tokensError.value = null
    } catch (err) {
      if (started === generation) tokensError.value = agentErrorText(err)
    } finally {
      tokensLoading.value = false
    }
  }

  /** The secret is returned to the caller only; the inventory is re-read. */
  async function createToken(options: CreateEnrollmentTokenOptions): Promise<CreatedEnrollmentToken> {
    if (!client.agents) throw new Error('Agents are not available on this hub.')
    const created = await client.agents.createEnrollmentToken(options)
    void loadTokens()
    return created
  }

  async function revokeToken(tokenId: string): Promise<void> {
    if (!client.agents) return
    await client.agents.revokeEnrollmentToken(tokenId)
    tokens.value = tokens.value.filter(t => t.tokenId !== tokenId)
    void loadTokens()
  }

  async function createRecoveryToken(clusterId: string): Promise<CreatedEnrollmentToken> {
    if (!client.agents) throw new Error('Agents are not available on this hub.')
    const created = await client.agents.createRecoveryToken(clusterId)
    void loadTokens()
    return created
  }

  /** The phase change (REVOKED) arrives through the catalog stream. */
  async function revokeAccess(clusterId: string): Promise<void> {
    if (!client.agents) return
    await client.agents.revokeAgentAccess(clusterId)
    void loadRegistration(clusterId)
  }

  /**
   * Removes a revoked cluster for good. The catalog's REMOVED event takes it out
   * of every list, and the prune watcher below drops its per-cluster state; its
   * recovery tokens are deleted server-side, so the inventory is re-read.
   */
  async function removeCluster(clusterId: string): Promise<void> {
    if (!client.agents) return
    await client.agents.removeRegistration(clusterId)
    void loadTokens()
  }

  /**
   * Renames the cluster on the hub (empty: back to the agent's own name). The
   * new name reaches every list through the catalog stream; the registration
   * answer updates this page's name source at once.
   */
  async function renameCluster(clusterId: string, displayName: string): Promise<void> {
    if (!client.agents) throw new Error('Agents are not available on this hub.')
    const started = generation
    const registration = await client.agents.setDisplayName(clusterId, displayName)
    if (started === generation && clustersStore.getCluster(clusterId)) {
      registrations.value = new Map(registrations.value).set(clusterId, registration)
    }
  }

  // --- Registrations (route host) -----------------------------------------
  const registrations = shallowRef(new Map<string, AgentRegistration>())
  const registrationErrors = shallowRef(new Map<string, string>())

  async function loadRegistration(clusterId: string): Promise<AgentRegistration | undefined> {
    if (!client.agents) return undefined
    const started = generation
    try {
      const registration = await client.agents.getRegistration(clusterId)
      if (started !== generation || !clustersStore.getCluster(clusterId)) return undefined
      registrations.value = new Map(registrations.value).set(clusterId, registration)
      if (registrationErrors.value.has(clusterId)) {
        const errors = new Map(registrationErrors.value)
        errors.delete(clusterId)
        registrationErrors.value = errors
      }
      return registration
    } catch (err) {
      if (started === generation && clustersStore.getCluster(clusterId)) {
        registrationErrors.value = new Map(registrationErrors.value).set(clusterId, agentErrorText(err))
      }
      return undefined
    }
  }

  // --- Freshness: lastCheck + Check now ------------------------------------
  const lastChecks = shallowRef(new Map<string, number>())
  const probing = ref(new Set<string>())
  const probeResults = shallowRef(new Map<string, AgentProbeResult & { at: number }>())

  async function refreshLastChecks(): Promise<void> {
    const started = generation
    try {
      const fresh = await client.listClusters()
      if (started !== generation) return
      // One Set per refresh: a lookup per cluster through getCluster is linear,
      // which made this O(n²) at hub scale (thousands of agent clusters).
      const known = new Set(agentClusters.value.map(c => c.context))
      const next = new Map<string, number>()
      for (const cluster of fresh) {
        if (cluster.lastCheck && isAgentCluster(cluster) && known.has(cluster.context)) {
          next.set(cluster.context, cluster.lastCheck)
        }
      }
      lastChecks.value = next
    } catch (err) {
      console.warn('[agentsStore] lastCheck refresh failed:', agentErrorText(err))
    }
  }

  /** ProbeCluster: the result carries this check's text even below the debounce. */
  async function checkNow(clusterId: string): Promise<void> {
    if (!client.agents || probing.value.has(clusterId)) return
    const started = generation
    probing.value = new Set(probing.value).add(clusterId)
    try {
      const result = await client.agents.probeCluster(clusterId)
      if (started === generation) {
        probeResults.value = new Map(probeResults.value).set(clusterId, { ...result, at: Date.now() })
      }
    } catch (err) {
      if (started === generation) {
        probeResults.value = new Map(probeResults.value).set(clusterId, {
          status: 'CLUSTER_STATUS_UNKNOWN', errorMessage: agentErrorText(err), at: Date.now(),
        })
      }
    } finally {
      const next = new Set(probing.value)
      next.delete(clusterId)
      probing.value = next
      if (started === generation) void refreshLastChecks()
    }
  }

  let freshnessTimer: ReturnType<typeof setInterval> | null = null
  let freshnessUsers = 0

  function onVisibility(): void {
    if (document.visibilityState === 'visible') void refreshLastChecks()
  }

  /** Reference-counted: the page starts it on mount and stops it on unmount. */
  function startFreshness(): void {
    freshnessUsers++
    if (freshnessTimer) return
    void refreshLastChecks()
    freshnessTimer = setInterval(() => {
      if (document.visibilityState === 'visible') void refreshLastChecks()
    }, LAST_CHECK_REFRESH_MS)
    document.addEventListener('visibilitychange', onVisibility)
  }

  function stopFreshness(): void {
    freshnessUsers = Math.max(0, freshnessUsers - 1)
    if (freshnessUsers > 0 || !freshnessTimer) return
    clearInterval(freshnessTimer)
    freshnessTimer = null
    document.removeEventListener('visibilitychange', onVisibility)
    reset()
  }

  /** Drop per-cluster state when the page is left; the catalog remains. */
  function reset(): void {
    generation++
    registrations.value = new Map()
    registrationErrors.value = new Map()
    lastChecks.value = new Map()
    probeResults.value = new Map()
    tokens.value = []
  }

  // Keep per-cluster maps to clusters that still exist in the catalog. While
  // the page is open, a newly registered cluster also re-reads the token
  // inventory: the token it used now counts one more installation.
  watch(() => agentClusters.value.map(c => c.context).join('\n'), (current, previous) => {
    const live = new Set(agentClusters.value.map(c => c.context))
    const before = new Set(previous ? previous.split('\n') : [])
    if (freshnessUsers > 0 && [...live].some(context => !before.has(context))) void loadTokens()
    const prune = <T>(map: Map<string, T>): Map<string, T> | null => {
      let changed = false
      const next = new Map<string, T>()
      for (const [key, value] of map) {
        if (live.has(key)) next.set(key, value)
        else changed = true
      }
      return changed ? next : null
    }
    const r = prune(registrations.value); if (r) registrations.value = r
    const e = prune(registrationErrors.value); if (e) registrationErrors.value = e
    const l = prune(lastChecks.value); if (l) lastChecks.value = l
    const p = prune(probeResults.value); if (p) probeResults.value = p
  })

  return {
    available, agentClusters,
    installParams, installError, loadInstallParameters,
    tokens, tokensLoading, tokensError, loadTokens, createToken, revokeToken, createRecoveryToken,
    revokeAccess, removeCluster, renameCluster,
    registrations, registrationErrors, loadRegistration,
    lastChecks, probing, probeResults, refreshLastChecks, checkNow,
    startFreshness, stopFreshness, reset,
  }
})
