<script setup lang="ts">
/**
 * AgentClusterDetails — the expanded row of one agent cluster on /admin/agents:
 * its name with the hub's rename (AgentClusterName), its registration
 * (route host, cluster ID), the health check ("Check
 * now" through ProbeCluster) and the identity controls — individual revoke,
 * recovery under the same cluster ID, and Remove of a revoked cluster for good.
 *
 * Phase and health come from the catalog record via the core's lib/remoteClusterStatus; the
 * registration adds the route host, creation time, the agent certificate's
 * expiry and the "agent upgrade required" mark of an agent older
 * than the hub's tunnel, shown with the upgrade command — reloaded
 * when phase or health changes, since an agent that reaches the hub again
 * renews its certificate and an upgraded one clears the mark. Destructive actions take an explicit
 * second click. Recover needs ready install parameters: the recovery token it
 * creates is shown once, with the command that uses it. It is offered for a
 * Revoked or Error cluster and for an Active or Pending one whose certificate
 * expired (an expired agent stays Active while it cannot reach the hub).
 */
import { computed, onMounted, ref, watch } from 'vue'
import { useNow } from '@vueuse/core'
import { CheckCircle2, LifeBuoy, Loader2, RefreshCw, ShieldOff, Trash2 } from 'lucide-vue-next'
import { Button } from '@/components/ui/button'
import type { ClusterInfo } from '@/services/adapters/types'
import type { CreatedEnrollmentToken } from '@/enterprise/services/adapters/types-agents'
import { remoteClusterState as agentClusterState, type RemotePhase as AgentPhase } from '@/lib/remoteClusterStatus'
import { agentCertificateState, agentProbeText } from '@/enterprise/features/agents/agentAdminStatus'
import { SPOKE_CONTEXT_HINT, recoveryCommand, upgradeCommand } from '@/enterprise/lib/agentHelmCommands'
import { dateTimeText } from '@/enterprise/lib/dates'
import { formatAge } from '@/utils/formatAge'
import { agentErrorText, useAgentsStore } from '@/enterprise/stores/agentsStore'
import SnippetBlock from './SnippetBlock.vue'
import AgentClusterName from './AgentClusterName.vue'

const props = defineProps<{ cluster: ClusterInfo }>()

const agents = useAgentsStore()
const now = useNow({ interval: 5000 })

const state = computed(() => agentClusterState(props.cluster))
const registration = computed(() => agents.registrations.get(props.cluster.context))
const registrationError = computed(() => agents.registrationErrors.get(props.cluster.context))
const params = computed(() => agents.installParams)
const lastCheck = computed(() => agents.lastChecks.get(props.cluster.context))
const probe = computed(() => agents.probeResults.get(props.cluster.context))
const probeText = computed(() => (probe.value ? agentProbeText(probe.value) : null))
const probing = computed(() => agents.probing.has(props.cluster.context))

const certificate = computed(() => agentCertificateState(registration.value, now.value.getTime()))
const certificateExpired = computed(() => certificate.value.status === 'renewing' || certificate.value.status === 'recovery')
const certificateText = computed(() => {
  const r = registration.value
  if (!r?.certificateExpiresAt) return null
  const expires = dateTimeText(r.certificateExpiresAt)
  switch (certificate.value.status) {
    case 'valid':
      return `Valid until ${expires}`
    case 'renewing':
      return `Expired ${expires}. The agent renews it on its own once it reaches the hub again, until ${dateTimeText(r.certificateRenewableUntil ?? 0)}.`
    default:
      return `Expired ${expires}. The agent can no longer renew it on its own: recover it.`
  }
})

const upgradeRequired = computed(() => registration.value?.agentUpgradeRequired === true)

// The commands set the hub's image repository; a cluster that pulls from its
// own mirror keeps that one by changing the flag.
const MIRROR_HINT = 'If this cluster pulls the image from a mirror, put the mirror in image.repository.'

const canRevoke = computed(() => state.value.phase === 'active' || state.value.phase === 'pending' || state.value.phase === 'error')
const canRecover = computed(() =>
  state.value.phase === 'revoked' || state.value.phase === 'error' ||
  ((state.value.phase === 'active' || state.value.phase === 'pending') && certificateExpired.value))
// A recovery token without its command would be a secret nobody can use.
const recoverBlockedReason = computed(() => {
  if (params.value?.ready) return null
  return params.value?.unavailableReason || agents.installError || 'Loading install parameters…'
})
// Removal ends the lifecycle; scout allows it only after revoke.
const canRemove = computed(() => state.value.phase === 'revoked')

const confirmRevoke = ref(false)
const confirmRemove = ref(false)
const busy = ref(false)
const actionError = ref<string | null>(null)
const recovery = ref<CreatedEnrollmentToken | null>(null)
// The phase a recovery started in. From Active or Pending (an expired
// certificate) the phase moves only once the agent uses the token, and the
// agent may also renew on its own and keep its phase; `reenrolled` notes the
// first phase change after the token was issued.
const recoveryStartPhase = ref<AgentPhase | null>(null)
const reenrolled = ref(false)

/**
 * Live progress after a recovery token is issued, from the catalog record
 * alone: Revoked/Error until the agent re-enrolls with the token, Pending
 * until its tunnel is verified, Active until the first health check, then
 * Ready or the failing reason. The chart rolls the agent when the token
 * changes, so this normally moves within seconds.
 */
const recoveryProgress = computed<{ text: string; done: boolean; tone: 'neutral' | 'success' | 'warning' }>(() => {
  const s = state.value
  if (s.ready) return { text: 'Recovered — the cluster is Active and Healthy.', done: true, tone: 'success' }
  switch (s.phase) {
    case 'revoked':
    case 'error':
      return { text: 'Waiting for the agent to re-enroll with the recovery token…', done: false, tone: 'neutral' }
    case 'pending':
      if (recoveryStartPhase.value === 'pending' && !reenrolled.value) {
        return { text: 'Waiting for the agent to renew its certificate or re-enroll with the recovery token…', done: false, tone: 'neutral' }
      }
      return { text: 'Re-enrolled. Waiting for its tunnel to be verified…', done: false, tone: 'neutral' }
    case 'active':
      if (recoveryStartPhase.value === 'active' && !reenrolled.value) {
        return { text: 'Waiting for the agent to renew its certificate or re-enroll with the recovery token…', done: false, tone: 'neutral' }
      }
      return s.health === 'unknown'
        ? { text: 'Active. Waiting for the first health check…', done: false, tone: 'neutral' }
        : { text: `Active, but ${s.summary.toLowerCase()}.`, done: false, tone: 'warning' }
    default:
      return s.health === 'unknown'
        ? { text: 'Active. Waiting for the first health check…', done: false, tone: 'neutral' }
        : { text: `Active, but ${s.summary.toLowerCase()}.`, done: false, tone: 'warning' }
  }
})

onMounted(() => { void agents.loadRegistration(props.cluster.context) })
// The registration is a snapshot. Read it again when the agent comes back or
// goes away (phase or health changes) and when the shown certificate passes
// its expiry — an ordinary renewal changes neither phase nor health, so a
// panel left open would otherwise call a healthy agent's certificate expired.
// A new name in the catalog (the agent renamed through helm, another admin's
// rename) re-reads it too: the name row must not offer a stale name.
watch([() => state.value.phase, () => state.value.health, () => props.cluster.name], () => {
  void agents.loadRegistration(props.cluster.context)
})
watch(() => certificate.value.status, (status, previous) => {
  if (previous === 'valid' && status !== 'valid') void agents.loadRegistration(props.cluster.context)
})
watch(() => state.value.phase, (phase, previous) => { if (recovery.value && phase !== previous) reenrolled.value = true })

async function revoke(): Promise<void> {
  if (!confirmRevoke.value) { confirmRevoke.value = true; return }
  busy.value = true
  actionError.value = null
  try {
    await agents.revokeAccess(props.cluster.context)
  } catch (err) {
    actionError.value = agentErrorText(err)
  } finally {
    busy.value = false
    confirmRevoke.value = false
  }
}

async function remove(): Promise<void> {
  if (!confirmRemove.value) { confirmRemove.value = true; return }
  busy.value = true
  actionError.value = null
  try {
    await agents.removeCluster(props.cluster.context)
  } catch (err) {
    actionError.value = agentErrorText(err)
  } finally {
    busy.value = false
    confirmRemove.value = false
  }
}

async function recover(): Promise<void> {
  if (recoverBlockedReason.value) return
  busy.value = true
  actionError.value = null
  try {
    // The command shown with the token must come from the hub's current
    // parameters, not from whatever the page cached when it opened.
    const fresh = await agents.loadInstallParameters()
    if (!fresh?.ready) {
      actionError.value = fresh?.unavailableReason || agents.installError || 'Install parameters are unavailable.'
      return
    }
    recoveryStartPhase.value = state.value.phase
    reenrolled.value = false
    recovery.value = await agents.createRecoveryToken(props.cluster.context)
    void agents.loadRegistration(props.cluster.context)
  } catch (err) {
    actionError.value = agentErrorText(err)
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <div class="space-y-4 px-4 py-3 text-sm" data-testid="agent-cluster-details">
    <!-- Registration -->
    <div class="grid grid-cols-[8rem_1fr] gap-x-3 gap-y-1 text-xs">
      <AgentClusterName :cluster-id="cluster.context" :display-name="cluster.name" :registration="registration" />
      <span class="text-muted-foreground">Cluster ID</span>
      <code class="font-mono">{{ cluster.context }}</code>
      <span class="text-muted-foreground">Route host</span>
      <code v-if="registration" class="font-mono break-all">{{ registration.routeHost || '—' }}</code>
      <span v-else-if="registrationError" class="text-destructive">{{ registrationError }}</span>
      <span v-else class="text-muted-foreground">Loading…</span>
      <template v-if="registration?.createdAt">
        <span class="text-muted-foreground">Registered</span>
        <span>{{ dateTimeText(registration.createdAt) }}</span>
      </template>
      <template v-if="certificateText">
        <span class="text-muted-foreground">Agent certificate</span>
        <span
          :class="{
            'text-status-warning': certificate.tone === 'warning',
            'text-destructive': certificate.tone === 'danger',
          }"
          data-testid="agent-certificate"
        >{{ certificateText }}</span>
      </template>
      <template v-if="upgradeRequired">
        <span class="text-muted-foreground">Agent version</span>
        <span class="text-destructive" data-testid="agent-upgrade-required">
          Upgrade required: this agent predates the hub's tunnel, so the cluster stays unreachable until the agent
          is upgraded to the hub's version.
        </span>
      </template>
    </div>

    <SnippetBlock
      v-if="upgradeRequired && params?.ready && !recovery"
      :text="upgradeCommand(params)"
      label="helm upgrade to the hub's version"
      :hint="`${SPOKE_CONTEXT_HINT} Use your release name if it is not vorp-agent. Needs Helm 3.14 or later. ${MIRROR_HINT}`"
      data-testid="agent-upgrade-command"
    />

    <!-- Health -->
    <div class="flex flex-wrap items-center gap-2 text-xs">
      <span class="text-muted-foreground">Health:</span>
      <span
        :class="{
          'text-status-success': state.tone === 'success',
          'text-status-warning': state.tone === 'warning',
          'text-destructive': state.tone === 'danger',
          'text-muted-foreground': state.tone === 'neutral',
        }"
      >{{ state.health === 'inactive' ? `Not checked while ${state.phaseLabel.toLowerCase()}` : state.summary }}</span>
      <span v-if="lastCheck" class="text-muted-foreground">· checked {{ formatAge(now.getTime() - lastCheck) }} ago</span>
      <Button
        v-if="state.phase === 'active'"
        variant="outline"
        size="sm"
        class="ml-auto h-6 px-2 text-xs"
        :disabled="probing"
        @click="agents.checkNow(cluster.context)"
      >
        <RefreshCw class="mr-1 size-3" :class="probing && 'animate-spin'" />
        Check now
      </Button>
    </div>
    <p v-if="cluster.errorMessage && state.health !== 'healthy'" class="break-words text-xs text-muted-foreground">
      {{ cluster.errorMessage }}
    </p>
    <p v-if="probe && probeText" class="break-words text-xs" data-testid="agent-probe-result">
      <span class="text-muted-foreground">Check {{ formatAge(now.getTime() - probe.at) }} ago:</span>
      <span
        :class="{
          'text-status-success': probeText.tone === 'success',
          'text-status-warning': probeText.tone === 'warning',
          'text-destructive': probeText.tone === 'danger',
        }"
      > {{ probeText.text }}</span>
    </p>

    <!-- Identity controls -->
    <div class="flex flex-wrap items-center gap-2 border-t pt-3">
      <Button
        v-if="canRevoke"
        :variant="confirmRevoke ? 'destructive' : 'outline'"
        size="sm"
        class="h-7 text-xs"
        :disabled="busy"
        @click="revoke"
      >
        <ShieldOff class="mr-1 size-3.5" />
        {{ confirmRevoke ? 'Confirm: revoke agent access' : 'Revoke access' }}
      </Button>
      <Button v-if="confirmRevoke" variant="ghost" size="sm" class="h-7 text-xs" @click="confirmRevoke = false">
        Cancel
      </Button>
      <Button
        v-if="canRecover && !recovery && !confirmRemove"
        variant="outline"
        size="sm"
        class="h-7 text-xs"
        :disabled="busy || !!recoverBlockedReason"
        :title="recoverBlockedReason ?? undefined"
        data-testid="agent-recover"
        @click="recover"
      >
        <LifeBuoy class="mr-1 size-3.5" />
        Recover
      </Button>
      <Button
        v-if="canRemove && !recovery"
        :variant="confirmRemove ? 'destructive' : 'outline'"
        size="sm"
        class="h-7 text-xs"
        :disabled="busy"
        @click="remove"
      >
        <Trash2 class="mr-1 size-3.5" />
        {{ confirmRemove ? 'Confirm: remove this cluster' : 'Remove' }}
      </Button>
      <Button v-if="confirmRemove" variant="ghost" size="sm" class="h-7 text-xs" @click="confirmRemove = false">
        Cancel
      </Button>
      <span v-if="confirmRevoke" class="text-xs text-muted-foreground">
        The hub refuses this agent at once and stops using the cluster; open sessions close.
      </span>
      <span v-if="confirmRemove" class="text-xs text-muted-foreground">
        It disappears from every user's cluster list and cannot be recovered. The agent still installed there can no
        longer enroll; reinstalling it (helm uninstall, then install) registers a new cluster. Its visibility and
        kubectl rules are removed too: the new cluster gets the default access.
      </span>
      <span
        v-if="canRecover && !recovery && !confirmRemove && recoverBlockedReason"
        class="text-xs text-muted-foreground"
        data-testid="agent-recover-blocked"
      >Recover is unavailable: {{ recoverBlockedReason }}</span>
      <Button
        v-if="canRecover && !recovery && !confirmRemove && !params && agents.installError"
        variant="link"
        size="sm"
        class="h-auto p-0 text-xs"
        @click="agents.loadInstallParameters()"
      >
        Retry
      </Button>
      <span v-if="actionError" class="text-xs text-destructive">{{ actionError }}</span>
    </div>

    <!-- Recovery: one-time token + upgrade. The token is shown even if the
         parameters went away meanwhile: it cannot be fetched again. -->
    <div v-if="recovery" class="space-y-3">
      <p class="text-xs">
        The recovery token binds the agent on this cluster back to <code class="font-mono">{{ cluster.context }}</code>.
        It works once, only for this cluster.
      </p>
      <SnippetBlock
        v-if="params?.ready"
        :text="recoveryCommand(params, recovery.token)"
        :masked-text="recoveryCommand(params, recovery.token, { masked: true })"
        label="helm upgrade with the recovery token"
        secret
        :hint="`${SPOKE_CONTEXT_HINT} Use your release name if it is not vorp-agent. Needs Helm 3.14 or later. The command carries the one-time recovery token, valid until ${dateTimeText(recovery.expiresAt)}; it cannot be shown again. The upgrade restarts the agent, which re-enrolls with the token. If the release reads the token from enrollment.existingSecretName, put the recovery token into that Secret and restart the agent instead. ${MIRROR_HINT}`"
      />
      <SnippetBlock
        v-else
        :text="recovery.token"
        label="Recovery token"
        secret
        :hint="`It cannot be shown again. Valid until ${dateTimeText(recovery.expiresAt)}.`"
      />
      <div
        class="flex items-center gap-2 rounded-md border px-3 py-2 text-xs"
        :class="{
          'border-status-success/50 text-status-success': recoveryProgress.tone === 'success',
          'border-status-warning/50 text-status-warning': recoveryProgress.tone === 'warning',
          'text-muted-foreground': recoveryProgress.tone === 'neutral',
        }"
        data-testid="agent-recovery-progress"
      >
        <CheckCircle2 v-if="recoveryProgress.done" class="size-3.5 shrink-0" />
        <Loader2 v-else class="size-3.5 shrink-0 animate-spin" />
        {{ recoveryProgress.text }}
      </div>
    </div>
  </div>
</template>
