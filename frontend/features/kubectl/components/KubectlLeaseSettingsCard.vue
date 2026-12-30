<script setup lang="ts">
/**
 * KubectlLeaseSettingsCard — "Leases and tokens" on Admins → kubectl access:
 * the lease length, how a lease is renewed by default, the
 * idle and lifetime expiries, the kubeconfig name prefix, and the cluster
 * rules' defaults, read-only (set on Cluster visibility).
 * One card per setting, as on Global variables, two columns of three (one on
 * narrow screens); the heading row carries Save and Discard.
 *
 * Save writes every field, so the form follows the stored policy: whenever it is
 * read again (Refresh, a user action, a conflict), a field without an edit takes
 * what is stored now, and another admin's change is not taken back by this
 * Save. A field edited here that was changed there too shows theirs and says so.
 * Number inputs give '' when emptied: kept as typed and checked on Save, so an
 * emptied expiry is refused instead of turning into 0 ("off"). The per-user
 * renewal entries travel as read.
 */
import { computed, reactive, ref, watch } from 'vue'
import { RouterLink } from 'vue-router'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { useKubectlPolicyStore } from '@/enterprise/stores/kubectlPolicyStore'
import {
  KUBECTL_CONFLICT_TEXT, KUBECTL_IDLE_DAYS_MAX, KUBECTL_LEASE_HOURS, KUBECTL_LIFETIME_DAYS_MAX, kubectlDefaultsText,
} from '@/enterprise/lib/kubectlPolicy'
import type { KubeLeaseRenewal, KubectlPolicy } from '@/enterprise/services/adapters/types-kube-access'
import { LEASE_RENEWAL_OPTIONS } from './kubectlUsers'

const store = useKubectlPolicyStore()

const defaultsText = computed(() => (store.policy ? kubectlDefaultsText(store.policy, { direct: true, agent: true }) : ''))

/** The settings of this form; a number input gives a string while it is not a number. */
interface Settings {
  leaseHours: number | string
  idleDays: number | string
  maxLifetimeDays: number | string
  contextPrefix: string
  leaseRenewalDefault: KubeLeaseRenewal
}

const settingsOf = ({ leaseHours, idleDays, maxLifetimeDays, contextPrefix, leaseRenewalDefault }: KubectlPolicy): Settings =>
  ({ leaseHours, idleDays, maxLifetimeDays, contextPrefix, leaseRenewalDefault })

const form = reactive<Settings>({ leaseHours: 24, idleDays: 30, maxLifetimeDays: 0, contextPrefix: '', leaseRenewalDefault: 'sign-in' })
/** The stored settings the form was last filled from: an edit differs from them. */
const base = ref<Settings>({ ...form })
const fields = Object.keys(form) as (keyof Settings)[]
const edited = (field: keyof Settings) => form[field] !== base.value[field]
const dirty = computed(() => fields.some(edited))

const formError = ref<string | null>(null)
const saved = ref(false)

function fill(stored: Settings): void {
  Object.assign(form, stored)
  base.value = stored
}

/** Takes what is stored now into the fields without an edit of their own. */
function follow(stored: Settings): void {
  const takenBack = fields.some(field => edited(field) && stored[field] !== base.value[field] && stored[field] !== form[field])
  const edits = Object.fromEntries(fields
    .filter(field => edited(field) && stored[field] === base.value[field])
    .map(field => [field, form[field]]))
  fill(stored)
  Object.assign(form, edits)
  if (takenBack) formError.value = KUBECTL_CONFLICT_TEXT
}

watch(() => store.policy, (policy) => { if (policy) follow(settingsOf(policy)) }, { immediate: true })
watch(dirty, (changed) => { if (changed) saved.value = false })

/** A whole number typed into a field, or null for an empty or broken one. */
function whole(value: number | string): number | null {
  if (value === '' || value === null) return null
  const n = Number(value)
  return Number.isInteger(n) ? n : null
}

async function save(): Promise<void> {
  if (!store.policy) return
  saved.value = false
  const leaseHours = whole(form.leaseHours)
  const idleDays = whole(form.idleDays)
  const maxLifetimeDays = whole(form.maxLifetimeDays)
  if (leaseHours === null || idleDays === null || maxLifetimeDays === null) {
    formError.value = 'Enter a whole number in every field (0 turns an expiry off).'
    return
  }
  const next = { ...form, leaseHours, idleDays, maxLifetimeDays }
  const result = await store.savePolicy({ ...store.policy, ...next })
  formError.value = result.ok ? null : result.error ?? 'The settings were not saved.'
  saved.value = result.ok
  // What was saved is no edit any more, even when it could not be read back. A
  // refusal keeps the edits: the admin fixes them, or applies them again to what
  // the store has read meanwhile (follow).
  if (result.ok) fill(store.policy ? settingsOf(store.policy) : next)
}

function discard(): void {
  formError.value = null
  if (store.policy) fill(settingsOf(store.policy))
}

const renewalHint = computed(() => LEASE_RENEWAL_OPTIONS.find(o => o.mode === form.leaseRenewalDefault)?.hint ?? '')
</script>

<template>
  <section class="space-y-2" data-testid="kubectl-admin-policy">
    <header class="flex min-h-8 items-center justify-between gap-3">
      <h2 class="text-sm font-semibold">Leases and tokens</h2>
      <div class="flex items-center gap-2">
        <span v-if="formError" class="text-sm text-destructive" data-testid="kubectl-admin-error">{{ formError }}</span>
        <span v-else-if="dirty" class="text-sm text-muted-foreground">Unsaved changes</span>
        <span v-else-if="saved" class="text-sm text-muted-foreground">Saved</span>
        <Button v-if="dirty" size="sm" variant="outline" :disabled="store.saving" data-testid="kubectl-admin-discard" @click="discard">Discard</Button>
        <!-- Rules that cannot be read are replaced by a save, with an edit or without. -->
        <Button size="sm" :disabled="store.saving || !(dirty || store.unreadable)" data-testid="kubectl-admin-save" @click="save">Save</Button>
      </div>
    </header>

    <!-- One card per setting, as on Global variables; two columns of three,
         row by row: lease | idle, renewal | lifetime, cluster rules | prefix. -->
    <div class="grid gap-2 md:grid-cols-2">
      <div class="space-y-2 rounded-lg border bg-card p-3">
        <p class="text-sm font-semibold">Lease</p>
        <p class="text-sm text-muted-foreground">How long a token keeps the user's groups.</p>
        <div class="flex items-center gap-2">
          <Input v-model.number="form.leaseHours" type="number" class="h-8 w-24" :min="KUBECTL_LEASE_HOURS.min" :max="KUBECTL_LEASE_HOURS.max" data-testid="kubectl-lease-hours" />
          <span class="text-sm text-muted-foreground">hours</span>
        </div>
        <!-- Not a word about a license: the hub may keep licensing out of the UI. -->
        <p v-if="store.leaseCapHours > 0 && Number(form.leaseHours) > store.leaseCapHours" class="text-sm text-status-warning" data-testid="kubectl-lease-cap">
          This hub gives leases of up to {{ store.leaseCapHours }} hours now. Your setting is kept.
        </p>
      </div>

      <div class="space-y-2 rounded-lg border bg-card p-3">
        <p class="text-sm font-semibold">Idle expiry</p>
        <p class="text-sm text-muted-foreground">Tokens end after this long without VorPilot or kubectl. 0 is off.</p>
        <div class="flex items-center gap-2">
          <Input v-model.number="form.idleDays" type="number" class="h-8 w-24" min="0" :max="KUBECTL_IDLE_DAYS_MAX" data-testid="kubectl-idle-days" />
          <span class="text-sm text-muted-foreground">days</span>
        </div>
      </div>

      <div class="space-y-2 rounded-lg border bg-card p-3" data-testid="kubectl-lease-mode">
        <p class="text-sm font-semibold">Renewal by default</p>
        <p class="text-sm text-muted-foreground">For users without their own setting. {{ renewalHint }}</p>
        <div class="inline-flex rounded-md border p-0.5" role="radiogroup" aria-label="Renewal by default">
          <Button
            v-for="option in LEASE_RENEWAL_OPTIONS"
            :key="option.mode"
            size="sm"
            class="h-7"
            :variant="form.leaseRenewalDefault === option.mode ? 'secondary' : 'ghost'"
            role="radio"
            :aria-checked="form.leaseRenewalDefault === option.mode"
            :data-testid="`kubectl-renewal-default-${option.mode}`"
            @click="form.leaseRenewalDefault = option.mode"
          >
            {{ option.label }}
          </Button>
        </div>
      </div>

      <div class="space-y-2 rounded-lg border bg-card p-3">
        <p class="text-sm font-semibold">Token lifetime</p>
        <p class="text-sm text-muted-foreground">Every token ends this long after it was issued. 0 is off.</p>
        <div class="flex items-center gap-2">
          <Input v-model.number="form.maxLifetimeDays" type="number" class="h-8 w-24" min="0" :max="KUBECTL_LIFETIME_DAYS_MAX" />
          <span class="text-sm text-muted-foreground">days</span>
        </div>
      </div>

      <div class="space-y-2 rounded-lg border bg-card p-3">
        <p class="text-sm font-semibold">Cluster rules</p>
        <p class="text-sm text-muted-foreground">Clusters without their own rule, new ones included.</p>
        <p class="text-sm" data-testid="kubectl-admin-defaults">
          {{ defaultsText }}.
          <RouterLink to="/admin/visibility" class="ml-1 text-primary underline-offset-4 hover:underline">Edit on Cluster visibility</RouterLink>
        </p>
      </div>

      <div class="space-y-2 rounded-lg border bg-card p-3">
        <p class="text-sm font-semibold">Kubeconfig name prefix</p>
        <p class="text-sm text-muted-foreground">
          Starts every context, cluster and user name in kubeconfigs downloaded from now on: up to 16 of a-z, 0-9,
          '.', '_', '-', starting with a letter or digit.
        </p>
        <Input v-model="form.contextPrefix" class="h-8 w-40" maxlength="16" placeholder="no prefix" data-testid="kubectl-prefix" />
      </div>
    </div>
  </section>
</template>
