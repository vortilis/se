<template>
  <Collapsible :default-open="props.defaultOpen" class="group/collapsible overflow-hidden rounded-lg border bg-card">
    <CollapsibleTrigger class="flex w-full items-center gap-2 px-4 py-3 text-left hover:bg-muted/50">
      <Shield class="size-5 text-muted-foreground" />
      <div class="flex-1 min-w-0">
        <h2 class="font-medium">License</h2>
        <p class="text-sm text-muted-foreground">
          {{ statusSummary }}
        </p>
      </div>
      <ChevronRight class="size-4 shrink-0 text-muted-foreground transition-transform duration-200 group-data-[state=open]/collapsible:rotate-90" />
    </CollapsibleTrigger>
    <CollapsibleContent>
      <div class="border-t space-y-3 p-4" :data-build="buildTierMark()">
        <!-- License details -->
        <div class="space-y-2 text-sm">
          <div class="flex justify-between">
            <span class="text-muted-foreground">Kind</span>
            <span class="font-medium">{{ planLabel }}</span>
          </div>
          <div class="flex justify-between">
            <span class="text-muted-foreground">Status</span>
            <span :class="statusClass">{{ stateLabel }}</span>
          </div>

          <!-- WHY the license is not in force, directly under the verdict it explains: the
               platform's own words or the hub's. Always English: rendered
               verbatim, never reworded here. -->
          <p v-if="licenseStore.statusMessage" class="text-xs text-muted-foreground leading-relaxed pt-0.5">
            {{ licenseStore.statusMessage }}
          </p>

          <!-- Without a license the hub works all the same. -->
          <p v-if="isFree" class="text-xs text-muted-foreground leading-relaxed pt-0.5" data-testid="license-free-note">
            Without a license in force VorPilot works in full{{ freeSeats ? ` for up to ${freeSeats} people at a time` : '' }}. A license raises the limit.
          </p>

          <!-- Last confirmed by the license service, which is not asked about an air-gapped one -->
          <div v-if="statusDetails?.lastValidated && !statusDetails.isAirgapped" class="flex justify-between">
            <span class="text-muted-foreground">Last confirmed</span>
            <span class="font-medium">{{ dateTimeText(statusDetails.lastValidated) }}</span>
          </div>

          <!-- Air-gapped mode -->
          <div v-if="statusDetails?.isAirgapped" class="flex justify-between">
            <span class="text-muted-foreground">Mode</span>
            <span class="font-medium text-status-warning">Air-gapped</span>
          </div>

          <!-- License key: tells which key this is when it stops working. Masked by default,
               a key on a shared screen is a key handed to whoever is watching. "Show" only
               appears when the full key is in this browser AND masks to what Scout
               reports — a stored key that no longer matches the license in force is
               silently withheld rather than shown as if it were current. -->
          <div v-if="licenseStore.licenseKeyMasked" class="flex items-center justify-between">
            <span class="text-muted-foreground">License key</span>
            <span class="flex items-center gap-1">
              <span class="font-mono text-xs">{{ keyRevealed ? licenseStore.licenseKeyFull : licenseStore.licenseKeyMasked }}</span>
              <template v-if="licenseStore.licenseKeyFull">
                <Button
                  variant="ghost"
                  size="icon"
                  class="size-5"
                  :title="keyRevealed ? 'Hide license key' : 'Show license key'"
                  @click="keyRevealed = !keyRevealed"
                >
                  <EyeOff v-if="keyRevealed" class="size-3" />
                  <Eye v-else class="size-3" />
                </Button>
                <Button variant="ghost" size="icon" class="size-5" title="Copy license key" @click="handleCopyKey">
                  <Check v-if="isCopied('licenseKey')" class="size-3 text-status-success" />
                  <Copy v-else class="size-3" />
                </Button>
              </template>
            </span>
          </div>

          <!-- HWID (standalone mode only) -->
          <div v-if="licenseStore.mode === 'standalone' && licenseStore.fingerprint" class="flex items-center justify-between">
            <span class="text-muted-foreground">HWID</span>
            <span class="flex items-center gap-1">
              <span class="font-mono text-xs">{{ truncatedHwid }}</span>
              <Button variant="ghost" size="icon" class="size-5" title="Copy HWID" @click="handleCopyHwid">
                <Check v-if="isCopied('hwid')" class="size-3 text-status-success" />
                <Copy v-else class="size-3" />
              </Button>
            </span>
          </div>
          <p v-if="licenseStore.mode === 'standalone' && licenseStore.fingerprint" class="text-xs text-muted-foreground">
            Identifies this hub by its cluster and namespace. The license is bound to it: in another cluster or namespace the hub needs activation again.
          </p>

          <div v-if="formattedExpiry" class="flex justify-between">
            <span class="text-muted-foreground">{{ ended ? 'Ended' : 'Expires' }}</span>
            <span class="font-medium">{{ formattedExpiry }}</span>
          </div>
          <p v-if="licenseStore.isExpired" class="text-xs text-status-warning" data-testid="license-grace-note">
            The license has ended. Its seats stay for {{ licenseStore.graceDaysRemaining }} more {{ licenseStore.graceDaysRemaining === 1 ? 'day' : 'days' }}.
          </p>

          <!-- Who holds them, and freeing one, is on the Users tab (SeatsCard). An administrator
               without a seat has that list above this card, and no tabs to go to. -->
          <div v-if="oidcManaged && sessionStore.maxSeats > 0" class="flex justify-between">
            <span class="text-muted-foreground">Seats</span>
            <span v-if="sessionStore.management" :class="seatCountClass" class="font-medium">
              {{ sessionStore.currentSeats }} / {{ sessionStore.maxSeats }}
            </span>
            <RouterLink
              v-else
              to="/admin/users"
              :class="seatCountClass"
              class="font-medium underline underline-offset-4"
              title="See who holds a seat and free one"
              data-testid="license-seats-link"
            >
              {{ sessionStore.currentSeats }} / {{ sessionStore.maxSeats }}
            </RouterLink>
          </div>
        </div>

        <!-- Remove the license the hub holds, in force or not. -->
        <div v-if="licenseStore.isActive || licenseStore.heldNotInForce" class="pt-2 border-t border-border space-y-2">
          <div class="flex items-center gap-2">
            <Button
              variant="outline"
              size="sm"
              class="text-destructive hover:text-destructive"
              :disabled="deactivating"
              @click="showRemoveConfirm = true"
            >
              {{ deactivating ? 'Removing...' : 'Remove license' }}
            </Button>
          </div>
          <p v-if="deactivateError" class="text-xs text-destructive">
            {{ deactivateError }}
          </p>
        </div>

        <!-- One row of actions: enter a license, get a free key. -->
        <div v-if="licenseStore.licensingRequired" class="pt-2 border-t border-border">
          <div class="flex flex-wrap gap-2">
            <Button
              variant="outline"
              size="sm"
              @click="enterLicense"
            >
              <Lock class="size-3.5 mr-1.5" />
              {{ licenseStore.isActive ? 'Replace license' : 'Activate license' }}
            </Button>
            <Button
              v-if="canGetFreeKey"
              variant="outline"
              size="sm"
              :disabled="licenseStore.requestingFreeKey"
              @click="askForFreeKey"
            >
              <KeyRound class="size-3.5 mr-1.5" />
              {{ licenseStore.requestingFreeKey ? 'Getting a key...' : 'Get a free key' }}
            </Button>
          </div>
          <!-- Said before the click: what the key gives, what leaves the hub and what is
               accepted. The terms list all of it, the version of the terms included. -->
          <p v-if="canGetFreeKey" class="text-xs text-muted-foreground leading-relaxed mt-2" data-testid="free-key-note">
            A free key raises the limit to 99 people at a time. To get one, the hub sends its HWID and version to the VorPilot license service.
            After that it confirms the key when it starts and about every two days.
            By getting a key you accept the <LicenseKeyTermsLink />.
          </p>
          <p v-if="freeKeyError" class="text-xs text-destructive mt-2" data-testid="free-key-error">
            {{ freeKeyError }}
          </p>
        </div>
      </div>
    </CollapsibleContent>
  </Collapsible>

  <ConfirmDialog
    v-model:open="showRemoveConfirm"
    title="Remove the license?"
    :message="removeMessage"
    :resource-names="[]"
    confirm-label="Remove"
    @confirm="handleDeactivate"
  />

  <ConfirmDialog
    v-model:open="showFreeKeyConfirm"
    title="Replace the license with a free key?"
    :message="replaceMessage"
    :resource-names="[]"
    confirm-label="Get a free key"
    @confirm="handleFreeKey"
  />
</template>

<script setup lang="ts">
/**
 * LicenseSettings - License information card.
 *
 * Shows its kind, status, expiry, and what an administrator can do about it:
 * enter a license, get a free key, remove the license. Without one the hub is free;
 * the card then also describes the license that is not in force, if the
 * hub holds one, and why.
 * Server only: it is the License tab of the Admins area, opened by default
 * there (`defaultOpen`). Desktop has no license.
 * Label mappings imported from licenseLabels.ts (pure, testable).
 * Dialog routing via licenseStore.openLicenseDialog().
 */
import { ref, computed } from 'vue'
import { RouterLink } from 'vue-router'
import { useLicenseStore } from '@/enterprise/stores/licenseStore'
import { useSessionStore } from '@/enterprise/stores/sessionStore'
import { useServerEdition } from '@/enterprise/edition'
import { useScoutClient } from '@/services/scoutClient'
import { getSeatCountClass } from './seatUtils'
import LicenseKeyTermsLink from './LicenseKeyTermsLink.vue'
import { Collapsible, CollapsibleTrigger, CollapsibleContent } from '@/components/ui/collapsible'
import { Button } from '@/components/ui/button'
import { Shield, ChevronRight, Lock, Copy, Check, Eye, EyeOff, KeyRound } from 'lucide-vue-next'
import { licenseKeyTerms } from '@/enterprise/legal/licenseKeyTerms'
import { buildTierMark } from '@/enterprise/lib/buildEnv'
import { useSectionCopy } from '@/composables/useSectionCopy'
import {
  PLAN_LABELS,
  STATE_LABELS,
  STATE_CLASSES,
} from './licenseLabels'
import { dateTimeText, utcDayText } from '@/enterprise/lib/dates'
import ConfirmDialog from '@/components/ConfirmDialog.vue'

const props = withDefaults(defineProps<{ defaultOpen?: boolean }>(), { defaultOpen: false })

const licenseStore = useLicenseStore()
const sessionStore = useSessionStore()
const { oidcManaged } = useServerEdition()
const scoutClient = useScoutClient()

/** The hub works without a license in force. */
const isFree = computed(() => licenseStore.state === 'free')
/** The limit Scout enforces now (GetSession); 0 before its first answer. */
const freeSeats = computed(() => sessionStore.maxSeats)

/** Offered where Scout accepts it: no license in force, or one past its end — the days its
 *  seats stay are there to move to the free key without losing them. */
const canGetFreeKey = computed(() => isFree.value || licenseStore.isExpired)
const freeKeyError = ref('')

/** The key replaces a license the hub holds, so ask first. The hub asks the platform about that
 *  license before it does: one that was only out of contact, or renewed, stays. */
const showFreeKeyConfirm = ref(false)
const replaceMessage = computed(() => {
  const back = 'To go back, you enter the license again.'
  return licenseStore.isExpired
    ? `The license has ended, and its seats stay for ${licenseStore.graceDaysRemaining} more ${licenseStore.graceDaysRemaining === 1 ? 'day' : 'days'}. The free key takes its place now, for up to 99 people at a time. ${back}`
    : `This hub holds a license that is not in force now. If the license service confirms it, the license stays; otherwise the free key takes its place. ${back}`
})
function askForFreeKey(): void {
  if (licenseStore.heldNotInForce || licenseStore.isExpired) showFreeKeyConfirm.value = true
  else void handleFreeKey()
}

/** An error speaks of the last action only: the next one, whichever it is, starts clean. */
function clearErrors(): void {
  freeKeyError.value = ''
  deactivateError.value = ''
}

function enterLicense(): void {
  clearErrors()
  licenseStore.openLicenseDialog()
}

async function handleFreeKey(): Promise<void> {
  clearErrors()
  const result = await licenseStore.requestFreeKey(licenseKeyTerms.version)
  if (!result.ok) freeKeyError.value = result.error ?? 'The free key was not issued'
  // The seat limit has changed, after a refusal too: the hub may have found its license in force.
  await sessionStore.fetchSession(scoutClient)
}

const seatCountClass = computed(() =>
  getSeatCountClass(sessionStore.currentSeats, sessionStore.maxSeats)
)

const showRemoveConfirm = ref(false)
const deactivating = ref(false)
const deactivateError = ref('')
const statusDetails = computed(() => licenseStore.statusDetails)

const planLabel = computed(() => PLAN_LABELS[licenseStore.plan] ?? PLAN_LABELS.none)
const stateLabel = computed(() => licenseStore.heldNotInForce ? 'License not in force' : STATE_LABELS[licenseStore.state])
const statusClass = computed(() => licenseStore.heldNotInForce ? 'text-destructive font-medium' : STATE_CLASSES[licenseStore.state])
/** What removing does to the key. A free key stays this hub's, one past its last day starts on
 *  no other hub, and one that is not in force may not be this hub's to free, or not even
 *  readable. An air-gapped license is a file for this hub alone, accepted until its last day. */
const removeMessage = computed(() => {
  const after = 'This hub goes on working for up to 10 people at a time.'
  if (isAirgapped.value) {
    return licenseStore.isActive && !licenseStore.isExpired ? `${after} You can upload the license file again.` : after
  }
  if (licenseStore.isExpired) return `The license has ended, and its seats go at once. Until 14 days after its last day the key can be entered again, only on this hub. ${after}`
  if (licenseStore.isActive && statusDetails.value?.customerEmail) return `The key is freed for another hub. ${after}`
  if (licenseStore.isActive && licenseStore.plan === 'server-beta') return `${after} You can get its free key again.`
  return statusDetails.value?.customerEmail ? `${after} To use the key on another hub, write to support@vortilis.com.` : after
})
/** The license in force, or the one the hub holds without it being in force. */
const isAirgapped = computed(() =>
  licenseStore.isAirgapped || (licenseStore.heldNotInForce && statusDetails.value?.isAirgapped === true))

const statusSummary = computed(() => {
  if (licenseStore.isActive) return `${planLabel.value} — ${stateLabel.value}`
  if (!isFree.value) return stateLabel.value
  const seats = freeSeats.value ? `Free, up to ${freeSeats.value} people at a time` : 'Free'
  return licenseStore.heldNotInForce ? `${stateLabel.value} — ${seats}` : seats
})

const { copyValue, isCopied } = useSectionCopy()

const truncatedHwid = computed(() => {
  const fp = licenseStore.fingerprint
  if (!fp || fp.length <= 20) return fp ?? ''
  return `${fp.slice(0, 9)}...${fp.slice(-4)}`
})

async function handleCopyHwid() {
  if (licenseStore.fingerprint) {
    await copyValue('hwid', licenseStore.fingerprint)
  }
}

/** Reveal state for the license key. Local and per-mount on purpose: nothing about
 *  "I looked at my key once" should persist into the next session or the next tab. */
const keyRevealed = ref(false)

async function handleCopyKey() {
  if (licenseStore.licenseKeyFull) {
    await copyValue('licenseKey', licenseStore.licenseKeyFull)
  }
}

/** The end of the license in force (signed), or of the one that is not (its status). */
const expiry = computed(() =>
  licenseStore.payload?.expiry || (licenseStore.heldNotInForce ? statusDetails.value?.expiry : '') || '')
const formattedExpiry = computed(() => expiry.value ? utcDayText(expiry.value) : '')
const ended = computed(() => new Date(expiry.value).getTime() < Date.now())

async function handleDeactivate() {
  deactivating.value = true
  clearErrors()
  const result = await licenseStore.deactivate()
  if (result.ok) {
    await sessionStore.fetchSession(scoutClient) // the seat limit has changed
  } else {
    deactivateError.value = result.error ?? 'The license was not removed'
  }
  deactivating.value = false
}
</script>
