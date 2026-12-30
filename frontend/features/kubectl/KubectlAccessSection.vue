<script setup lang="ts">
/**
 * KubectlAccessSection — the "kubectl access" section of Settings:
 * download a kubeconfig with a new personal token, list and revoke the user's
 * tokens, see when the lease ends.
 *
 * Shown only where useKubectlAccess says the hub answers (kubectl
 * access is on). The kubeconfig is built here and handed over at
 * once; the token never stays in the page. The instructions use the file with
 * --kubeconfig: it is never merged into the user's own kubeconfig from here
 * (the one-command setup does that). Revoke takes
 * a second click. Under "Other options" the same setup scripts only save the
 * hub's file, remove what they added, or keep the earlier run's token instead
 * of a new approval. Every command has a copy icon (KubectlCommand).
 */
import { computed, onUnmounted, ref, watch } from 'vue'
import { ChevronRight, Download, Loader2, Terminal } from 'lucide-vue-next'
import { Button } from '@/components/ui/button'
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible'
import { dateTimeText, shortDateTimeText } from '@/enterprise/lib/dates'
import { signInUrl } from '@/enterprise/lib/kubectlPolicy'
import { useKubectlAccess } from './useKubectlAccess'
import KubectlCommand from './components/KubectlCommand.vue'

const access = useKubectlAccess()

watch(() => access.offered.value, (offered) => { if (offered) void access.load() }, { immediate: true })

const tokens = computed(() => access.mine.value?.tokens ?? [])
const leaseText = computed(() => {
  const end = access.mine.value?.leaseExpiresAt ?? 0
  return end ? dateTimeText(end) : null
})

const renewUrl = `${window.location.origin}/kubectl-renew.html`
const setupShell = `curl -fsSL ${window.location.origin}/kube/-/setup.sh | sh`
const setupPowerShell = `irm ${window.location.origin}/kube/-/setup.ps1 | iex`
// The other modes of the same scripts: `irm | iex` passes no arguments, so
// PowerShell takes the mode from VORPILOT_SETUP (the script clears it).
const downloadShell = `${setupShell} -s -- --download-only`
const removeShell = `${setupShell} -s -- --remove`
const downloadPowerShell = `$env:VORPILOT_SETUP='download'; ${setupPowerShell}`
const removePowerShell = `$env:VORPILOT_SETUP='remove'; ${setupPowerShell}`
const reuseShell = `${setupShell} -s -- --reuse-token`
const reusePowerShell = `$env:VORPILOT_REUSE_TOKEN='1'; ${setupPowerShell}`
const signIn = signInUrl(window.location.origin, '/')

function when(ms: number): string {
  return ms ? shortDateTimeText(ms) : '—'
}

/** Id of a token whose Revoke waits for the confirming click. */
const confirming = ref<string | null>(null)
let confirmTimer: ReturnType<typeof setTimeout> | null = null

function clearConfirm(): void {
  if (confirmTimer) clearTimeout(confirmTimer)
  confirmTimer = null
  confirming.value = null
}

function revoke(id: string): void {
  if (confirming.value !== id) {
    clearConfirm()
    confirming.value = id
    confirmTimer = setTimeout(clearConfirm, 4000)
    return
  }
  clearConfirm()
  void access.revoke(id)
}

onUnmounted(clearConfirm)

const usage = computed(() => {
  const file = access.lastFile.value
  if (!file) return null
  const path = `~/Downloads/${file.fileName}`
  return {
    path,
    first: `kubectl --kubeconfig ${path} get namespaces`,
    other: file.contexts.length > 1 ? `kubectl --kubeconfig ${path} --context ${file.contexts[1]} get pods` : '',
    current: file.contexts[0] ?? '',
  }
})
</script>

<template>
  <Collapsible v-if="access.available.value" class="group/collapsible overflow-hidden rounded-lg border bg-card" data-testid="kubectl-access-section">
    <CollapsibleTrigger class="flex w-full items-center gap-2 px-4 py-3 text-left hover:bg-muted/50">
      <Terminal class="size-5 text-muted-foreground" />
      <div class="min-w-0 flex-1">
        <h2 class="font-medium">kubectl access</h2>
        <p class="text-sm text-muted-foreground">Use kubectl on your clusters through this hub, with your own permissions</p>
      </div>
      <ChevronRight class="size-4 shrink-0 text-muted-foreground transition-transform duration-200 group-data-[state=open]/collapsible:rotate-90" />
    </CollapsibleTrigger>
    <CollapsibleContent>
      <div class="space-y-4 border-t p-4">
        <div v-if="access.loading.value && !access.loaded.value" class="flex items-center gap-2 text-sm text-muted-foreground">
          <Loader2 class="size-4 animate-spin" />
          Loading…
        </div>
        <p v-if="access.loadError.value" class="rounded-md border border-destructive/50 bg-destructive/5 px-3 py-2 text-sm" data-testid="kubectl-access-error">
          {{ access.loadError.value }}
        </p>

        <template v-if="access.loaded.value">
          <p class="text-sm text-muted-foreground">
            The kubeconfig holds a personal token. kubectl acts as you, with the permissions you have in VorPilot:
            the same clusters, the same groups. Keep the file private; revoke the token below if it leaks.
          </p>

          <p v-if="!access.canDownload.value" class="text-sm" data-testid="kubectl-access-none">
            None of your clusters is available for kubectl. An administrator decides which clusters are.
          </p>
          <template v-else>
            <div class="space-y-2" data-testid="kubectl-setup">
              <p class="text-sm">
                Set up kubectl with one command. It asks you to approve it here in the browser, then adds your
                {{ access.clusters.value?.clusters.length }}
                {{ access.clusters.value?.clusters.length === 1 ? 'cluster' : 'clusters' }} to your kubeconfig. Run it
                again to update them or to act as another user: each run asks for approval and revokes the token of
                the run before. macOS, Linux and WSL:
              </p>
              <KubectlCommand :text="setupShell" />
              <p class="text-sm">Windows PowerShell:</p>
              <KubectlCommand :text="setupPowerShell" />
              <p class="text-xs text-muted-foreground">
                It changes only this hub's entries in your kubeconfig, after a backup; kubectl rewrites the file, so
                comments and formatting are not kept.
              </p>
              <Collapsible class="group/options" data-testid="kubectl-setup-options">
                <CollapsibleTrigger class="flex items-center gap-1 text-sm text-muted-foreground hover:text-foreground">
                  <ChevronRight class="size-3.5 transition-transform duration-200 group-data-[state=open]/options:rotate-90" />
                  Other options
                </CollapsibleTrigger>
                <CollapsibleContent class="space-y-2 pt-2">
                  <p class="text-sm">
                    Only save this hub's kubeconfig as its own file in <code>~/.kube</code>, your kubeconfig unchanged:
                  </p>
                  <KubectlCommand :text="downloadShell" />
                  <KubectlCommand :text="downloadPowerShell" />
                  <p class="text-sm">Remove this hub's entries from your kubeconfig and its files from this machine:</p>
                  <KubectlCommand :text="removeShell" />
                  <KubectlCommand :text="removePowerShell" />
                  <p class="text-xs text-muted-foreground">
                    Removing leaves your access in place until the lease ends; revoke the token below to end it.
                  </p>
                  <p class="text-sm">Update the clusters with the token of the run before, without approving again:</p>
                  <KubectlCommand :text="reuseShell" />
                  <KubectlCommand :text="reusePowerShell" />
                </CollapsibleContent>
              </Collapsible>
            </div>
            <p class="text-sm">
              Or download a kubeconfig file to use on its own. The file carries its token inside and works on any
              machine; the command above keeps the token in a separate file in <code>~/.kube</code>. Download it again
              when clusters are added; changes to your groups need no new file.
            </p>
            <Button :disabled="access.busy.value" data-testid="kubectl-download" @click="access.download()">
              <Download class="mr-2 size-4" />
              Download kubeconfig
            </Button>
          </template>

          <!-- Under the button, not at the top of the section: the top is out of view once the setup commands are read -->
          <p v-if="access.actionError.value" class="rounded-md border border-destructive/50 bg-destructive/5 px-3 py-2 text-sm" data-testid="kubectl-action-error">
            {{ access.actionError.value }}
            <a v-if="access.signInNeeded.value" :href="signIn" class="ml-1 underline">Sign in again</a>
          </p>

          <div v-if="usage" class="space-y-2 rounded-md bg-muted/40 p-3 text-sm" data-testid="kubectl-instructions">
            <p>
              Saved <code>{{ access.lastFile.value?.fileName }}</code> to your downloads folder (move it wherever you
              keep kubeconfigs). Use it with <code>--kubeconfig</code>; it opens on <code>{{ usage.current }}</code>:
            </p>
            <KubectlCommand :text="usage.first" surface="background" />
            <template v-if="usage.other">
              <p>Another cluster:</p>
              <KubectlCommand :text="usage.other" surface="background" />
            </template>
            <p class="text-xs text-muted-foreground">If the file did not arrive, revoke the new token below and download again.</p>
          </div>

          <div v-if="access.clusters.value?.unsupported.length" class="text-sm" data-testid="kubectl-unsupported">
            <p class="text-muted-foreground">Not available for kubectl:</p>
            <ul class="mt-1 list-inside list-disc">
              <li v-for="cluster in access.clusters.value.unsupported" :key="cluster.clusterId">
                {{ cluster.displayName || cluster.clusterId }} — {{ cluster.reason }}
              </li>
            </ul>
          </div>

          <div class="space-y-2">
            <h3 class="text-sm font-medium">Your tokens</h3>
            <p v-if="tokens.length === 0" class="text-sm text-muted-foreground" data-testid="kubectl-no-tokens">You have no tokens yet.</p>
            <template v-else>
              <p class="text-sm" data-testid="kubectl-lease">
                <template v-if="leaseText">
                  Your tokens work until {{ leaseText }}; using VorPilot renews this on its own.
                </template>
                <template v-else>
                  Your tokens are waiting for a renewal: use VorPilot, or <a :href="renewUrl" class="underline">renew here</a>.
                </template>
              </p>
              <!-- overflow-x-auto, not hidden: when the columns' minimum widths exceed the card, Revoke scrolls into view instead of being cut off -->
              <div class="overflow-x-auto rounded-lg border">
                <table class="w-full text-sm">
                  <thead class="border-b bg-muted/40 text-left text-xs text-muted-foreground">
                    <tr>
                      <th class="px-3 py-2 font-medium">Token</th>
                      <th class="px-3 py-2 font-medium">Created</th>
                      <th class="px-3 py-2 font-medium">Last used</th>
                      <th class="w-28 px-3 py-2" />
                    </tr>
                  </thead>
                  <tbody>
                    <tr v-for="token in tokens" :key="token.id" class="border-b last:border-b-0" :data-testid="`kubectl-token-${token.id}`">
                      <td class="px-3 py-2">
                        <div class="max-w-56 truncate font-medium" :title="token.label || token.id">{{ token.label || token.id }}</div>
                        <div v-if="token.expiresAt" class="whitespace-nowrap text-xs text-muted-foreground">Expires {{ when(token.expiresAt) }}</div>
                      </td>
                      <td class="whitespace-nowrap px-3 py-2 text-muted-foreground">{{ when(token.createdAt) }}</td>
                      <td class="w-full px-3 py-2 text-muted-foreground">
                        <div class="whitespace-nowrap">{{ when(token.lastUsedAt) }}</div>
                        <!-- w-0 min-w-full: the line adds nothing to the column's minimum width, so a full user agent is
                             truncated instead of widening the table past the card and pushing Revoke out -->
                        <div v-if="token.lastUsedIp || token.lastUsedUserAgent" class="w-0 min-w-full truncate text-xs" :title="token.lastUsedUserAgent">
                          {{ [token.lastUsedIp, token.lastUsedUserAgent].filter(Boolean).join(' · ') }}
                        </div>
                      </td>
                      <td class="px-3 py-2 text-right">
                        <Button
                          size="sm"
                          :variant="confirming === token.id ? 'destructive' : 'outline'"
                          :disabled="access.busy.value"
                          @click="revoke(token.id)"
                        >
                          {{ confirming === token.id ? 'Confirm revoke' : 'Revoke' }}
                        </Button>
                      </td>
                    </tr>
                  </tbody>
                </table>
              </div>
            </template>
          </div>
        </template>
      </div>
    </CollapsibleContent>
  </Collapsible>
</template>
