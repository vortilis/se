<script setup lang="ts">
/**
 * AdminAreaPage — /admin, the Admins area of VorPilot Server:
 * one header with Back and the tabs Cluster agents (only with agent enrollment
 * on), Cluster visibility, kubectl access, Users (seats), Sign-in,
 * Chart sources, Global variables and License; the tab is a child route
 * rendered below without KeepAlive, so leaving Cluster agents stops its 30 s
 * reads.
 *
 * Tabs switch with router.replace: Back leaves the area instead of walking the
 * tabs. The route guard sends a known non-admin home; on a cold link the
 * session is not known yet, so this page waits (`resolving`) and then, once,
 * sends a non-admin home, or moves /admin/agents to Cluster visibility when
 * agents turn out to be off. Scout enforces admin on every call regardless.
 *
 * License is shown only once the license state is known and the deployment
 * does not keep licensing out of the UI (licenseStore.uiHidden); a direct link
 * to it then moves to Cluster visibility.
 */
import { computed, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { ShieldCheck } from 'lucide-vue-next'
import { BackButton } from '@/components/ui/back-button'
import { Tabs, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { useAgentOnboarding } from '@/enterprise/composables/useAgentOnboarding'
import { useLicenseStore } from '@/enterprise/stores/licenseStore'

const route = useRoute()
const router = useRouter()
const { offered, visibilityOffered, resolving } = useAgentOnboarding()
const licenseStore = useLicenseStore()

// Not before the state is known: on a cold load the tab must not show and then
// vanish once the payload says licensing is kept out of the UI.
const licenseKnown = computed(() => licenseStore.state !== 'unknown')
const licenseTabShown = computed(() => licenseKnown.value && !licenseStore.uiHidden)

const tabs = computed(() => [
  ...(offered.value ? [{ name: 'admin-agents', path: '/admin/agents', label: 'Cluster agents' }] : []),
  { name: 'admin-visibility', path: '/admin/visibility', label: 'Cluster visibility' },
  { name: 'admin-kubectl', path: '/admin/kubectl', label: 'kubectl access' },
  { name: 'admin-users', path: '/admin/users', label: 'Users' },
  { name: 'admin-sign-in', path: '/admin/sign-in', label: 'Sign-in' },
  { name: 'admin-chart-sources', path: '/admin/chart-sources', label: 'Chart sources' },
  { name: 'admin-variables', path: '/admin/variables', label: 'Global variables' },
  ...(licenseTabShown.value ? [{ name: 'admin-license', path: '/admin/license', label: 'License' }] : []),
])

const activeTab = computed(() => String(route.name ?? ''))

function selectTab(name: string | number): void {
  const tab = tabs.value.find(t => t.name === name)
  if (tab && tab.name !== activeTab.value) void router.replace(tab.path)
}

// One decision, when the session first resolves (a cold link). Later a refused
// GetSession poll also reads as "not an admin" (sessionStore); leaving then
// would drop an enrollment token shown once or an open dialog, so the page
// stays. What it shows may be from before; the hub refuses every new request.
const stopEntryCheck = watch(
  [resolving, visibilityOffered],
  () => {
    if (resolving.value) return
    if (!visibilityOffered.value) void router.replace('/')
    queueMicrotask(() => stopEntryCheck())
  },
  { immediate: true },
)

// Only once the session and the server config are known: on a cold load
// `offered` is false until both arrive, and moving early would lose the tab.
watch(
  [resolving, offered, activeTab],
  () => {
    if (activeTab.value === 'admin-agents' && !resolving.value && visibilityOffered.value && !offered.value) {
      void router.replace({ path: '/admin/visibility', query: route.query })
    }
  },
  { immediate: true },
)

// A link to License where licensing is kept out of the UI: once the state is
// known, move to Cluster visibility (the page itself would show the license).
watch(
  [licenseKnown, () => licenseStore.uiHidden, activeTab],
  () => {
    if (activeTab.value === 'admin-license' && licenseKnown.value && licenseStore.uiHidden) {
      void router.replace('/admin/visibility')
    }
  },
  { immediate: true },
)
</script>

<template>
  <div class="flex h-full flex-col overflow-hidden bg-background">
    <div class="flex items-center gap-3 border-b px-4 py-3">
      <BackButton @click="router.back()" />
      <!-- All eight tabs beside the title need about 1290px with the icon: a 1280px window drops it. -->
      <ShieldCheck class="size-5 shrink-0 text-muted-foreground max-[1400px]:hidden" />
      <h1 class="text-base font-semibold whitespace-nowrap">Admins area</h1>
      <Tabs :model-value="activeTab" class="ml-2 min-w-0 overflow-x-auto" @update:model-value="selectTab">
        <TabsList>
          <TabsTrigger v-for="tab in tabs" :key="tab.name" :value="tab.name" :data-testid="`admin-tab-${tab.name}`">
            {{ tab.label }}
          </TabsTrigger>
        </TabsList>
      </Tabs>
    </div>
    <div class="min-h-0 flex-1">
      <!-- The License page waits for the license state: where licensing is kept
           out of the UI it must not render before the move away. -->
      <router-view v-if="activeTab !== 'admin-license' || licenseTabShown" />
    </div>
  </div>
</template>
