/**
 * index.ts — VorPilot Server's frontend extension: what its hub
 * adds to the open core (extensions/types.ts). The license and
 * the deployment it states, the signed-in user and seats, the
 * Admins area (agents, visibility, users,
 * global variables, kubectl access, license), kubectl access in Settings and
 * the vorpf helper of server port-forward.
 *
 * Laid into the core as src/enterprise/index.ts, where the core's loader
 * (extensions/load.ts) finds it and main.ts installs it on the gRPC-Web
 * transport; Desktop never runs it.
 *
 * Evaluated before Pinia exists: nothing here may create a store at module
 * level — only inside the functions and components it hands over.
 */
import type { FrontendExtension } from '@/extensions/types'
import { forgetUser } from '@/enterprise/lib/forgetUser'
import SeatBlockedOverlay from '@/enterprise/features/licensing/SeatBlockedOverlay.vue'
import SeatManagementOverlay from '@/enterprise/features/licensing/SeatManagementOverlay.vue'
import KubectlAccessSection from '@/enterprise/features/kubectl/KubectlAccessSection.vue'
import VorpfDialogPanel from '@/enterprise/features/portforward/VorpfDialogPanel.vue'
import VorpfSessionsPanel from '@/enterprise/features/portforward/VorpfSessionsPanel.vue'
import VorpfHeaderDownload from '@/enterprise/features/portforward/VorpfHeaderDownload.vue'
import { forgetAllHandoffs, forgetHandoff, rememberHandoff } from '@/enterprise/features/portforward/vorpfHandoff'
import LicenseActivateDialogHost from './LicenseActivateDialogHost.vue'
import StagingBanner from './components/StagingBanner.vue'
import TopLine from './components/TopLine.vue'
import AdminsAreaMenuItem from './AdminsAreaMenuItem.vue'
import ConnectClusterAction from './ConnectClusterAction.vue'
import { seEdition } from './edition'
import { seIdentity } from './identity'
import { seRoutes } from './routes'
import { seAppSetup } from './appSetup'
import { seAdapterParts, seInterceptors } from './adapterParts'
import { agentClusterWords } from './features/agents/agentClusterWords'

const extension: FrontendExtension = {
  edition: seEdition,
  identity: seIdentity,
  routes: seRoutes,
  userMenu: [AdminsAreaMenuItem],
  clusterSwitcherActions: [ConnectClusterAction],
  settingsSections: [KubectlAccessSection],
  appOverlays: [SeatBlockedOverlay, SeatManagementOverlay, LicenseActivateDialogHost],
  layoutBanners: [StagingBanner, TopLine],
  appSetup: seAppSetup,
  // The vorpf handoffs (session tokens in memory) go too, although sign-out
  // leaves the page anyway.
  beforeSignOut: () => {
    forgetUser()
    forgetAllHandoffs()
  },
  adapterParts: seAdapterParts,
  transportInterceptors: seInterceptors,
  // Remote port-forward through vorpf: the handoff and everything
  // shown about the helper.
  portForward: {
    remoteCreated: rememberHandoff,
    sessionSettled: forgetHandoff,
    dispose: forgetAllHandoffs,
    dialogPanel: VorpfDialogPanel,
    sessionsPanel: VorpfSessionsPanel,
    headerAction: VorpfHeaderDownload,
  },
  // Agent-connected clusters: the words the core's views show for
  // them and the key shape that may join the live list late.
  remoteClusters: agentClusterWords,
  // The hub's variables, linked from the core's hints to an administrator.
  hubSettingsLink: { to: '/admin/variables', label: 'Admins area → Global variables' },
}

export default extension
