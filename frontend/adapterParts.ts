/**
 * adapterParts.ts — what a VorPilot Server hub adds to the gRPC-Web
 * adapter: the caller's session, the license and seats,
 * admin agent onboarding, the
 * cluster visibility policy, the Admins area settings and chart sources, kubectl access through
 * the hub and remote port-forward's Create — and the seat guard in
 * front of every call, and the replica affinity behind it.
 */
import { createClient, type Client, type Interceptor, type Transport } from '@connectrpc/connect'
import { AgentEnrollmentAdminService } from '@/enterprise/gen/scout/v1/agent_enrollment_pb.js'
import { ClusterService } from '@/gen/scout/v1/cluster_pb.js'
import { ClusterVisibilityService } from '@/enterprise/gen/scout/v1/cluster_visibility_pb.js'
import { HubAdminService } from '@/enterprise/gen/scout/v1/hub_admin_pb.js'
import { HubHelmSourcesService } from '@/enterprise/gen/scout/v1/hub_helm_sources_pb.js'
import { HubSessionService } from '@/enterprise/gen/scout/v1/hub_session_pb.js'
import { KubeAccessService } from '@/enterprise/gen/scout/v1/kube_access_pb.js'
import { SessionService } from '@/gen/scout/v1/session_pb.js'
import type { DescService } from '@bufbuild/protobuf'
import type { ScoutClientAdapter } from '@/services/adapters/types'
import type { ConnectionRecoverDetail } from '@/composables/useNetworkState'
import { createGrpcWebLicensing } from '@/enterprise/services/adapters/grpcWeb-licensing'
import { createGrpcWebAgentAdmin } from '@/enterprise/services/adapters/grpcWeb-agents'
import { createGrpcWebVisibility } from '@/enterprise/services/adapters/grpcWeb-visibility'
import { createGrpcWebAdmin } from '@/enterprise/services/adapters/grpcWeb-admin'
import { createGrpcWebHelmSources } from '@/enterprise/services/adapters/grpcWeb-helm-sources'
import '@/enterprise/services/adapters/types-helm-sources'
import { createGrpcWebKubeAccess } from '@/enterprise/services/adapters/grpcWeb-kube-access'
import { createGrpcWebRemotePortForward } from '@/enterprise/services/adapters/grpcWeb-remote-portforward'
import { getSession } from '@/enterprise/services/adapters/grpcWeb-session'
import '@/enterprise/services/adapters/types-session'
import { createSeatGuardInterceptor } from '@/enterprise/services/adapters/grpcWeb-guards'
import { createClusterAffinityInterceptor } from '@/enterprise/services/adapters/grpcWeb-affinity'
import { useSeatStore } from '@/enterprise/stores/seatStore'

/** A client created on first use, then reused. */
function lazyClient<S extends DescService>(service: S, transport: Transport): () => Client<S> {
  let client: Client<S> | null = null
  return () => (client ??= createClient(service, transport))
}

export function seAdapterParts(transport: Transport, baseUrl: string): Partial<ScoutClientAdapter> {
  const clusterClient = lazyClient(ClusterService, transport)
  const sessionClient = lazyClient(HubSessionService, transport)
  return {
    getSession: () => getSession(sessionClient()),
    ...createGrpcWebLicensing(transport),
    ...createGrpcWebRemotePortForward(lazyClient(SessionService, transport), baseUrl),
    agents: createGrpcWebAgentAdmin(lazyClient(AgentEnrollmentAdminService, transport), clusterClient),
    visibility: createGrpcWebVisibility(lazyClient(ClusterVisibilityService, transport)),
    admin: createGrpcWebAdmin(lazyClient(HubAdminService, transport)),
    helmSources: createGrpcWebHelmSources(lazyClient(HubHelmSourcesService, transport)),
    kubeAccess: createGrpcWebKubeAccess(lazyClient(KubeAccessService, transport)),
  }
}

/**
 * Seat guard (grpcWeb-guards.ts), then replica affinity (grpcWeb-affinity.ts)
 * closest to the transport, so the header is set on what is actually sent.
 * Called when the adapter is created — after Pinia — and the closures read the
 * store lazily; the affinity interceptor's exec sessions live with this
 * adapter. No guard on the license: a hub without one works too.
 */
export function seInterceptors(): Interceptor[] {
  const seatStore = useSeatStore()
  return [
    createSeatGuardInterceptor((reason, message) => seatStore.handleSeatBlocked(reason, message), undefined, () => {
      seatStore.clearSeatBlock()
      reopenStreams()
    }),
    createClusterAffinityInterceptor(),
  ]
}

/**
 * The hub lets this person in again. Every stream was refused meanwhile, and the catalog's
 * retries are up to 30 seconds apart by now, so reopen them. The reason is 'identity': what the
 * hub lets the person see has changed, from nothing. After the current answer has been read, as
 * the guard calls this in the middle of it.
 */
function reopenStreams(): void {
  setTimeout(() => {
    window.dispatchEvent(
      new CustomEvent<ConnectionRecoverDetail>('vorp:connection-recover', { detail: { reason: 'identity' } }),
    )
  }, 0)
}
