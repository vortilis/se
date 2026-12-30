/**
 * grpcWeb-cluster-affinity-coverage.test.ts — the cluster affinity guard
 * (clusterAffinityCoverage.ts) over the open core's generated services and
 * VorPilot Server's: every RPC whose request names a cluster
 * gets x-cluster-id from the interceptor (grpcWeb-affinity.ts) or is exempt
 * here with a reason. Routes are in the hub chart's envoy-configmap.yaml.
 */
import { describeClusterAffinityCoverage, servicesOf } from './clusterAffinityCoverage'

/**
 * The port-forward routes exist only when the chart enables PF
 * (vorp.portForwardEnabled). With PF off these calls fall to the ring-hash
 * route without a key and reach any replica, which is harmless: there is no
 * PF session to keep on one replica.
 */
const PF_ROUTE = 'port-forward route (scout-pf) when PF is enabled; with PF off, no PF session to pin'

/** The core's RPCs that name a cluster in a shape the interceptor does not read, and why that is right. */
const CORE_EXEMPT: Record<string, string> = {
  'scout.v1.ClusterService/ProbeCluster': 'routed to the catalog replica',
  'scout.v1.ClusterService/ForceRevalidate': 'routed to the catalog replica (and called only on Desktop)',
  'scout.v1.ActionService/UploadFileChunk':
    'not called by the frontend: uploads go through exec (grpcWeb-files.ts). Wiring it would need a ' +
    'per-upload key like exec sessions: only the first chunk carries chunk.metadata.clusterId',
  'scout.v1.SessionService/CreatePortForward': PF_ROUTE,
  'scout.v1.SessionService/CanPortForward': PF_ROUTE,
  'scout.v1.SessionService/ListExposedPorts': PF_ROUTE,
  'scout.v1.SessionService/ResolveServiceEndpoints': PF_ROUTE,
  'scout.v1.SessionService/ListPortForwardSessions': PF_ROUTE,
  'scout.v1.SessionService/CreateExecSession': 'exec: routed by the session rules (grpcWeb-affinity.ts EXEC_CREATE)',
}

/** None today: every Server RPC that names a cluster names it where the interceptor reads. */
const SE_EXEMPT: Record<string, string> = {}

const coreModules = import.meta.glob('../../../../gen/scout/v1/*_pb.ts', { eager: true }) as Record<
  string,
  Record<string, unknown>
>
const seModules = import.meta.glob('../../../gen/scout/v1/*_pb.ts', { eager: true }) as Record<
  string,
  Record<string, unknown>
>

describeClusterAffinityCoverage('the open core', servicesOf(coreModules), CORE_EXEMPT, [
  'scout.v1.ApiService/ListResources',
  'scout.v1.ApiService/GetResource',
  'scout.v1.WatchService/WatchResources',
  'scout.v1.ObservabilityService/WatchPodLogs',
])

describeClusterAffinityCoverage('VorPilot Server', servicesOf(seModules), SE_EXEMPT, [
  'scout.v1.AgentEnrollmentAdminService/GetAgentRegistration',
  'scout.v1.ClusterVisibilityService/SetClusterVisibility',
])
