/**
 * grpcWeb-affinity.ts — the hub's replica affinity: an
 * interceptor that sets x-cluster-id on every call about a
 * cluster, so Envoy's ring hash sends all of one cluster's calls to the same
 * Scout replica — one set of informers, one discovery snapshot and one tunnel
 * dial per cluster instead of one per replica. Without the header Envoy picks
 * a random replica. A single-replica deployment (Server CE) needs none of it.
 *
 * Exec sessions live in one replica: Create names its cluster (cluster_name),
 * every later call only the session. The interceptor remembers which cluster
 * each session it saw created belongs to and sends that cluster's key on its
 * Send / Watch / Close, so the session stays on the replica that serves the
 * rest of its cluster; a session it never saw created is refused here rather
 * than sent to a random replica. Close forgets the session, whatever its
 * answer. The interceptor is created with the adapter (seInterceptors), so
 * what it remembers lives and dies with it.
 *
 * Server-streaming: Connect-ES hands the single request message over as a
 * one-shot async iterable, and the gRPC-Web transport itself reads exactly one
 * message from it. The interceptor reads that message first and passes a fresh
 * iterable with it on. Client and bidi streams cannot run over fetch and pass
 * through untouched. A header the caller already set is kept (such a stream
 * is not read at all); exec sessions are remembered and forgotten either way.
 *
 * An entry outlives its session only when no Close passes through here (a
 * guard in front refused it, or the store replaced a finished session without
 * closing it) — the same as when the core kept this map; it lives as long as
 * the adapter, one per page.
 */
import { Code, ConnectError, type Interceptor } from '@connectrpc/connect'
import { createAsyncIterable } from '@connectrpc/connect/protocol'
import { methodNameOf } from '@/services/adapters/grpcWeb-interceptors'

/**
 * Header name used by Envoy ring-hash routing to pin requests for the same
 * cluster to the same Scout replica. Must match the hub chart's Envoy route
 * config hash_policy.header.header_name.
 */
export const CLUSTER_AFFINITY_HEADER = 'x-cluster-id'

const VISIBLE_ASCII = /^[\x21-\x7e]+$/

/**
 * The x-cluster-id value for a cluster. A direct cluster's id is its
 * kubeconfig context name, any string, while Headers.set throws on characters
 * above U+00FF — that would fail every call of the cluster, not just lose the
 * routing hint. Visible ASCII ids (remote clusters' keys, typical context
 * names) stay as they are, so no cluster moves to another replica; any other
 * id is sent as its percent-encoded UTF-8 bytes. Only Envoy hashes the value,
 * nothing decodes it. Exec sessions use the same key, so they stay on the
 * replica of the cluster's other calls.
 */
export function clusterAffinityKey(clusterId: string): string {
  if (VISIBLE_ASCII.test(clusterId)) return clusterId
  let key = ''
  for (const byte of new TextEncoder().encode(clusterId)) {
    key += `%${byte.toString(16).toUpperCase().padStart(2, '0')}`
  }
  return key
}

/**
 * Where a request message carries its cluster: an explicit list of shapes,
 * not a recursive search, so a field that merely names another cluster can
 * never become the routing key. A request shape outside this list fails the
 * descriptor guard test (grpcWeb-cluster-affinity-coverage.test.ts) until it
 * is added here or exempted there with a reason. Exec sessions are routed by
 * their own rules (EXEC_* below), not by this list.
 */
export const CLUSTER_ID_PATHS: readonly (readonly string[])[] = [
  ['clusterId'],
  ['selector', 'clusterId'], // ListResources
  ['resource', 'clusterId'], // GetResource, GetManifest, PatchResource
]

/** The cluster a request message is about, or undefined when it names none. */
export function clusterIdOf(message: unknown): string | undefined {
  for (const path of CLUSTER_ID_PATHS) {
    let value: unknown = message
    for (const key of path) {
      value = value !== null && typeof value === 'object'
        ? (value as Record<string, unknown>)[key]
        : undefined
    }
    if (typeof value === 'string' && value.length > 0) return value
  }
  return undefined
}

/** Creates the session: its cluster is `clusterName`. */
export const EXEC_CREATE = 'scout.v1.SessionService/CreateExecSession'
/** The calls of a created session: only its `sessionId`. */
export const EXEC_SESSION_CALLS: ReadonlySet<string> = new Set([
  'scout.v1.SessionService/SendExecInput',
  'scout.v1.SessionService/WatchExecOutput',
  'scout.v1.SessionService/CloseExecSession',
])
const EXEC_CLOSE = 'scout.v1.SessionService/CloseExecSession'

function stringField(message: unknown, key: string): string {
  const value = message !== null && typeof message === 'object'
    ? (message as Record<string, unknown>)[key]
    : undefined
  return typeof value === 'string' ? value : ''
}

/** Sets x-cluster-id on cluster calls and keeps exec sessions on their cluster's replica. */
export function createClusterAffinityInterceptor(): Interceptor {
  // sessionId → cluster id, from the Create calls this interceptor saw succeed.
  const execClusters = new Map<string, string>()

  /** The header value for one request message; throws for an exec session it does not know. */
  function keyFor(method: string, message: unknown): string | undefined {
    if (method === EXEC_CREATE) {
      const cluster = stringField(message, 'clusterName')
      return cluster ? clusterAffinityKey(cluster) : undefined
    }
    if (EXEC_SESSION_CALLS.has(method)) {
      const cluster = execClusters.get(stringField(message, 'sessionId'))
      if (!cluster) {
        throw new ConnectError('exec session routing key is unavailable', Code.FailedPrecondition)
      }
      return clusterAffinityKey(cluster)
    }
    const cluster = clusterIdOf(message)
    return cluster ? clusterAffinityKey(cluster) : undefined
  }

  return (next) => async (req) => {
    const method = methodNameOf(req.url)
    const preset = req.header.has(CLUSTER_AFFINITY_HEADER)

    if (!req.stream) {
      // A preset header is kept, but exec sessions are still remembered and
      // forgotten: otherwise a session created that way could not be used.
      if (!preset) {
        const key = keyFor(method, req.message)
        if (key) req.header.set(CLUSTER_AFFINITY_HEADER, key)
      }
      if (method === EXEC_CREATE) {
        const res = await next(req)
        const sessionId = stringField(res.message, 'sessionId')
        const cluster = stringField(req.message, 'clusterName')
        if (!res.stream && stringField(res.message, 'status') === 'READY' && sessionId && cluster) {
          execClusters.set(sessionId, cluster)
        }
        return res
      }
      if (method === EXEC_CLOSE) {
        try {
          return await next(req)
        } finally {
          execClusters.delete(stringField(req.message, 'sessionId'))
        }
      }
      return next(req)
    }

    if (preset || req.method.methodKind !== 'server_streaming') return next(req)

    const first = await req.message[Symbol.asyncIterator]().next()
    if (first.done) return next({ ...req, message: createAsyncIterable([]) })
    const key = keyFor(method, first.value)
    if (key) req.header.set(CLUSTER_AFFINITY_HEADER, key)
    return next({ ...req, message: createAsyncIterable([first.value]) })
  }
}
