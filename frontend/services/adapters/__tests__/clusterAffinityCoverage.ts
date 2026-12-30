/**
 * clusterAffinityCoverage.ts — the guard behind the cluster affinity coverage
 * tests: every RPC
 * whose request names a cluster gets x-cluster-id from the cluster affinity
 * interceptor (grpcWeb-affinity.ts), or is exempt with a reason. It walks
 * generated service descriptors, so a new RPC or a new nested request shape
 * fails instead of silently reaching a random Scout replica (Envoy
 * ring-hashes on the header). It runs over the core's generated services and
 * VorPilot Server's: both go through the same interceptor chain.
 *
 * Convention it relies on: a request names its cluster in a field called
 * cluster_id or cluster_name. A cluster under another name (cluster, context,
 * a repeated list of ids) is invisible here — keep to the convention in the
 * proto, or extend CLUSTER_FIELDS. Only unary and server-streaming RPCs count
 * as covered: the interceptor passes client and bidi streams through.
 */
import { describe, expect, test } from 'vitest'
import { create, type DescMessage, type DescMethod, type DescService } from '@bufbuild/protobuf'
import { CLUSTER_ID_PATHS, clusterIdOf } from '../grpcWeb-affinity'

/** Proto field names that name a cluster. */
const CLUSTER_FIELDS = new Set(['cluster_id', 'cluster_name'])

/** The services exported by generated *_pb.ts modules (import.meta.glob, eager). */
export function servicesOf(modules: Record<string, Record<string, unknown>>): DescService[] {
  return Object.values(modules)
    .flatMap((mod) => Object.values(mod))
    .filter((v): v is DescService => (v as DescService | null)?.kind === 'service')
}

/**
 * Every path to a cluster field in a message, by localName. A list or map
 * hop is marked "[]" and a oneof member "?": neither is a shape the
 * interceptor reads, so such a path can only be exempt.
 */
function clusterPaths(msg: DescMessage, prefix: string[] = [], seen = new Set<string>()): string[][] {
  if (seen.has(msg.typeName)) return []
  const inner = new Set(seen).add(msg.typeName)
  const paths: string[][] = []
  for (const field of msg.fields) {
    const step = field.oneof ? `${field.oneof.localName}?${field.localName}` : field.localName
    const path = [...prefix, step]
    if (CLUSTER_FIELDS.has(field.name)) paths.push(path)
    if (field.fieldKind === 'message') {
      paths.push(...clusterPaths(field.message, path, inner))
    } else if ((field.fieldKind === 'list' && field.listKind === 'message') ||
               (field.fieldKind === 'map' && field.mapKind === 'message')) {
      paths.push(...clusterPaths(field.message, [...prefix, `${step}[]`], inner))
    }
  }
  return paths
}

/** { selector: { clusterId: value } } for ['selector', 'clusterId']. */
function initFor(path: readonly string[], value: string): Record<string, unknown> {
  return path.reduceRight<unknown>((inner, key) => ({ [key]: inner }), value) as Record<string, unknown>
}

const methodName = (m: DescMethod) => `${m.parent.typeName}/${m.name}`
const readByInterceptor = (m: DescMethod) => m.methodKind === 'unary' || m.methodKind === 'server_streaming'

/**
 * Registers the coverage tests for services. exempt maps "pkg.Service/Method"
 * to why the interceptor need not read its cluster; mustCover are RPCs the
 * interceptor must cover — proof the services were found and walked.
 */
export function describeClusterAffinityCoverage(
  label: string,
  services: DescService[],
  exempt: Record<string, string>,
  mustCover: string[],
): void {
  const known = new Set(CLUSTER_ID_PATHS.map((p) => p.join('.')))
  const clusterMethods = services
    .flatMap((s) => s.methods)
    .map((method) => ({ method, paths: clusterPaths(method.input) }))
    .filter(({ paths }) => paths.length > 0)
  const covered = clusterMethods.filter(({ method, paths }) =>
    readByInterceptor(method) && paths.some((p) => known.has(p.join('.'))))
  const uncovered = clusterMethods.filter((m) => !covered.includes(m))

  describe(`cluster affinity coverage: ${label}`, () => {
    test('the generated services were found', () => {
      expect(mustCover.length).toBeGreaterThan(0)
      expect(covered.map(({ method }) => methodName(method))).toEqual(expect.arrayContaining(mustCover))
    })

    test('every RPC that names a cluster is covered by the interceptor or exempt with a reason', () => {
      const unexplained = uncovered
        .filter(({ method }) => !exempt[methodName(method)])
        .map(({ method, paths }) => `${methodName(method)}: ${paths.map((p) => p.join('.')).join(', ')}`)
      expect(unexplained).toEqual([])
    })

    test('no exemption is stale', () => {
      const uncoveredNames = new Set(uncovered.map(({ method }) => methodName(method)))
      expect(Object.keys(exempt).filter((name) => !uncoveredNames.has(name))).toEqual([])
    })

    test.each(covered.map(({ method, paths }) => [methodName(method), method, paths] as const))(
      '%s: the interceptor reads the cluster from a real message',
      (_name, method, paths) => {
        const path = paths.find((p) => known.has(p.join('.')))!
        const message = create(method.input, initFor(path, 'cluster-1') as never)
        expect(clusterIdOf(message)).toBe('cluster-1')
      },
    )
  })
}
