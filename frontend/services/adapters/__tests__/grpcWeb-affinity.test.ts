/**
 * grpcWeb-affinity.test.ts — the hub's replica affinity (grpcWeb-affinity.ts).
 *
 * - On the real Connect-ES gRPC-Web transport (only fetch replaced): the core
 *   adapter's calls reach fetch with x-cluster-id when this interceptor is
 *   installed — a server-streaming request (its message read and passed on
 *   unchanged), the nested request shapes, a non-ASCII context name.
 * - Exec sessions, on the interceptor alone: Create names the cluster, the
 *   session's Send / Watch / Close carry the same key, Close forgets it (also
 *   when it fails), an unknown session is refused before anything is sent, a
 *   Create that opened nothing (or answered ERROR) is not remembered, and a
 *   header the caller set is kept without losing the session.
 * - Exec sessions end to end, on the real transport with decoded answers: the
 *   terminal's Create → Send → Watch → Close and the file browser's sessions
 *   all carry the cluster's key; a Watch of an unknown session becomes a
 *   STREAM_INTERRUPTED event without reaching the network.
 */
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest'
import { Code, ConnectError } from '@connectrpc/connect'
import { createAsyncIterable, encodeEnvelope } from '@connectrpc/connect/protocol'
import { create, fromBinary, toBinary } from '@bufbuild/protobuf'
import { WatchResourcesRequestSchema } from '@/gen/scout/v1/watch_pb.js'
import { PodLogsRequestSchema } from '@/gen/scout/v1/observability_pb.js'
import {
  CloseExecSessionResponseSchema,
  ExecOutputSchema,
  ExecSessionResponseSchema,
  SendInputResponseSchema,
} from '@/gen/scout/v1/session_pb.js'
import type { ExecOutput } from '@/services/adapters/types-sessions'
import { GrpcWebAdapter } from '@/services/adapters/grpcWeb'
import {
  CLUSTER_AFFINITY_HEADER,
  EXEC_CREATE,
  clusterAffinityKey,
  createClusterAffinityInterceptor,
} from '../grpcWeb-affinity'

describe('on the gRPC-Web transport', () => {
  interface SentRequest { path: string; header: Headers; body: Uint8Array }
  let sent: SentRequest[]

  beforeEach(() => {
    sent = []
    vi.spyOn(console, 'error').mockImplementation(() => {})
    vi.stubGlobal('fetch', vi.fn(async (url: string, init: RequestInit) => {
      sent.push({ path: new URL(url).pathname, header: new Headers(init.headers), body: init.body as Uint8Array })
      throw new TypeError('offline in test')
    }))
  })

  afterEach(() => {
    vi.unstubAllGlobals()
    vi.restoreAllMocks()
  })

  const adapter = () => new GrpcWebAdapter('http://scout.test', { interceptors: [createClusterAffinityInterceptor()] })
  /** The request message of a gRPC-Web body: a 5-byte envelope prefix, then the message. */
  const message = (body: Uint8Array) => body.subarray(5)

  test('WatchResources carries x-cluster-id and its request message unchanged', async () => {
    const stop = adapter().watchResources({ clusterId: 'agent-1', namespace: 'default', resourceType: 'pods' }, () => {})
    await vi.waitFor(() => expect(sent).toHaveLength(1))
    stop()

    expect(sent[0].path).toBe('/scout.v1.WatchService/WatchResources')
    expect(sent[0].header.get('x-cluster-id')).toBe('agent-1')
    const req = fromBinary(WatchResourcesRequestSchema, message(sent[0].body))
    expect(req.clusterId).toBe('agent-1')
    expect(req.namespace).toBe('default')
    expect(req.resourceType).toBe('pods')
  })

  test('pod logs stream carries x-cluster-id', async () => {
    const stop = adapter().watchPodLogs({ clusterId: 'direct-1', namespace: 'kube-system', podName: 'coredns-0' }, () => {})
    await vi.waitFor(() => expect(sent).toHaveLength(1))
    stop()

    expect(sent[0].path).toBe('/scout.v1.ObservabilityService/WatchPodLogs')
    expect(sent[0].header.get('x-cluster-id')).toBe('direct-1')
    expect(fromBinary(PodLogsRequestSchema, message(sent[0].body)).podName).toBe('coredns-0')
  })

  test('a context name outside Latin-1 still reaches fetch, with an encoded key and the raw id in the body', async () => {
    const stop = adapter().watchResources({ clusterId: '集群', namespace: 'default', resourceType: 'pods' }, () => {})
    await vi.waitFor(() => expect(sent).toHaveLength(1))
    stop()

    expect(sent[0].header.get('x-cluster-id')).toBe('%E9%9B%86%E7%BE%A4')
    expect(fromBinary(WatchResourcesRequestSchema, message(sent[0].body)).clusterId).toBe('集群')
  })

  test.each([
    ['ListResources', (a: GrpcWebAdapter) => a.listResources({ clusterId: 'agent-1', namespace: '', resourceType: 'pods' })],
    ['GetResource', (a: GrpcWebAdapter) => a.getResource({ clusterId: 'agent-1', namespace: 'default', resourceType: 'pods', name: 'web' })],
    ['GetManifest', (a: GrpcWebAdapter) => a.getManifest({ clusterId: 'agent-1', namespace: 'default', resourceType: 'pods', name: 'web' })],
  ])('%s (nested cluster) carries x-cluster-id', async (method, call) => {
    await expect(call(adapter())).rejects.toThrow()

    expect(sent).toHaveLength(1)
    expect(sent[0].path).toMatch(new RegExp(`/${method}$`))
    expect(sent[0].header.get('x-cluster-id')).toBe('agent-1')
  })

  test('Create of an exec session carries its cluster', async () => {
    await expect(adapter().createExecSession({ clusterId: 'spoke', namespace: 'test', podName: 'shell', command: ['/bin/sh'] }))
      .rejects.toThrow()
    expect(sent[0].path).toBe(`/${EXEC_CREATE}`)
    expect(sent[0].header.get('x-cluster-id')).toBe('spoke')
  })
})

describe('exec sessions', () => {
  const SESSION = 'scout.v1.SessionService'

  /** The interceptor over a fake next: Create answers READY with the next id from `ids`. */
  function harness(ids: string[] = ['one', 'two']) {
    const sent: { method: string; key: string | null }[] = []
    let closeFails = false
    const next = vi.fn(async (req: { url: string; header: Headers }) => {
      const method = new URL(req.url).pathname.slice(1)
      sent.push({ method, key: req.header.get(CLUSTER_AFFINITY_HEADER) })
      if (method === `${SESSION}/CloseExecSession` && closeFails) throw new ConnectError('transport unavailable', Code.Unavailable)
      const message = method === EXEC_CREATE ? { sessionId: ids.shift() ?? '', status: 'READY' } : { success: true }
      return { stream: false, message, header: new Headers(), trailer: new Headers() }
    })
    const call = createClusterAffinityInterceptor()(next as never)
    const unary = (name: string, message: object, header = new Headers()) =>
      call({ url: `http://scout.test/${SESSION}/${name}`, stream: false, message, header, method: { methodKind: 'unary' } } as never)
    const watch = (sessionId: string) =>
      call({
        url: `http://scout.test/${SESSION}/WatchExecOutput`, stream: true, header: new Headers(),
        message: createAsyncIterable([{ sessionId }]), method: { methodKind: 'server_streaming' },
      } as never)
    return { sent, next, unary, watch, failClose: () => { closeFails = true } }
  }

  test('Create, Watch, Send and Close reuse one cluster key per session', async () => {
    const h = harness()
    await h.unary('CreateExecSession', { clusterName: 'spoke' })
    await h.unary('CreateExecSession', { clusterName: 'direct-cluster' })
    await h.watch('one')
    await h.watch('two')
    await h.unary('SendExecInput', { sessionId: 'one' })
    await h.unary('SendExecInput', { sessionId: 'two' })
    await h.unary('CloseExecSession', { sessionId: 'one' })
    await h.unary('CloseExecSession', { sessionId: 'two' })

    expect(h.sent.map(({ method, key }) => `${method.split('/')[1]} ${key}`)).toEqual([
      'CreateExecSession spoke', 'CreateExecSession direct-cluster',
      'WatchExecOutput spoke', 'WatchExecOutput direct-cluster',
      'SendExecInput spoke', 'SendExecInput direct-cluster',
      'CloseExecSession spoke', 'CloseExecSession direct-cluster',
    ])
  })

  test('a session it never saw created is refused before anything is sent', async () => {
    const h = harness()
    for (const name of ['SendExecInput', 'CloseExecSession']) {
      await expect(h.unary(name, { sessionId: 'unknown' })).rejects.toMatchObject({ code: Code.FailedPrecondition })
    }
    await expect(h.watch('unknown')).rejects.toMatchObject({ code: Code.FailedPrecondition })
    expect(h.next).not.toHaveBeenCalled()
  })

  test('Close forgets the session, also when it fails', async () => {
    const h = harness(['ok', 'broken'])
    await h.unary('CreateExecSession', { clusterName: 'spoke' })
    await h.unary('CreateExecSession', { clusterName: 'spoke' })
    await h.unary('CloseExecSession', { sessionId: 'ok' })
    h.failClose()
    await expect(h.unary('CloseExecSession', { sessionId: 'broken' })).rejects.toThrow('transport unavailable')

    for (const sessionId of ['ok', 'broken']) {
      await expect(h.unary('SendExecInput', { sessionId })).rejects.toMatchObject({ code: Code.FailedPrecondition })
    }
  })

  test('a Create that did not open a session remembers nothing', async () => {
    const h = harness([''])
    await h.unary('CreateExecSession', { clusterName: 'spoke' })
    await expect(h.unary('SendExecInput', { sessionId: '' })).rejects.toMatchObject({ code: Code.FailedPrecondition })
  })

  test('a non-ASCII cluster gets the same encoded key as its other calls', async () => {
    const h = harness()
    await h.unary('CreateExecSession', { clusterName: '集群' })
    await h.unary('SendExecInput', { sessionId: 'one' })
    expect(h.sent.map(({ key }) => key)).toEqual([clusterAffinityKey('集群'), '%E9%9B%86%E7%BE%A4'])
  })

  test('a header the caller set is kept, and the session is still remembered and forgotten', async () => {
    const h = harness()
    await h.unary('CreateExecSession', { clusterName: 'spoke' }, new Headers({ [CLUSTER_AFFINITY_HEADER]: 'pinned' }))
    await h.unary('SendExecInput', { sessionId: 'one' })
    await h.unary('CloseExecSession', { sessionId: 'one' }, new Headers({ [CLUSTER_AFFINITY_HEADER]: 'pinned' }))
    expect(h.sent.map(({ key }) => key)).toEqual(['pinned', 'spoke', 'pinned'])
    await expect(h.unary('SendExecInput', { sessionId: 'one' })).rejects.toMatchObject({ code: Code.FailedPrecondition })
  })

  test('a Create answering ERROR remembers nothing, whatever session id it carries', async () => {
    const sent: (string | null)[] = []
    const next = vi.fn(async (req: { url: string; header: Headers }) => {
      sent.push(req.header.get(CLUSTER_AFFINITY_HEADER))
      return { stream: false, message: { sessionId: 'failed', status: 'ERROR' }, header: new Headers(), trailer: new Headers() }
    })
    const call = createClusterAffinityInterceptor()(next as never)
    const unary = (name: string, message: object) =>
      call({ url: `http://scout.test/${SESSION}/${name}`, stream: false, message, header: new Headers(), method: { methodKind: 'unary' } } as never)
    await unary('CreateExecSession', { clusterName: 'spoke' })
    await expect(unary('SendExecInput', { sessionId: 'failed' })).rejects.toMatchObject({ code: Code.FailedPrecondition })
    expect(sent).toEqual(['spoke'])
  })
})

describe('exec sessions end to end', () => {
  /** A gRPC-Web response body: the message envelope, then an OK trailer. */
  function respond(message: Uint8Array): Response {
    const data = encodeEnvelope(0, message)
    const trailer = encodeEnvelope(0x80, new TextEncoder().encode('grpc-status: 0\r\n'))
    const body = new Uint8Array(data.length + trailer.length)
    body.set(data, 0)
    body.set(trailer, data.length)
    return new Response(body, { status: 200, headers: { 'content-type': 'application/grpc-web+proto' } })
  }

  let sent: { method: string; key: string | null }[]

  beforeEach(() => {
    sent = []
    const ids = ['s1', 's2', 's3', 's4']
    vi.stubGlobal('fetch', vi.fn(async (url: string, init: RequestInit) => {
      const method = new URL(url).pathname.split('/').at(-1)!
      sent.push({ method, key: new Headers(init.headers).get(CLUSTER_AFFINITY_HEADER) })
      switch (method) {
        case 'CreateExecSession':
          return respond(toBinary(ExecSessionResponseSchema, create(ExecSessionResponseSchema, { sessionId: ids.shift()!, status: 'READY' })))
        case 'SendExecInput':
          return respond(toBinary(SendInputResponseSchema, create(SendInputResponseSchema, { success: true })))
        case 'CloseExecSession':
          return respond(toBinary(CloseExecSessionResponseSchema, create(CloseExecSessionResponseSchema, { success: true })))
        case 'WatchExecOutput':
          return respond(toBinary(ExecOutputSchema, create(ExecOutputSchema, { output: { case: 'exit', value: { exitCode: 0 } } } as never)))
        default:
          throw new TypeError('offline in test')
      }
    }))
  })

  afterEach(() => {
    vi.unstubAllGlobals()
    vi.restoreAllMocks()
  })

  const adapter = (baseUrl = 'http://scout.test') =>
    new GrpcWebAdapter(baseUrl, { interceptors: [createClusterAffinityInterceptor()] })

  test('the terminal: Create → Send → Watch → Close carry the cluster; Send after Close is refused locally', async () => {
    const a = adapter('http://scout.test/prefix')
    expect(await a.createExecSession({ clusterId: '集群', namespace: 'n', podName: 'p', command: ['/bin/sh'] }))
      .toMatchObject({ sessionId: 's1', status: 'READY' })
    await a.sendExecInput({ sessionId: 's1', data: Uint8Array.of(65) })
    const events: ExecOutput[] = []
    a.watchExecOutput('s1', (o) => { events.push(o) })
    await vi.waitFor(() => expect(events.length).toBeGreaterThan(0))
    await a.closeExecSession('s1')
    await expect(a.sendExecInput({ sessionId: 's1', data: Uint8Array.of(66) }))
      .rejects.toMatchObject({ code: Code.FailedPrecondition })

    const key = clusterAffinityKey('集群')
    expect(sent.map((s) => `${s.method} ${s.key}`)).toEqual([
      `CreateExecSession ${key}`, `SendExecInput ${key}`, `WatchExecOutput ${key}`, `CloseExecSession ${key}`,
    ])
  })

  test('a Watch of an unknown session becomes a STREAM_INTERRUPTED event and never reaches the network', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {})
    const events: ExecOutput[] = []
    adapter().watchExecOutput('nope', (o) => { events.push(o) })
    await vi.waitFor(() => expect(events).toHaveLength(1))
    expect(events[0].error).toMatchObject({ errorCode: 'STREAM_INTERRUPTED' })
    expect(sent).toEqual([])
  })

  test('the file browser: every call of a listing session carries the cluster', async () => {
    await adapter().listFiles({ clusterId: 'spoke', namespace: 'n', podName: 'p', container: 'c' }, '/').catch(() => {})
    expect(sent.map((s) => s.method)).toEqual(expect.arrayContaining(['CreateExecSession', 'WatchExecOutput', 'CloseExecSession']))
    expect(sent.every((s) => s.key === 'spoke')).toBe(true)
  })
})
