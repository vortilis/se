/**
 * grpcWeb-affinity-interceptor.test.ts — unit tests of the cluster affinity
 * interceptor's general path, its key and its cluster lookup. Exec sessions and the real
 * transport are in grpcWeb-affinity.test.ts.
 */
import { describe, test, expect, vi } from 'vitest'
import { clusterAffinityKey, clusterIdOf, createClusterAffinityInterceptor } from '../grpcWeb-affinity'

// A "next" that succeeds
function mockNextSuccess(response: unknown = { stream: false, message: {} }) {
  return vi.fn().mockResolvedValue(response)
}

// A fake unary request with optional clusterId in message
function fakeUnaryReq(clusterId?: string) {
  return {
    url: 'http://localhost/scout.v1.ApiService/GetResource',
    stream: false,
    method: { methodKind: 'unary' },
    header: new Headers(),
    message: clusterId !== undefined ? { clusterId } : {},
  } as never as { url: string; stream: false; header: Headers; message: unknown }
}

// A stream request whose one-shot message iterable counts how many messages
// were taken from it, like Connect-ES's createAsyncIterable([input])
function fakeStreamReq(messages: unknown[], methodKind = 'server_streaming') {
  const taken = { count: 0 }
  const req = {
    url: 'http://localhost/scout.v1.WatchService/WatchResources',
    stream: true,
    method: { methodKind },
    header: new Headers(),
    message: (async function* () {
      for (const m of messages) {
        taken.count++
        yield m
      }
    })(),
  }
  return { req, taken }
}

// The messages the next interceptor (the transport) reads from the request
async function messagesPassedOn(next: ReturnType<typeof vi.fn>): Promise<unknown[]> {
  const passed = next.mock.calls[0][0]
  const out: unknown[] = []
  for await (const m of passed.message) out.push(m)
  return out
}

const run = (next: ReturnType<typeof vi.fn>, req: unknown) =>
  createClusterAffinityInterceptor()(next as never)(req as never)

describe('createClusterAffinityInterceptor', () => {
  test('sets x-cluster-id header when unary message has clusterId', async () => {
    const next = mockNextSuccess()
    const req = fakeUnaryReq('prod-cluster-1')
    await run(next, req)

    expect(req.header.get('x-cluster-id')).toBe('prod-cluster-1')
    expect(next).toHaveBeenCalled()
  })

  test.each([
    ['absent', undefined],
    ['an empty string', ''],
  ])('does NOT set header when clusterId is %s', async (_name, clusterId) => {
    const next = mockNextSuccess()
    const req = fakeUnaryReq(clusterId)
    await run(next, req)

    expect(req.header.has('x-cluster-id')).toBe(false)
    expect(next).toHaveBeenCalled()
  })

  test('does NOT set header when clusterId is non-string (number)', async () => {
    const next = mockNextSuccess()
    const req = { ...fakeUnaryReq(), message: { clusterId: 42 } }
    await run(next, req)

    expect(req.header.has('x-cluster-id')).toBe(false)
    expect(next).toHaveBeenCalled()
  })

  test.each([
    ['ListResources', { selector: { clusterId: 'agent-1', resourceType: 'pods' } }],
    ['GetResource / GetManifest / PatchResource', { resource: { clusterId: 'agent-1', name: 'web' } }],
  ])('sets x-cluster-id from the nested form of %s', async (_name, message) => {
    const req = { ...fakeUnaryReq(), message }
    await run(mockNextSuccess(), req)

    expect(req.header.get('x-cluster-id')).toBe('agent-1')
  })

  test('server-streaming: sets x-cluster-id and passes the one request message on unchanged', async () => {
    const message = { clusterId: 'prod-cluster-1', resourceType: 'pods' }
    const { req, taken } = fakeStreamReq([message])
    const next = mockNextSuccess({ stream: true, message: (async function* () {})() })

    await run(next, req)

    expect(req.header.get('x-cluster-id')).toBe('prod-cluster-1')
    expect(next.mock.calls[0][0].header.get('x-cluster-id')).toBe('prod-cluster-1')
    expect(taken.count).toBe(1)
    expect(await messagesPassedOn(next)).toEqual([message])
  })

  test('server-streaming without a cluster passes the message on without a header', async () => {
    const message = {} // WatchClusters: Empty
    const { req } = fakeStreamReq([message])
    const next = mockNextSuccess()

    await run(next, req)

    expect(req.header.has('x-cluster-id')).toBe(false)
    expect(await messagesPassedOn(next)).toEqual([message])
  })

  test('an empty server-streaming request stays empty, so the transport reports it as before', async () => {
    const { req } = fakeStreamReq([])
    const next = mockNextSuccess()

    await run(next, req)

    expect(req.header.has('x-cluster-id')).toBe(false)
    expect(await messagesPassedOn(next)).toEqual([])
  })

  test('keeps a header the caller set and does not read that stream', async () => {
    const { req, taken } = fakeStreamReq([{ clusterId: 'other-cluster' }])
    req.header.set('x-cluster-id', 'pinned-cluster')
    const next = mockNextSuccess()

    await run(next, req)

    expect(req.header.get('x-cluster-id')).toBe('pinned-cluster')
    expect(taken.count).toBe(0)
    expect(next.mock.calls[0][0]).toBe(req)
  })

  test('keeps a header the caller set on a unary request', async () => {
    const req = fakeUnaryReq('other-cluster')
    req.header.set('x-cluster-id', 'pinned-cluster')
    await run(mockNextSuccess(), req)

    expect(req.header.get('x-cluster-id')).toBe('pinned-cluster')
  })

  test('a context name outside Latin-1 reaches next with an encoded key instead of failing the call', async () => {
    const unary = { ...fakeUnaryReq(), message: { selector: { clusterId: '集群' } } }
    const nextUnary = mockNextSuccess()
    await run(nextUnary, unary)
    expect(nextUnary).toHaveBeenCalledOnce()
    expect(unary.header.get('x-cluster-id')).toBe('%E9%9B%86%E7%BE%A4')

    const { req: stream } = fakeStreamReq([{ clusterId: '集群' }])
    const nextStream = mockNextSuccess()
    await run(nextStream, stream)
    expect(nextStream).toHaveBeenCalledOnce()
    expect(stream.header.get('x-cluster-id')).toBe('%E9%9B%86%E7%BE%A4')
  })

  test.each(['client_streaming', 'bidi_streaming'])('leaves %s requests untouched', async (methodKind) => {
    const { req, taken } = fakeStreamReq([{ clusterId: 'prod-cluster-1' }], methodKind)
    const next = mockNextSuccess()

    await run(next, req)

    expect(req.header.has('x-cluster-id')).toBe(false)
    expect(taken.count).toBe(0)
    expect(next.mock.calls[0][0]).toBe(req)
  })
})

describe('clusterAffinityKey', () => {
  test.each([
    ['prod-cluster-1', 'prod-cluster-1'],
    ['rc-11111111-2222-3333-4444-555555555555', 'rc-11111111-2222-3333-4444-555555555555'],
    ['arn:aws:eks:eu-west-1:123456789012:cluster/prod', 'arn:aws:eks:eu-west-1:123456789012:cluster/prod'],
    ['gke_project_europe-west1_prod', 'gke_project_europe-west1_prod'],
    ['集群', '%E9%9B%86%E7%BE%A4'],
    ['café', '%63%61%66%C3%A9'],
    ['my cluster', '%6D%79%20%63%6C%75%73%74%65%72'],
  ])('%s → %s', (clusterId, key) => {
    expect(clusterAffinityKey(clusterId)).toBe(key)
    expect(() => new Headers().set('x-cluster-id', key)).not.toThrow()
  })

  test('a lone surrogate does not throw and still yields a valid header value', () => {
    const key = clusterAffinityKey('bad\ud800')
    expect(key).toBe('%62%61%64%EF%BF%BD')
    expect(() => new Headers().set('x-cluster-id', key)).not.toThrow()
  })
})

describe('clusterIdOf', () => {
  test.each([
    [{ clusterId: 'a' }, 'a'],
    [{ selector: { clusterId: 'b' } }, 'b'],
    [{ resource: { clusterId: 'c' } }, 'c'],
    [{ clusterId: '', selector: { clusterId: 'b' } }, 'b'],
    [{ selector: undefined }, undefined],
    [{ resource: { clusterId: 7 } }, undefined],
    [{ target: { clusterId: 'not-a-known-shape' } }, undefined],
    [null, undefined],
    ['clusterId', undefined],
  ])('clusterIdOf(%j) → %s', (message, expected) => {
    expect(clusterIdOf(message)).toBe(expected)
  })
})
