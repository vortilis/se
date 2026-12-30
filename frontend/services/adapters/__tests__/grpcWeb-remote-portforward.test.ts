// grpcWeb-remote-portforward.test.ts — remote Create on the browser
// transport: REMOTE is forced, the helper gets the
// adapter's public origin, every call carries its own idempotency key, and an
// embedded answer is refused.
import { describe, expect, it, vi } from 'vitest'
import type { Client } from '@connectrpc/connect'
import {
  PortForwardMode,
  ServiceTarget_PodSelectionStrategy,
  SessionService,
} from '@/gen/scout/v1/session_pb.js'
import {
  createGrpcWebRemotePortForward,
  createRemotePortForward,
  toNativeGrpcEndpoint,
} from '../grpcWeb-remote-portforward'

describe('toNativeGrpcEndpoint', () => {
  it.each([
    ['https://vorp.example.test/api', 'grpcs://vorp.example.test:443'],
    ['https://vorp.example.test:8443/grpc', 'grpcs://vorp.example.test:8443'],
    ['http://127.0.0.1/grpc', 'grpc://127.0.0.1:80'],
    ['http://[::1]:8080/path', 'grpc://[::1]:8080'],
  ])('maps %s to %s', (baseUrl, expected) => {
    expect(toNativeGrpcEndpoint(baseUrl)).toBe(expected)
  })
})

describe('remote port-forward Create', () => {
  it('forces remote mode and derives the helper endpoint from the adapter URL', async () => {
    const fakeClient = {
      createPortForward: vi.fn().mockResolvedValue({
        sessionId: 'remote-1',
        result: {
          case: 'remote',
          value: {
            sessionId: 'remote-1',
            localPort: 18080,
            token: 'temporary-token',
            serverAddress: 'grpc://scout-pf-svc:50051',
            expiresIn: 300,
          },
        },
      }),
    } as unknown as Client<typeof SessionService>

    const result = await createRemotePortForward(
      fakeClient, 'https://vorp.example.test:8443/grpc', 'cluster-1', 'default', 'service', 'web', 80, 18080,
    )

    expect(result).toEqual({
      sessionId: 'remote-1',
      mode: 'remote',
      localPort: 18080,
      token: 'temporary-token',
      serverAddress: 'grpcs://vorp.example.test:8443',
      expiresIn: 300,
    })
    expect(fakeClient.createPortForward).toHaveBeenCalledWith({
      clusterName: 'cluster-1',
      namespace: 'default',
      target: {
        case: 'service',
        value: { serviceName: 'web', strategy: ServiceTarget_PodSelectionStrategy.FIRST_AVAILABLE },
      },
      port: 80,
      localPort: 18080,
      forceMode: PortForwardMode.REMOTE,
      protocol: 0,
      requestId: expect.stringMatching(/^[0-9a-f-]{36}$/),
    })
  })

  // The key identifies one attempt: a browser resend reuses the
  // request body, a new call is a new attempt and must not find the old session.
  it('sends a new idempotency key on every call', async () => {
    const fakeClient = {
      createPortForward: vi.fn().mockResolvedValue({
        sessionId: 'remote-1',
        result: { case: 'remote', value: { sessionId: 'remote-1', localPort: 1, token: 't', expiresIn: 1 } },
      }),
    } as unknown as Client<typeof SessionService>
    const part = createGrpcWebRemotePortForward(() => fakeClient, 'https://vorp.example.test')

    for (let i = 0; i < 2; i++) await part.createPortForward!('c', 'n', 'pod', 'p', 80, 8080)

    const keys = vi.mocked(fakeClient.createPortForward).mock.calls.map(([request]) => request.requestId)
    expect(keys[0]).toMatch(/^[0-9a-f-]{36}$/)
    expect(keys[1]).toMatch(/^[0-9a-f-]{36}$/)
    expect(keys[0]).not.toBe(keys[1])
  })

  it('rejects an embedded response because browsers cannot own the tunnel', async () => {
    const fakeClient = {
      createPortForward: vi.fn().mockResolvedValue({
        sessionId: 'local-1',
        result: { case: 'local', value: { localPort: 8080, status: 'ACTIVE' } },
      }),
    } as unknown as Client<typeof SessionService>

    await expect(createRemotePortForward(
      fakeClient, 'https://vorp.example.test', 'c', 'n', 'pod', 'p', 80, 8080,
    )).rejects.toThrow('embedded port-forward')
  })
})
