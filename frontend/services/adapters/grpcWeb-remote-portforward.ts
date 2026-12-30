/**
 * grpcWeb-remote-portforward.ts — creating a remote port-forward on the
 * browser transport. A browser cannot own
 * a tunnel, so the session is always REMOTE: vorpf attaches to it, at the
 * public origin this adapter talks to rather than the address Scout reports
 * (which may be cluster-internal).
 */
import type { Client } from '@connectrpc/connect'
import {
  PortForwardMode,
  PortForwardProtocol,
  ServiceTarget_PodSelectionStrategy,
  type SessionService,
} from '@/gen/scout/v1/session_pb.js'
import type { PortForwardCreateResult, ScoutClientAdapter } from '@/services/adapters/types'

/** Convert the actual browser RPC origin to the native helper endpoint. */
export function toNativeGrpcEndpoint(baseUrl: string): string {
  const parsed = new URL(baseUrl, window.location.origin)
  let scheme: 'grpc' | 'grpcs'
  let defaultPort: string
  if (parsed.protocol === 'https:' || parsed.protocol === 'grpcs:') {
    scheme = 'grpcs'
    defaultPort = '443'
  } else if (parsed.protocol === 'http:' || parsed.protocol === 'grpc:') {
    scheme = 'grpc'
    defaultPort = '80'
  } else {
    throw new Error(`Unsupported gRPC URL scheme: ${parsed.protocol}`)
  }
  const hostname = parsed.hostname.includes(':') && !parsed.hostname.startsWith('[')
    ? `[${parsed.hostname}]`
    : parsed.hostname
  return `${scheme}://${hostname}:${parsed.port || defaultPort}`
}

export async function createRemotePortForward(
  client: Client<typeof SessionService>,
  baseUrl: string,
  clusterId: string,
  namespace: string,
  targetType: string,
  targetName: string,
  targetPort: number,
  localPort: number,
): Promise<PortForwardCreateResult> {
  const requestTarget = targetType === 'pod'
    ? { case: 'podName' as const, value: targetName }
    : {
        case: 'service' as const,
        value: {
          serviceName: targetName,
          strategy: ServiceTarget_PodSelectionStrategy.FIRST_AVAILABLE,
        },
      }
  const response = await client.createPortForward({
    clusterName: clusterId,
    namespace,
    target: requestTarget,
    port: targetPort,
    localPort,
    forceMode: PortForwardMode.REMOTE,
    protocol: PortForwardProtocol.PORTFORWARD_PROTOCOL_AUTO,
    // One key per attempt. The browser resends this POST on a new
    // connection when the reused one died before the response; the resend
    // carries the same body, so Scout returns the session it already created
    // instead of leaving a second one waiting for a helper. One Forward click
    // makes exactly one call here, so no key needs threading from the dialog.
    requestId: crypto.randomUUID(),
  })
  if (response.result.case !== 'remote') {
    throw new Error('Scout returned an embedded port-forward to a gRPC-Web client')
  }
  const remote = response.result.value
  return {
    sessionId: response.sessionId || remote.sessionId,
    mode: 'remote',
    localPort: remote.localPort,
    token: remote.token,
    // The server-returned address may be cluster-internal. The helper must use
    // the exact public origin backing this adapter (including Settings override).
    serverAddress: toNativeGrpcEndpoint(baseUrl),
    expiresIn: remote.expiresIn,
  }
}

/** The adapter part: createPortForward over the adapter's session client and origin. */
export function createGrpcWebRemotePortForward(
  client: () => Client<typeof SessionService>,
  baseUrl: string,
): Pick<ScoutClientAdapter, 'createPortForward'> {
  return {
    createPortForward: (clusterId, namespace, targetType, targetName, targetPort, localPort) =>
      createRemotePortForward(client(), baseUrl, clusterId, namespace, targetType, targetName, targetPort, localPort),
  }
}
