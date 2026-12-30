/**
 * grpcWeb-helm-sources.ts — the Admins area's chart sources over gRPC-Web.
 *
 * Wraps scout.v1.HubHelmSourcesService (any replica, OIDC admin only). Errors
 * propagate unchanged as ConnectError so the page can tell PermissionDenied
 * and InvalidArgument from the rest. Save and remove answer with the list as
 * the replica that made the change holds it; a save whose check failed saved
 * nothing and says why.
 */
import type { Client } from '@connectrpc/connect'
import type {
  HubHelmSource as ProtoSource,
  HubHelmSourcesService,
  ListHubHelmSourcesResponse,
} from '@/enterprise/gen/scout/v1/hub_helm_sources_pb.js'
import type { HubHelmSource, HubHelmSources, HubHelmSourcesAdapter } from './types-helm-sources'

export function mapHubHelmSource(s: ProtoSource): HubHelmSource {
  return {
    name: s.name,
    kind: s.kind,
    url: s.url,
    allowInternal: s.allowInternal,
    username: s.username,
    hasPassword: s.hasPassword,
    credentialsSecret: s.credentialsSecret,
    shadowed: s.shadowed,
  }
}

export function mapHubHelmSources(r: ListHubHelmSourcesResponse | undefined): HubHelmSources {
  return {
    configured: (r?.configured ?? []).map(mapHubHelmSource),
    added: (r?.added ?? []).map(mapHubHelmSource),
    unreadable: r?.unreadable ?? '',
    loading: r?.loading ?? false,
    allowInternalPermitted: r?.allowInternalPermitted ?? false,
    artifactHub: r?.artifactHub ?? false,
    artifactHubByValues: r?.artifactHubByValues ?? false,
  }
}

/** Build the adapter block; the client resolves lazily per call. */
export function createGrpcWebHelmSources(client: () => Client<typeof HubHelmSourcesService>): HubHelmSourcesAdapter {
  return {
    async list() {
      return mapHubHelmSources(await client().listHubHelmSources({}))
    },
    async save(input) {
      const r = await client().saveHubHelmSource(input)
      return { sources: mapHubHelmSources(r.sources), checkError: r.checkError }
    },
    async check(input) {
      const r = await client().checkHubHelmSource(input)
      return { error: r.error, charts: r.charts }
    },
    async remove(name) {
      return mapHubHelmSources((await client().removeHubHelmSource({ name })).sources)
    },
    async setArtifactHub(enabled) {
      return mapHubHelmSources((await client().setHubArtifactHub({ enabled })).sources)
    },
  }
}
