/**
 * types-helm-sources.ts — the Admins area's chart sources.
 *
 * Mirrors scout.v1.HubHelmSourcesService: the sources the hub chart's values
 * set (read-only here) and the hub's own list, which admins edit and the Helm
 * releases pages read after the values' sources, and the Artifact Hub switch
 * kept beside it. Passwords only go in: a source says whether one is stored. Admins only, VorPilot Server: the
 * adapter has `helmSources` only as an adapter part of a Server extension.
 */
import type { HelmSourceCheck } from '@/features/settings/helmSourceCheck'

declare module '@/services/adapters/types' {
  interface ScoutClientAdapter {
    /** HubHelmSourcesService — the Admins area's chart sources. */
    readonly helmSources?: HubHelmSourcesAdapter
  }
}

export interface HubHelmSource {
  name: string
  /** 'http' (index.yaml) or 'oci'. */
  kind: string
  url: string
  allowInternal: boolean
  /** The hub's own list. */
  username: string
  hasPassword: boolean
  /** A values source: the Secret its credentials come from. */
  credentialsSecret: string
  /** The hub's list: a values source has the same name, and that one is used. */
  shadowed: boolean
}

export interface HubHelmSources {
  configured: HubHelmSource[]
  added: HubHelmSource[]
  /** The stored list does not parse: none of it is used, changes are refused. */
  unreadable: string
  /** The replica has not read the list yet. */
  loading: boolean
  /** The hub's values let admins mark a source allowInternal. */
  allowInternalPermitted: boolean
  /** Artifact Hub: the switch here, and whether the hub's values switch it on (then the switch is locked). */
  artifactHub: boolean
  artifactHubByValues: boolean
}

export interface HubHelmSourceInput {
  /** The source being changed; '' adds one. */
  previousName: string
  name: string
  kind: string
  url: string
  allowInternal: boolean
  username: string
  /** Replaces the stored password when setPassword; '' then removes it. */
  password: string
  setPassword: boolean
  /** Save without trying the source ("Save anyway"). */
  skipCheck: boolean
}

/** A save's answer: checkError set means nothing was saved, and why. */
export interface HubHelmSourceSaved {
  sources: HubHelmSources
  checkError: string
}

/**
 * Errors propagate as ConnectError (PermissionDenied for a non-admin). A
 * change answers with the list as the replica that made it holds it.
 */
export interface HubHelmSourcesAdapter {
  list(): Promise<HubHelmSources>
  /** Tries the source first unless input.skipCheck. */
  save(input: HubHelmSourceInput): Promise<HubHelmSourceSaved>
  /** Tries the source without saving it. */
  check(input: HubHelmSourceInput): Promise<HelmSourceCheck>
  remove(name: string): Promise<HubHelmSources>
  /** Switches Artifact Hub on or off for "Install chart". */
  setArtifactHub(enabled: boolean): Promise<HubHelmSources>
}
