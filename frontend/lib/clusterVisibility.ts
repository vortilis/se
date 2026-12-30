/**
 * clusterVisibility.ts — pure helpers of the cluster visibility policy UI:
 * client-side validation that mirrors Scout's rules, the
 * English text of a failed call, the labels of a policy row (the cluster's name
 * as the rest of the app shows it, who sees it) and the key that tells a member
 * from the orphan sharing its id.
 *
 * Scout stays the authority: it re-validates every write. The client check
 * only saves a round trip and stops what Scout would silently accept but
 * almost certainly is a typo (a group name with surrounding spaces — groups
 * are compared exactly).
 */
import { Code, ConnectError } from '@connectrpc/connect'
import { clusterLabel } from '@/lib/clusterDisplay'
import { NO_ANSWER_TEXT, hubErrorText, hubWords } from '@/enterprise/lib/hubError'
import type {
  ClusterVisibilityEntry,
  ClusterVisibilityMode,
  ClusterVisibilityPolicy,
} from '@/enterprise/services/adapters/types-visibility'

/** Scout's limits (VorPilot Server visibility/policy.go: MaxGroups, MaxGroupLength). */
export const MAX_VISIBILITY_GROUPS = 64
export const MAX_GROUP_NAME_CHARS = 253
/** Scout's limit of one bulk change (rpc MaxBulkVisibilityClusters). */
export const MAX_BULK_VISIBILITY_CLUSTERS = 1000

/** Shown after an Aborted write; the store has already re-read the policy. */
export const VISIBILITY_CONFLICT_TEXT =
  'The policy was changed by someone else. It has been reloaded — review it and apply your change again.'

/**
 * Validation error of a policy about to be written, or null. Lengths count
 * Unicode code points, as Scout counts runes: `.length` would count UTF-16
 * units and reject a valid non-ASCII name of fewer than 254 characters.
 */
export function validateVisibilityPolicy(policy: ClusterVisibilityPolicy): string | null {
  if (policy.mode === 'CLUSTER_VISIBILITY_MODE_UNSPECIFIED') return 'Choose who can see the cluster.'
  if (policy.mode !== 'CLUSTER_VISIBILITY_MODE_GROUPS') return null
  if (policy.groups.length === 0) return 'Add at least one group.'
  if (policy.groups.length > MAX_VISIBILITY_GROUPS) return `At most ${MAX_VISIBILITY_GROUPS} groups are allowed.`
  const seen = new Set<string>()
  for (const group of policy.groups) {
    const chars = [...group].length
    if (chars === 0 || chars > MAX_GROUP_NAME_CHARS) {
      return `A group name must have 1 to ${MAX_GROUP_NAME_CHARS} characters.`
    }
    if (group.trim() !== group) return `Group "${group}" has leading or trailing spaces; groups are matched exactly.`
    if (seen.has(group)) return `Group "${group}" is listed twice.`
    seen.add(group)
  }
  return null
}

/**
 * English text for a failed visibility call. Scout's own text is kept where it
 * says more than a generic line could: an invalid policy names the rule, a
 * FailedPrecondition explains the missing catalog or the recovery of an
 * unreadable Secret.
 */
export function visibilityErrorText(err: unknown): string {
  if (!(err instanceof ConnectError)) return hubErrorText(err)
  switch (err.code) {
    case Code.PermissionDenied: return 'Only administrators can change cluster visibility.'
    case Code.NotFound: return 'The cluster is no longer in the catalog.'
    case Code.ResourceExhausted: return 'The visibility policy is full: reset unused entries first.'
    case Code.Unimplemented: return 'This version of the hub has no cluster visibility yet.'
    case Code.Aborted: return VISIBILITY_CONFLICT_TEXT
  }
  const words = hubWords(err)
  if (!words) return NO_ANSWER_TEXT
  switch (err.code) {
    case Code.InvalidArgument:
    case Code.FailedPrecondition:
      return words
    // Scout's own reasons: the policy not loaded, the catalog's sources not ready.
    case Code.Unavailable: return `The hub cannot answer right now: ${err.rawMessage}. Try again in a moment.`
    default: return `Request failed (${Code[err.code]}): ${err.rawMessage}`
  }
}

/** Who sees the cluster, as one line. */
export function visibilityModeLabel(mode: ClusterVisibilityMode): string {
  switch (mode) {
    case 'CLUSTER_VISIBILITY_MODE_ALL_AUTHENTICATED': return 'All signed-in users'
    case 'CLUSTER_VISIBILITY_MODE_GROUPS': return 'Groups'
    case 'CLUSTER_VISIBILITY_MODE_ADMIN_ONLY': return 'Admins only'
    default: return 'Unknown'
  }
}

/** A member and the orphan listed next to it share `clusterId`. */
export function visibilityRowKey(entry: ClusterVisibilityEntry): string {
  return `${entry.orphan ? 'orphan' : 'member'}:${entry.clusterId}`
}

/**
 * The name a row shows: the label the rest of the app gives this cluster
 * (clusterLabel). Scout's display_name of a kubeconfig cluster is its
 * kubeconfig cluster name, which can differ from the context every other
 * surface shows (`main` for `jane.doe-main`) and is shared
 * by contexts of one cluster — so only an agent shows it.
 */
export function visibilityEntryLabel(entry: ClusterVisibilityEntry): string {
  return clusterLabel({ name: entry.displayName, context: entry.clusterId, provider: entry.provider })
}
