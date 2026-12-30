/**
 * kubectlPolicy.ts — labels, validation and error text of kubectl access
 * through the hub: the user's Settings section and the Admins area.
 * The rule sits on top of cluster visibility: kubectl never reaches a cluster
 * the user cannot see, and `off` refuses admins too.
 */
import { Code, ConnectError } from '@connectrpc/connect'
import { validateVisibilityPolicy } from '@/enterprise/lib/clusterVisibility'
import { NO_ANSWER_TEXT, hubWords } from '@/enterprise/lib/hubError'
import type { KubectlMode, KubectlPolicy, KubectlRule } from '@/enterprise/services/adapters/types-kube-access'

/** English text of a KubeAccessService error, ready for the page. */
export function kubeAccessErrorText(err: unknown): string {
  if (err instanceof ConnectError && err.code === Code.PermissionDenied) return 'You are not allowed to do this.'
  // The hub's own refusal of the kubeconfig download (useKubectlAccess), which is not a call
  // of Connect: any other error there is the browser's.
  if (err instanceof Error && err.name === 'KubeconfigFetchError' && err.message) return err.message
  return hubWords(err) ?? NO_ANSWER_TEXT
}

/**
 * The hub has no kubectl access: an older Scout, or the feature turned off.
 * Told by its words from the other FailedPreconditions: kubectl turned off for
 * this user, or a sign-in too old.
 */
export function isKubeAccessAbsent(err: unknown): boolean {
  return err instanceof ConnectError
    && (err.code === Code.Unimplemented || (err.code === Code.FailedPrecondition && /not enabled/i.test(err.rawMessage)))
}

/** The hub answered that this user may not use kubectl, which nothing on the page helps. */
export function isKubectlRefused(err: unknown): boolean {
  return err instanceof ConnectError && err.code === Code.FailedPrecondition && !isKubeAccessAbsent(err) && !needsSignIn(err)
}

/**
 * Scout refused because the ID token is too old (or missing): sign in again.
 * Its other FailedPreconditions, which no sign-in helps: kubectl is not enabled
 * on the hub, turned off for the user, or not available to them for the groups
 * an administrator set. Those are told by their words, so that a reworded one
 * costs an extra sign-in and never hides that one is needed.
 */
export function needsSignIn(err: unknown): boolean {
  return err instanceof ConnectError
    && (err.code === Code.Unauthenticated
      || (err.code === Code.FailedPrecondition && !/not enabled|turned off|not available/i.test(err.rawMessage)))
}

/**
 * A call that issues a token was refused for the token limit, which revoking a
 * token helps. Its other ResourceExhausted is "no available seats",
 * which it does not.
 */
export function isTokenLimit(err: unknown): boolean {
  return err instanceof ConnectError && err.code === Code.ResourceExhausted && /maximum number of kubectl tokens/i.test(err.rawMessage)
}

/** oauth2-proxy signs the user in again and comes back to `path`. */
export function signInUrl(origin: string, path: string): string {
  return `${origin}/oauth2/start?rd=${encodeURIComponent(path)}`
}

/** Scout's bounds (VorPilot Server visibility/kubectl.go). */
export const KUBECTL_LEASE_HOURS = { min: 1, max: 720 }
export const KUBECTL_IDLE_DAYS_MAX = 365
export const KUBECTL_LIFETIME_DAYS_MAX = 3650
/** Starts with a letter or digit: a leading '-' would turn context names into flags. */
export const KUBECTL_PREFIX_PATTERN = /^([a-z0-9][a-z0-9._-]{0,15})?$/

export const KUBECTL_CONFLICT_TEXT =
  'The policy was changed by someone else. It has been reloaded — review it and apply your change again.'

/** Shown while the hub cannot read the stored rules (KubectlPolicyView.unreadable). */
export const KUBECTL_UNREADABLE_TEXT =
  'The stored kubectl rules cannot be read, so kubectl reaches no cluster through this hub. The defaults are shown instead: the next change you save replaces the stored rules with them.'

/** The rule as one line. */
export function kubectlModeLabel(mode: KubectlMode): string {
  switch (mode) {
    case 'off': return 'Off'
    case 'admin-only': return 'Admins only'
    case 'groups': return 'Groups'
    case 'all-authenticated': return 'Everyone who sees it'
    default: return 'Unknown'
  }
}

/** A rule as a short phrase with its groups: "Groups: dev, ops". */
export function kubectlRuleText(rule: KubectlRule): string {
  return rule.mode === 'groups' ? `Groups: ${rule.groups.join(', ')}` : kubectlModeLabel(rule.mode)
}

/** Rows keyed as the visibility table keys members: provider and id. */
export function kubectlRowKey(provider: string, clusterId: string): string {
  return `${provider}/${clusterId}`
}

/** The UI sets one default for both connections; an older policy may hold two. */
export function kubectlDefaultsDiffer(policy: KubectlPolicy): boolean {
  return kubectlRuleText(policy.directDefault) !== kubectlRuleText(policy.agentDefault)
}

/**
 * The rule a cluster without its own follows: "Admins only", or, while the two
 * stored defaults differ, for the providers given: "Admins only for direct
 * clusters, Off for agent clusters".
 */
export function kubectlDefaultsText(policy: KubectlPolicy, providers: { direct: boolean; agent: boolean }): string {
  if (!kubectlDefaultsDiffer(policy)) return kubectlRuleText(policy.agentDefault)
  const parts: string[] = []
  if (providers.direct) parts.push(`${kubectlRuleText(policy.directDefault)} for direct clusters`)
  if (providers.agent) parts.push(`${kubectlRuleText(policy.agentDefault)} for agent clusters`)
  return parts.join(', ')
}

/** Validation error of a rule about to be written, or null. */
export function validateKubectlRule(rule: KubectlRule): string | null {
  if (rule.mode === 'unknown') return 'Choose who may use kubectl.'
  if (rule.mode !== 'groups') return null
  return validateVisibilityPolicy({ mode: 'CLUSTER_VISIBILITY_MODE_GROUPS', groups: rule.groups })
}

/** Validation error of the expiry settings and the prefix, or null. */
export function validateKubectlSettings(settings: {
  leaseHours: number
  idleDays: number
  maxLifetimeDays: number
  contextPrefix: string
}): string | null {
  const whole = (n: number) => Number.isInteger(n)
  if (!whole(settings.leaseHours) || settings.leaseHours < KUBECTL_LEASE_HOURS.min || settings.leaseHours > KUBECTL_LEASE_HOURS.max) {
    return `The lease must be ${KUBECTL_LEASE_HOURS.min} to ${KUBECTL_LEASE_HOURS.max} hours.`
  }
  if (!whole(settings.idleDays) || settings.idleDays < 0 || settings.idleDays > KUBECTL_IDLE_DAYS_MAX) {
    return `Idle expiry must be 0 (off) to ${KUBECTL_IDLE_DAYS_MAX} days.`
  }
  if (!whole(settings.maxLifetimeDays) || settings.maxLifetimeDays < 0 || settings.maxLifetimeDays > KUBECTL_LIFETIME_DAYS_MAX) {
    return `The token lifetime must be 0 (off) to ${KUBECTL_LIFETIME_DAYS_MAX} days.`
  }
  if (!KUBECTL_PREFIX_PATTERN.test(settings.contextPrefix)) {
    return "The name prefix may have up to 16 of a-z, 0-9, '.', '_' and '-', starting with a letter or digit."
  }
  return null
}

/** English text of a failed admin call. */
export function kubectlErrorText(err: unknown): string {
  if (err instanceof ConnectError) {
    if (err.code === Code.Aborted) return KUBECTL_CONFLICT_TEXT
    if (err.code === Code.PermissionDenied) return 'Only administrators can change kubectl access.'
  }
  return kubeAccessErrorText(err)
}
