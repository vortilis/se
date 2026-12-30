/**
 * agentHelmCommands.ts — the Helm commands of the "Connect a cluster" flow.
 * Pure functions over the install parameters scout serves
 * (GetAgentInstallParameters).
 *
 * Installing an agent is one copy-paste: a single `helm install` that sets
 * every value with --set-string, the one-time token included (no
 * token file and no values file: `--set-file` does not expand a `~` path, and
 * two downloads are a step too many). The token lands
 * in shell history; it is bounded (one cluster by default, TTL, revocable)
 * and Helm kept it in the release values anyway. There is no second step: the
 * agent reaches its own API through the in-cluster service. Recovery of a
 * revoked agent is a `helm upgrade` with a recovery token onto the hub's own
 * chart and image (recoveryCommand), and the chart rolls the agent pods.
 *
 * The chart takes each endpoint as host + port (the host is also the TLS
 * server name, port 443 by default) and the agent CA as one base64 line.
 * With the admin's choice to bind groups the command also carries
 * the hub's group prefix and admin and viewer groups, so the
 * cluster's bindings match what the hub sends.
 */
import type { AgentInstallParameters } from '@/enterprise/services/adapters/types-agents'

/** Release name the commands assume; an existing install may use another. */
export const AGENT_RELEASE = 'vorp-agent'

/**
 * Every command runs against the spoke, not the hub, in a POSIX shell: the
 * quoting and the "\" line continuations are bash/zsh, not PowerShell or cmd.
 */
export const SPOKE_CONTEXT_HINT =
  'Run it in bash or zsh against the cluster you are connecting: add --kube-context <its context> if kubectl points elsewhere.'

/** Longest display name the onboarding dialog accepts (scout allows 253). */
export const MAX_DISPLAY_NAME = 63

const DEFAULT_PORT = 443

/** How a masked command shows the token and the long CA line. */
const MASKED_TOKEN = 'v1.••••••••••••'
const CA_PREVIEW_LENGTH = 16

/**
 * Control and format characters plus the Unicode line and paragraph separators:
 * a reader cannot see them in a cluster name, so one cluster could pass for
 * another, and Helm's YAML parser breaks lines on NEL, U+2028 and U+2029.
 */
const FORBIDDEN_NAME_CHARACTERS = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u

/** POSIX shell word: unchanged when safe, otherwise single-quoted. */
export function shellQuote(value: string): string {
  if (/^[A-Za-z0-9@%+=:,./_-]+$/.test(value)) return value
  return `'${value.replace(/'/g, `'"'"'`)}'`
}

/** A display name the agent chart and scout accept, or the reason it is not. */
export function displayNameError(name: string): string | undefined {
  const trimmed = name.trim()
  if (!trimmed) return 'Enter a name for the cluster.'
  if (trimmed.length > MAX_DISPLAY_NAME) return `Use at most ${MAX_DISPLAY_NAME} characters.`
  if (FORBIDDEN_NAME_CHARACTERS.test(trimmed)) return 'Invisible characters and line separators are not allowed.'
  return undefined
}

/**
 * One `--set-string key=value` shell word. Helm's --set parser splits pairs on
 * "," and treats "\" as an escape, so both are escaped first, and it reads a
 * value that starts with "{" as a list, so that brace is escaped too; the
 * shell quote comes last.
 */
function setString(key: string, value: string): string {
  const escaped = value.replace(/[\\,]/g, char => `\\${char}`).replace(/^\{/, '\\{')
  return `--set-string ${shellQuote(`${key}=${escaped}`)}`
}

/**
 * "host:port" into its parts; no port means the default. Scout serves a DNS
 * host only (the chart takes it as the TLS server name too), so there is no
 * bracketed IPv6 form to handle.
 */
export function splitHostPort(address: string): { host: string; port: number } {
  const match = /^(.+?)(?::(\d+))?$/.exec(address.trim())
  const host = match?.[1] ?? address.trim()
  const port = match?.[2] ? Number(match[2]) : DEFAULT_PORT
  return { host, port }
}

/** The values key of the agent chart's group bindings (subchart rbacBootstrap). */
const GROUPS_KEY = 'rbacBootstrap.impersonatedGroups'

/**
 * The agent's default group bindings, set to the hub's own settings so the
 * cluster binds exactly the groups the hub impersonates: the prefix always
 * (an empty one too — it then matches a hub without a prefix), the admin and
 * viewer lists as JSON (`--set-json` replaces a list whole, `[]` included,
 * and needs no "," escaping). An empty admin list comes only from a hub too
 * old to send these settings: the lists are left to the chart then.
 */
function groupFlags(params: AgentInstallParameters): string[] {
  const flags = [setString(`${GROUPS_KEY}.groupPrefix`, params.groupPrefix)]
  if (params.adminGroups.length > 0) {
    flags.push(
      `--set-json ${shellQuote(`${GROUPS_KEY}.adminGroups=${JSON.stringify(params.adminGroups)}`)}`,
      `--set-json ${shellQuote(`${GROUPS_KEY}.viewerGroups=${JSON.stringify(params.viewerGroups)}`)}`,
    )
  }
  return flags
}

/**
 * The agent chart's pull Secrets, from the hub's agents.install.imagePullSecrets
 * (names only: the Secrets live on the agent's cluster). Written only when the
 * hub names some: an empty list would wipe what an agent's release set itself.
 */
function pullSecretFlags(params: AgentInstallParameters): string[] {
  if (params.imagePullSecrets.length === 0) return []
  const secrets = params.imagePullSecrets.map(name => ({ name }))
  return [`--set-json ${shellQuote(`imagePullSecrets=${JSON.stringify(secrets)}`)}`]
}

function endpointFlags(hostKey: string, portKey: string, address: string): string[] {
  const { host, port } = splitHostPort(address)
  const flags = [setString(hostKey, host)]
  if (port !== DEFAULT_PORT) flags.push(`--set ${portKey}=${port}`)
  return flags
}

/** The agent CA as one base64 line (PEM is ASCII, so btoa is exact). */
export function caBundleBase64(params: AgentInstallParameters): string {
  return btoa(`${params.caBundlePem.trim()}\n`)
}

function releaseTarget(params: AgentInstallParameters): string {
  // Scout and the hub schema refuse a chart reference that starts with "-";
  // should one arrive anyway, "./" keeps Helm from reading it as a flag.
  const chart = params.chartRef.startsWith('-') ? `./${params.chartRef}` : params.chartRef
  return `${AGENT_RELEASE} ${shellQuote(chart)} --namespace ${shellQuote(params.namespace)}`
}

/** Join flags into a multi-line command, one flag per continued line. */
function command(head: string, flags: string[]): string {
  return [head, ...flags].join(' \\\n  ')
}

interface CommandOptions {
  /** The readable form shown while masked: token masked, CA shortened. */
  masked?: boolean
  /**
   * Bind the hub's groups on the cluster. Off unless the admin asks for it: a
   * hub group's prefixed name may match a group the cluster's users already
   * have. The flag is written either way: the chart's own default
   * stays on, because turning it off there would delete the bindings of agents
   * already installed at their next upgrade.
   */
  bindGroups?: boolean
}

/**
 * The whole install, every value inline. `masked` gives the form the dialog
 * shows until Show; Copy takes the full one.
 */
export function installCommand(
  params: AgentInstallParameters,
  displayName: string,
  token: string,
  options: CommandOptions = {},
): string {
  return command(`helm install ${releaseTarget(params)} --create-namespace`, [
    ...hubFlags(params, options),
    setString('agent.displayName', displayName.trim()),
    options.masked ? `--set-string enrollment.token=${MASKED_TOKEN}` : setString('enrollment.token', token),
  ])
}

/** What every new agent of this hub gets: endpoints, CA, image, group bindings. */
function hubFlags(params: AgentInstallParameters, options: CommandOptions): string[] {
  const ca = caBundleBase64(params)
  const flags = [
    ...endpointFlags('gateway.host', 'gateway.port', params.controlAddress),
    ...endpointFlags('gateway.tunnelHost', 'gateway.tunnelPort', params.tunnelAddress),
    options.masked
      ? `--set-string gateway.caBundleBase64=${ca.slice(0, CA_PREVIEW_LENGTH)}…`
      : setString('gateway.caBundleBase64', ca),
    setString('image.repository', params.imageRepository),
  ]
  if (params.imageTag) flags.push(setString('image.tag', params.imageTag))
  if (params.imageDigest) flags.push(setString('image.digest', params.imageDigest))
  flags.push(
    ...pullSecretFlags(params),
    `--set rbacBootstrap.enabled=${options.bindGroups === true}`,
    ...(options.bindGroups ? groupFlags(params) : []),
  )
  return flags
}

/** Seconds as the one number with a unit that a request's annotation takes. */
export function requestTtl(seconds: number): string {
  if (seconds % 3600 === 0) return `${seconds / 3600}h`
  return seconds % 60 === 0 ? `${seconds / 60}m` : `${seconds}s`
}

/**
 * The CI's first step, on the hub's cluster: make a token
 * and hand it over as a Secret in the registry namespace. The variables are
 * the pipeline's to set (CI_VARIABLES_HINT); the second step uses them too.
 *
 * Both steps are also pasted by hand into zsh, which has no comments at its
 * prompt: no "#" in them. And ${VAR:?} everywhere: an empty context would
 * silently mean the current one, another cluster.
 */
export function ciRequestCommand(params: AgentInstallParameters): string {
  return [
    'HUB_CONTEXT=hub',
    'CLUSTER_CONTEXT=prod-eu-1',
    'CLUSTER_NAME=prod-eu-1',
    'TOKEN=$(openssl rand -hex 32)',
    '',
    'kubectl --context "${HUB_CONTEXT:?}" create -f - <<EOF',
    'apiVersion: v1',
    'kind: Secret',
    'metadata:',
    '  generateName: enroll-',
    `  namespace: ${params.registryNamespace}`,
    '  labels:',
    '    agents.vortilis.com/enrollment-request: "true"',
    '  annotations:',
    `    agents.vortilis.com/ttl: ${requestTtl(Math.min(3600, params.tokenMaxTtlSeconds))}`,
    '    agents.vortilis.com/installations: "1"',
    'stringData:',
    '  token: "${TOKEN:?}"',
    'EOF',
  ].join('\n')
}

/** What the variables of ciRequestCommand are. */
export const CI_VARIABLES_HINT =
  "Set the first three lines: the kubectl context of the hub's cluster, the context of the cluster to connect, and its name in VorPilot."

/**
 * The CI's second step, on the cluster it connects: the one-command install
 * (installCommand) with the pipeline's variables, able to run again in a
 * repeated pipeline. The name and the token are set with --set-literal (Helm
 * 3.12+): the pipeline's value may hold a comma, which --set-string would
 * split at.
 */
export function ciInstallCommand(params: AgentInstallParameters, options: Pick<CommandOptions, 'bindGroups'> = {}): string {
  return command(`helm upgrade --install ${releaseTarget(params)} --create-namespace --kube-context "\${CLUSTER_CONTEXT:?}"`, [
    ...hubFlags(params, options),
    '--set-literal agent.displayName="${CLUSTER_NAME:?}"',
    '--set-literal enrollment.token="${TOKEN:?}"',
  ])
}

/** The hub's Helm values that turn the requests on. */
export const CI_REQUESTS_VALUES = [
  'agents:',
  '  gateway:',
  '    enrollment:',
  '      requests:',
  '        enabled: true',
  '        subjects:',
  '        - {kind: ServiceAccount, name: ci, namespace: ci}   # or User, Group',
].join('\n')

/**
 * Who gets in on the connected cluster, for the dialog: nobody without the
 * bindings, the hub's groups with them; undefined with them for a hub too old
 * to send its groups.
 */
export function accessHint(params: AgentInstallParameters, bindGroups: boolean): string | undefined {
  const bound = params.groupPrefix ? `as "${params.groupPrefix}<group>"` : 'under their own names'
  const names = params.groupPrefix ? `named "${params.groupPrefix}<group>"` : 'with these names'
  if (!bindGroups) {
    return `Nobody gets access to this cluster through VorPilot, administrators included, until you bind groups to roles there ${bound}.`
  }
  if (params.adminGroups.length === 0) return undefined
  const viewers = params.viewerGroups.length > 0 ? `; ${params.viewerGroups.join(', ')} get view (read-only)` : ''
  return `Access on this cluster: ${params.adminGroups.join(', ')} get cluster-admin${viewers}. `
    + `Other groups get nothing until you bind them to roles there ${bound}. `
    + `Check first that this cluster has no group of its own ${names}: it would get the same access. `
    + 'Leave this off on a cluster that already has these bindings from vorpilot-rbac-bootstrap.'
}

/**
 * The flags that bring an installed agent to the hub's chart and image:
 * --reset-then-reuse-values (Helm 3.14+) applies the new chart's defaults over
 * the release's own values, routing=null drops a block older agent releases
 * carry, and the image tag and digest are always set — an empty one too, or a
 * previous digest would survive and pin the old image under the new tag. The
 * hub's pull Secrets go in too: an agent installed before the hub named them
 * could not pull the hub's image otherwise.
 */
function upgradeFlags(params: AgentInstallParameters): string[] {
  return [
    '--set routing=null',
    setString('image.repository', params.imageRepository),
    setString('image.tag', params.imageTag),
    setString('image.digest', params.imageDigest),
    ...pullSecretFlags(params),
  ]
}

function upgradeHead(params: AgentInstallParameters): string {
  return `helm upgrade ${releaseTarget(params)} --reset-then-reuse-values`
}

/** Upgrade of an agent older than the hub to the hub's version; no secret. */
export function upgradeCommand(params: AgentInstallParameters): string {
  return command(upgradeHead(params), upgradeFlags(params))
}

/**
 * Recovery of a revoked or broken agent under its existing cluster ID. It
 * also upgrades the agent (upgradeCommand): one older than the hub may not
 * reach it at all.
 */
export function recoveryCommand(params: AgentInstallParameters, token: string, options: CommandOptions = {}): string {
  return command(upgradeHead(params), [
    ...upgradeFlags(params),
    options.masked ? `--set-string enrollment.token=${MASKED_TOKEN}` : setString('enrollment.token', token),
  ])
}
