/**
 * agentHelmCommands.test.ts — the one-command install and the recovery
 * upgrade of the onboarding flow: exact command shape, host + port
 * keys with 443 left out, the CA as one base64 line, Helm --set and shell
 * escaping, the masked form that hides the token, display-name rules, the
 * hub's group bindings with their hint, and the upgrade onto the
 * hub's chart and image that recovery shares; the two commands of
 * a pipeline that connects clusters itself.
 */
import { describe, it, expect } from 'vitest'
import {
  accessHint, caBundleBase64, ciInstallCommand, ciRequestCommand, displayNameError, installCommand, recoveryCommand,
  requestTtl, shellQuote, splitHostPort, upgradeCommand,
} from '@/enterprise/lib/agentHelmCommands'
import type { AgentInstallParameters } from '@/enterprise/services/adapters/types-agents'

const CA = '-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIR\nAKl0=\n-----END CERTIFICATE-----\n'
const TOKEN = 'v1.aaaaaaaaaaaaaaaaaaaaaaaaaa.c2VjcmV0LXNlY3JldC1zZWNyZXQtc2VjcmV0LXM'

const params: AgentInstallParameters = {
  ready: true, unavailableReason: '',
  controlAddress: 'agents.example.com:443', controlServerName: 'agents.example.com',
  tunnelAddress: 'tunnel.example.com:443', tunnelServerName: 'tunnel.example.com',
  caBundlePem: CA, namespace: 'vorp-agent',
  // What a published hub serves: its own version of the agent chart,
  // the version inside the oci:// reference.
  chartRef: 'oci://ghcr.io/vortilis/charts/vorpilot-agent:0.21.0',
  imageRepository: 'ghcr.io/vortilis/vorpilot-scout', imageTag: '0.21.0', imageDigest: '',
  tokenDefaultTtlSeconds: 86400, tokenMaxTtlSeconds: 2592000, tokenDefaultInstallations: 100, tokenMaxInstallations: 4096,
  // The groups its values name: the chart has none of its own.
  groupPrefix: 'vorpilot:', adminGroups: ['platform-admins', 'sre'], viewerGroups: ['viewers'], imagePullSecrets: [],
  enrollmentRequestsEnabled: true, registryNamespace: 'hub-registry',
}

describe('agentHelmCommands', () => {
  it('builds one helm install with every value inline', () => {
    expect(installCommand(params, 'prod-east', TOKEN)).toBe([
      'helm install vorp-agent oci://ghcr.io/vortilis/charts/vorpilot-agent:0.21.0 --namespace vorp-agent --create-namespace',
      '--set-string gateway.host=agents.example.com',
      '--set-string gateway.tunnelHost=tunnel.example.com',
      `--set-string gateway.caBundleBase64=${caBundleBase64(params)}`,
      '--set-string image.repository=ghcr.io/vortilis/vorpilot-scout',
      '--set-string image.tag=0.21.0',
      '--set rbacBootstrap.enabled=false',
      '--set-string agent.displayName=prod-east',
      `--set-string enrollment.token=${TOKEN}`,
    ].join(' \\\n  '))
  })

  it('binds no groups unless asked, and says so in the command either way', () => {
    const off = installCommand(params, 'c', TOKEN)
    expect(off).toContain('--set rbacBootstrap.enabled=false')
    expect(off).not.toContain('impersonatedGroups')
    const on = installCommand(params, 'c', TOKEN, { bindGroups: true })
    expect(on).toContain('--set rbacBootstrap.enabled=true')
    expect(on).toContain('--set-string rbacBootstrap.impersonatedGroups.groupPrefix=vorpilot:')
    expect(on).toContain(`--set-json 'rbacBootstrap.impersonatedGroups.adminGroups=["platform-admins","sre"]'`)
    expect(on).toContain(`--set-json 'rbacBootstrap.impersonatedGroups.viewerGroups=["viewers"]'`)
  })

  it("binds the hub's own groups: empty prefix and lists pass through, quoted for the shell", () => {
    const command = installCommand(
      { ...params, groupPrefix: '', adminGroups: ["ops's team", 'a,b'], viewerGroups: [] }, 'c', TOKEN, { bindGroups: true },
    )
    expect(command).toContain('--set-string rbacBootstrap.impersonatedGroups.groupPrefix= ')
    expect(command).toContain(`--set-json 'rbacBootstrap.impersonatedGroups.adminGroups=["ops'"'"'s team","a,b"]'`)
    expect(command).toContain(`--set-json 'rbacBootstrap.impersonatedGroups.viewerGroups=[]'`)
    // The masked form hides only the token and the CA.
    expect(installCommand(params, 'c', TOKEN, { masked: true, bindGroups: true }))
      .toContain('adminGroups=["platform-admins","sre"]')
  })

  it('leaves the group lists to the chart for a hub too old to send them', () => {
    const command = installCommand(
      { ...params, groupPrefix: '', adminGroups: [], viewerGroups: [] }, 'c', TOKEN, { bindGroups: true },
    )
    expect(command).toContain('--set-string rbacBootstrap.impersonatedGroups.groupPrefix= ')
    expect(command).not.toContain('--set-json')
  })

  it('says who gets in with the bindings', () => {
    expect(accessHint(params, true)).toBe(
      'Access on this cluster: platform-admins, sre get cluster-admin; viewers get view (read-only). '
      + 'Other groups get nothing until you bind them to roles there as "vorpilot:<group>". '
      + 'Check first that this cluster has no group of its own named "vorpilot:<group>": it would get the same access. '
      + 'Leave this off on a cluster that already has these bindings from vorpilot-rbac-bootstrap.',
    )
    expect(accessHint({ ...params, groupPrefix: '', viewerGroups: [] }, true)).toMatch(
      /^Access on this cluster: platform-admins, sre get cluster-admin\. .* under their own names\./,
    )
    expect(accessHint({ ...params, adminGroups: [] }, true)).toBeUndefined()
  })

  it('says nobody gets in without the bindings', () => {
    expect(accessHint(params, false)).toBe(
      'Nobody gets access to this cluster through VorPilot, administrators included, until you bind groups to roles there as "vorpilot:<group>".',
    )
    expect(accessHint({ ...params, groupPrefix: '' }, false)).toMatch(/under their own names\.$/)
  })

  it("passes the hub's pull Secrets to install, upgrade and recovery, and nothing when it names none", () => {
    const flag = `--set-json 'imagePullSecrets=[{"name":"reg"},{"name":"mirror"}]'`
    const named = { ...params, imagePullSecrets: ['reg', 'mirror'] }
    expect(installCommand(named, 'c', TOKEN)).toContain(flag)
    expect(upgradeCommand(named)).toContain(flag)
    expect(recoveryCommand(named, TOKEN)).toContain(flag)
    for (const text of [installCommand(params, 'c', TOKEN), upgradeCommand(params), recoveryCommand(params, TOKEN)]) {
      expect(text).not.toContain('imagePullSecrets')
    }
  })

  it('carries the CA as one base64 line that decodes to the PEM', () => {
    expect(atob(caBundleBase64(params))).toBe(CA)
    expect(caBundleBase64(params)).not.toContain('\n')
  })

  it('sets a port only when it is not 443, and the digest when the hub runs by digest', () => {
    const digest = `sha256:${'a'.repeat(64)}`
    const command = installCommand(
      { ...params, controlAddress: 'agents.example.com:8443', tunnelAddress: 'tunnel.example.com:9443', imageTag: '', imageDigest: digest },
      'c', TOKEN,
    )
    expect(command).toContain('--set gateway.port=8443')
    expect(command).toContain('--set gateway.tunnelPort=9443')
    expect(command).toContain(`--set-string image.digest=${digest}`)
    expect(command).not.toContain('image.tag')
    expect(installCommand(params, 'c', TOKEN)).not.toContain('gateway.port')
  })

  it('escapes values for Helm --set (comma, backslash) and for the shell', () => {
    const command = installCommand(params, `prod, "east" it's \\ one`, TOKEN)
    expect(command).toContain(`--set-string 'agent.displayName=prod\\, "east" it'"'"'s \\\\ one'`)
  })

  it('escapes a leading brace, which Helm --set would read as a list', () => {
    expect(installCommand(params, '{prod} east', TOKEN)).toContain(`--set-string 'agent.displayName=\\{prod} east'`)
    expect(installCommand(params, 'prod {east}', TOKEN)).toContain(`--set-string 'agent.displayName=prod {east}'`)
  })

  it('masks the token and shortens the CA in the shown form', () => {
    const masked = installCommand(params, 'prod-east', TOKEN, { masked: true })
    expect(masked).not.toContain(TOKEN)
    expect(masked).not.toContain(caBundleBase64(params))
    expect(masked).toContain('--set-string enrollment.token=v1.')
    expect(masked).toContain(`gateway.caBundleBase64=${caBundleBase64(params).slice(0, 16)}…`)
  })

  it("builds the recovery upgrade onto the hub's chart and image with the token inline", () => {
    // The new chart's defaults apply, the old routing block goes,
    // and an empty digest is set explicitly so a previous one cannot pin the
    // old image under the new tag.
    expect(recoveryCommand(params, TOKEN)).toBe([
      'helm upgrade vorp-agent oci://ghcr.io/vortilis/charts/vorpilot-agent:0.21.0 --namespace vorp-agent --reset-then-reuse-values',
      '--set routing=null',
      '--set-string image.repository=ghcr.io/vortilis/vorpilot-scout',
      '--set-string image.tag=0.21.0',
      '--set-string image.digest=',
      `--set-string enrollment.token=${TOKEN}`,
    ].join(' \\\n  '))
    expect(recoveryCommand(params, TOKEN, { masked: true })).not.toContain(TOKEN)
    const digest = `sha256:${'a'.repeat(64)}`
    const pinned = recoveryCommand({ ...params, imageTag: '', imageDigest: digest }, TOKEN)
    expect(pinned).toContain('--set-string image.tag= ')
    expect(pinned).toContain(`--set-string image.digest=${digest}`)
    expect(pinned).not.toContain('--reuse-values')
  })

  it('builds the upgrade to the hub version without any secret', () => {
    expect(upgradeCommand(params)).toBe([
      'helm upgrade vorp-agent oci://ghcr.io/vortilis/charts/vorpilot-agent:0.21.0 --namespace vorp-agent --reset-then-reuse-values',
      '--set routing=null',
      '--set-string image.repository=ghcr.io/vortilis/vorpilot-scout',
      '--set-string image.tag=0.21.0',
      '--set-string image.digest=',
    ].join(' \\\n  '))
    expect(upgradeCommand(params)).not.toContain('enrollment.token')
  })

  it('never refers to a token or values file', () => {
    const everything = [installCommand(params, 'c', TOKEN), recoveryCommand(params, TOKEN)].join('\n')
    expect(everything).not.toContain('--set-file')
    expect(everything).not.toMatch(/\s-f\s/)
  })

  it("hands a pipeline's token over in the registry namespace, within the hub's limits", () => {
    const text = ciRequestCommand(params)
    expect(text).toContain('  generateName: enroll-\n  namespace: hub-registry\n')
    expect(text).toContain('agents.vortilis.com/enrollment-request: "true"')
    expect(text).toContain('agents.vortilis.com/ttl: 1h')
    // Quoted: a hex token of digits alone would be a YAML number.
    expect(text).toContain('  token: "${TOKEN:?}"')
    expect(ciRequestCommand({ ...params, tokenMaxTtlSeconds: 1800 })).toContain('agents.vortilis.com/ttl: 30m')
    expect([requestTtl(7200), requestTtl(90), requestTtl(2592000)]).toEqual(['2h', '90s', '720h'])
  })

  it('installs the agent with the same token, everything else as the one-command install', () => {
    const text = ciInstallCommand(params)
    expect(text.split(' \\\n')[0]).toBe('helm upgrade --install vorp-agent oci://ghcr.io/vortilis/charts/vorpilot-agent:0.21.0 --namespace vorp-agent --create-namespace --kube-context "${CLUSTER_CONTEXT:?}"')
    // The pipeline's variables must reach the shell unquoted by '…'.
    expect(text).toContain('--set-literal agent.displayName="${CLUSTER_NAME:?}"')
    expect(text).toContain('--set-literal enrollment.token="${TOKEN:?}"')
    expect(text).toContain('--set rbacBootstrap.enabled=false')
    const own = (command: string) => command.split(' \\\n  ').filter(flag => /^--set/.test(flag) && !/displayName|enrollment/.test(flag))
    for (const bindGroups of [false, true]) {
      expect(own(ciInstallCommand(params, { bindGroups }))).toEqual(own(installCommand(params, 'prod', TOKEN, { bindGroups })))
    }
  })

  it("keeps a pipeline's commands safe to paste into zsh and to run without a variable set", () => {
    for (const text of [ciRequestCommand(params), ciInstallCommand(params), ciInstallCommand(params, { bindGroups: true })]) {
      // zsh has no comments at its prompt.
      expect(text).not.toContain('#')
      // An empty context means the current one: every variable must be checked.
      expect(text.match(/\$\{?[A-Z_]+/g)?.length).toBe(text.match(/\$\{[A-Z_]+:\?\}/g)?.length)
    }
  })

  it('splits host and port', () => {
    expect(splitHostPort('agents.example.com:443')).toEqual({ host: 'agents.example.com', port: 443 })
    expect(splitHostPort('agents.example.com')).toEqual({ host: 'agents.example.com', port: 443 })
    expect(splitHostPort('agents.example.com:8443')).toEqual({ host: 'agents.example.com', port: 8443 })
  })

  it('quotes shell words only when needed', () => {
    expect(shellQuote('vorp-agent')).toBe('vorp-agent')
    expect(shellQuote('./charts/vorp-agent')).toBe('./charts/vorp-agent')
    expect(shellQuote("it's")).toBe(`'it'"'"'s'`)
    expect(shellQuote('a b')).toBe("'a b'")
  })

  it('validates display names', () => {
    expect(displayNameError('prod-east')).toBeUndefined()
    expect(displayNameError('Größe 集群 · eu')).toBeUndefined()
    expect(displayNameError('   ')).toBeTruthy()
    expect(displayNameError('x'.repeat(64))).toBeTruthy()
    expect(displayNameError('bad\u0007name')).toBeTruthy()
    // Not to be told from "prod" by eye.
    expect(displayNameError('pr\u200bod')).toBeTruthy()
    expect(displayNameError('\u202eprod')).toBeTruthy()
  })

  it('refuses the characters Helm YAML treats as line breaks', () => {
    for (const code of [0x85, 0x9b, 0x2028, 0x2029]) {
      expect(displayNameError(`prod${String.fromCharCode(code)}tag: x`), code.toString(16)).toBeTruthy()
    }
  })

  it('never lets a chart reference read as a Helm flag', () => {
    expect(installCommand({ ...params, chartRef: '--post-renderer=x' }, 'c', TOKEN)).toContain('helm install vorp-agent ./--post-renderer=x ')
    expect(recoveryCommand({ ...params, chartRef: '-x' }, TOKEN)).toContain('helm upgrade vorp-agent ./-x ')
  })
})
