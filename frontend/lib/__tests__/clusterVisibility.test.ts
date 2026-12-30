/**
 * clusterVisibility.test.ts — client-side policy validation mirroring Scout
 * (code-point lengths, limits, duplicates, surrounding spaces), the English
 * error texts per gRPC code, the row label and the member/orphan row key.
 */
import { describe, it, expect } from 'vitest'
import { Code, ConnectError } from '@connectrpc/connect'
import {
  MAX_GROUP_NAME_CHARS,
  MAX_VISIBILITY_GROUPS,
  VISIBILITY_CONFLICT_TEXT,
  validateVisibilityPolicy,
  visibilityEntryLabel,
  visibilityErrorText,
  visibilityModeLabel,
  visibilityRowKey,
} from '../clusterVisibility'
import type { ClusterVisibilityEntry } from '@/enterprise/services/adapters/types-visibility'

const groups = (...g: string[]) => ({ mode: 'CLUSTER_VISIBILITY_MODE_GROUPS' as const, groups: g })

describe('validateVisibilityPolicy', () => {
  it('accepts the modes without groups and a valid group set', () => {
    expect(validateVisibilityPolicy({ mode: 'CLUSTER_VISIBILITY_MODE_ALL_AUTHENTICATED', groups: [] })).toBeNull()
    expect(validateVisibilityPolicy({ mode: 'CLUSTER_VISIBILITY_MODE_ADMIN_ONLY', groups: [] })).toBeNull()
    expect(validateVisibilityPolicy(groups('qa', 'dev'))).toBeNull()
  })

  it('ignores leftover groups of a mode that sends none', () => {
    // The adapter drops them on the wire; the dialog may still hold them.
    expect(validateVisibilityPolicy({ mode: 'CLUSTER_VISIBILITY_MODE_ADMIN_ONLY', groups: [''] })).toBeNull()
  })

  it('rejects an unknown mode, no groups, too many groups', () => {
    expect(validateVisibilityPolicy({ mode: 'CLUSTER_VISIBILITY_MODE_UNSPECIFIED', groups: [] })).toMatch(/Choose/)
    expect(validateVisibilityPolicy(groups())).toMatch(/at least one/)
    const many = Array.from({ length: MAX_VISIBILITY_GROUPS + 1 }, (_, i) => `g${i}`)
    expect(validateVisibilityPolicy(groups(...many))).toMatch(/At most 64/)
    expect(validateVisibilityPolicy(groups(...many.slice(0, MAX_VISIBILITY_GROUPS)))).toBeNull()
  })

  it('counts code points like Scout, not UTF-16 units', () => {
    // 253 astral characters are 506 UTF-16 units but 253 runes: valid.
    const astral = '😀'.repeat(MAX_GROUP_NAME_CHARS)
    expect(astral.length).toBe(MAX_GROUP_NAME_CHARS * 2)
    expect(validateVisibilityPolicy(groups(astral))).toBeNull()
    expect(validateVisibilityPolicy(groups('x'.repeat(MAX_GROUP_NAME_CHARS + 1)))).toMatch(/1 to 253/)
    expect(validateVisibilityPolicy(groups(''))).toMatch(/1 to 253/)
  })

  it('rejects duplicates and surrounding spaces instead of trimming', () => {
    expect(validateVisibilityPolicy(groups('qa', 'qa'))).toMatch(/listed twice/)
    expect(validateVisibilityPolicy(groups(' qa'))).toMatch(/leading or trailing spaces/)
    expect(validateVisibilityPolicy(groups('team a'))).toBeNull()
  })
})

describe('visibilityErrorText', () => {
  const err = (code: Code, message = 'scout text') => new ConnectError(message, code)

  it('maps the codes the page explains itself', () => {
    expect(visibilityErrorText(err(Code.PermissionDenied))).toMatch(/Only administrators/)
    expect(visibilityErrorText(err(Code.NotFound))).toMatch(/no longer in the catalog/)
    expect(visibilityErrorText(err(Code.Unavailable))).toBe('The hub cannot answer right now: scout text. Try again in a moment.')
    expect(visibilityErrorText(err(Code.ResourceExhausted))).toMatch(/full/)
    expect(visibilityErrorText(err(Code.Unimplemented))).toMatch(/has no cluster visibility/)
    expect(visibilityErrorText(err(Code.Aborted))).toBe(VISIBILITY_CONFLICT_TEXT)
  })

  it("keeps Scout's text where it says more", () => {
    expect(visibilityErrorText(err(Code.InvalidArgument, 'duplicate group "qa"'))).toBe('Duplicate group "qa"')
    expect(visibilityErrorText(err(Code.FailedPrecondition, 'kubectl delete secret restores the defaults')))
      .toBe('kubectl delete secret restores the defaults')
  })

  it('says that nothing answered, not in the browser\'s or the proxy\'s words', () => {
    const silent = 'The hub did not answer. Try again in a moment.'
    expect(visibilityErrorText(ConnectError.from(new TypeError('Failed to fetch')))).toBe(silent)
    expect(visibilityErrorText(err(Code.Unavailable, 'no healthy upstream'))).toBe(silent)
  })

  it('falls back to the code and text, and handles plain errors', () => {
    expect(visibilityErrorText(err(Code.Internal, 'boom'))).toBe('Request failed (Internal): boom')
    expect(visibilityErrorText(new Error('plain'))).toBe('plain')
    expect(visibilityErrorText('raw')).toBe('raw')
  })
})

describe('labels and keys', () => {
  it('labels every mode', () => {
    expect(visibilityModeLabel('CLUSTER_VISIBILITY_MODE_ALL_AUTHENTICATED')).toBe('All signed-in users')
    expect(visibilityModeLabel('CLUSTER_VISIBILITY_MODE_GROUPS')).toBe('Groups')
    expect(visibilityModeLabel('CLUSTER_VISIBILITY_MODE_ADMIN_ONLY')).toBe('Admins only')
    expect(visibilityModeLabel('CLUSTER_VISIBILITY_MODE_UNSPECIFIED')).toBe('Unknown')
  })

  it('keys a member and its orphan apart', () => {
    const row = (orphan: boolean): ClusterVisibilityEntry => ({
      clusterId: 'rc-1', displayName: '', provider: 'CLUSTER_PROVIDER_REMOTE',
      policy: { mode: 'CLUSTER_VISIBILITY_MODE_ADMIN_ONLY', groups: [] }, explicit: false, orphan, invalid: false,
    })
    expect(visibilityRowKey(row(false))).not.toBe(visibilityRowKey(row(true)))
  })

  it('names a row as the rest of the app names the cluster', () => {
    const row = (clusterId: string, displayName: string, provider: ClusterVisibilityEntry['provider']): ClusterVisibilityEntry => ({
      clusterId, displayName, provider,
      policy: { mode: 'CLUSTER_VISIBILITY_MODE_ADMIN_ONLY', groups: [] }, explicit: false, orphan: false, invalid: false,
    })
    // A kubeconfig cluster is its context, not the kubeconfig cluster name Scout sends.
    expect(visibilityEntryLabel(row('jane.doe-main', 'main', 'CLUSTER_PROVIDER_DIRECT'))).toBe('jane.doe-main')
    expect(visibilityEntryLabel(row('rc-1', 'spoke', 'CLUSTER_PROVIDER_REMOTE'))).toBe('spoke')
    // An orphan carries no display name.
    expect(visibilityEntryLabel(row('rc-1', '', 'CLUSTER_PROVIDER_REMOTE'))).toBe('rc-1')
  })
})
