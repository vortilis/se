/**
 * grpcWeb-helm-sources.test.ts — the Admins area's chart sources over gRPC-Web, through
 * the real client: what the form says reaches the hub under the right name, the password
 * and the permission for internal addresses above all, and the answer is read back whole.
 */
import { expect, test, vi } from 'vitest'
import { Code, ConnectError, createClient, createRouterTransport, type ServiceImpl } from '@connectrpc/connect'
import { HubHelmSourcesService } from '@/enterprise/gen/scout/v1/hub_helm_sources_pb.js'
import { createGrpcWebHelmSources } from '../grpcWeb-helm-sources'
import type { HubHelmSourceInput } from '../types-helm-sources'

function hub(answers: Partial<ServiceImpl<typeof HubHelmSourcesService>>) {
  const transport = createRouterTransport(({ service }) => { service(HubHelmSourcesService, answers) })
  return createGrpcWebHelmSources(() => createClient(HubHelmSourcesService, transport))
}

const input: HubHelmSourceInput = {
  previousName: 'old', name: 'new', kind: 'oci', url: 'oci://registry.example.com/charts', allowInternal: true,
  username: 'ci', password: 'not-a-real-one', setPassword: true, skipCheck: true,
}
const added = {
  name: 'new', kind: 'oci', url: 'oci://registry.example.com/charts', allowInternal: true, username: 'ci',
  hasPassword: true, credentialsSecret: '', shadowed: true,
}
const configured = { ...added, name: 'jetstack', hasPassword: false, credentialsSecret: 'jetstack-creds', shadowed: false }
const nothing = {
  configured: [], added: [], unreadable: '', loading: false, allowInternalPermitted: false, artifactHub: false, artifactHubByValues: false,
}

test('the list keeps the values\' sources apart from the hub\'s own', async () => {
  const list = await hub({ listHubHelmSources: () => ({ configured: [configured], added: [added], allowInternalPermitted: true }) }).list()
  expect(list).toEqual({ ...nothing, configured: [configured], added: [added], allowInternalPermitted: true })
})

test.each([
  ['unreadable', 'bad kind'], ['loading', true], ['allowInternalPermitted', true], ['artifactHub', true], ['artifactHubByValues', true],
] as const)('%s comes from the field of its name', async (field, value) => {
  expect(await hub({ listHubHelmSources: () => ({ [field]: value }) }).list()).toEqual({ ...nothing, [field]: value })
})

test('a save sends the whole form and tells a failed check from a saved source', async () => {
  const save = vi.fn().mockReturnValue({ sources: { added: [added] }, checkError: '' })
  expect(await hub({ saveHubHelmSource: save }).save(input)).toEqual({ sources: { ...nothing, added: [added] }, checkError: '' })
  expect(save.mock.calls[0][0]).toMatchObject(input)

  save.mockReturnValue({ sources: {}, checkError: 'did not answer in time' })
  expect((await hub({ saveHubHelmSource: save }).save(input)).checkError).toBe('did not answer in time')
})

test('a check sends the same form', async () => {
  const check = vi.fn().mockReturnValue({ error: '', charts: 12 })
  expect(await hub({ checkHubHelmSource: check }).check(input)).toEqual({ error: '', charts: 12 })
  expect(check.mock.calls[0][0]).toMatchObject(input)
})

test('a removal and the Artifact Hub switch answer with the list after them', async () => {
  const remove = vi.fn().mockReturnValue({ sources: { configured: [configured] } })
  expect(await hub({ removeHubHelmSource: remove }).remove('new')).toEqual({ ...nothing, configured: [configured] })
  expect(remove.mock.calls[0][0]).toMatchObject({ name: 'new' })

  const switched = vi.fn().mockReturnValue({ sources: { artifactHub: true } })
  expect(await hub({ setHubArtifactHub: switched }).setArtifactHub(true)).toEqual({ ...nothing, artifactHub: true })
  expect(switched.mock.calls[0][0]).toMatchObject({ enabled: true })
})

test('a refusal reaches the page with its code', async () => {
  const refused = hub({ listHubHelmSources: () => { throw new ConnectError('admin access required', Code.PermissionDenied) } })
  await expect(refused.list()).rejects.toMatchObject({ code: Code.PermissionDenied, rawMessage: 'admin access required' })
})
