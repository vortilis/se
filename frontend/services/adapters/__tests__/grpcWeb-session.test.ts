/**
 * grpcWeb-session.test.ts — GetSession's answer as the app reads it: every fact under its
 * own name, and the announcements with a link and without one.
 */
import { expect, test } from 'vitest'
import { createClient, createRouterTransport } from '@connectrpc/connect'
import { create } from '@bufbuild/protobuf'
import { GetSessionResponseSchema, HubSessionService } from '@/enterprise/gen/scout/v1/hub_session_pb.js'
import { getSession } from '../grpcWeb-session'

const answered = (answer: Parameters<typeof create<typeof GetSessionResponseSchema>>[1]) => {
  const transport = createRouterTransport(({ service }) => {
    service(HubSessionService, { getSession: () => create(GetSessionResponseSchema, answer) })
  })
  return getSession(createClient(HubSessionService, transport))
}

// One field at a time, so that no two of them can be taken for each other.
test.each([
  ['user', { user: 'dev@example.com' }, 'dev@example.com'],
  ['groups', { groups: ['dev', 'ops'] }, ['dev', 'ops']],
  ['isAdmin', { isAdmin: true }, true],
  ['groupsHash', { groupsHash: 'abc' }, 'abc'],
  ['groupsFromObject', { groupsFromObject: true }, true],
  ['currentSeats', { currentSeats: 3 }, 3],
  ['maxSeats', { maxSeats: 10 }, 10],
  ['management', { management: true }, true],
  ['seatHold', { seatHold: { untilUnix: 1_800_000_000n, freedBy: 'root@example.com' } }, { untilUnix: 1_800_000_000, freedBy: 'root@example.com' }],
] as const)('%s comes from the field of its name', async (field, answer, value) => {
  const nobody = await answered({})
  expect(nobody).toEqual({
    user: '', groups: [], isAdmin: false, groupsHash: '', groupsFromObject: false,
    currentSeats: 0, maxSeats: 0, management: false, seatHold: undefined, announcements: [],
  })
  expect(await answered(answer as Parameters<typeof answered>[0])).toEqual({ ...nobody, [field]: value })
})

test('announcements: a link only where the hub gives one', async () => {
  const { announcements } = await answered({
    announcements: [
      { id: 'version-0.22.0', text: 'VorPilot 0.22.0 is available.', linkText: "What's new", linkUrl: 'https://vortilis.com/changelog' },
      { id: 'plain', text: 'Plain.', important: true },
    ],
  })
  expect(announcements).toEqual([
    { id: 'version-0.22.0', text: 'VorPilot 0.22.0 is available.', important: false, link: { text: "What's new", url: 'https://vortilis.com/changelog' } },
    { id: 'plain', text: 'Plain.', important: true, link: null },
  ])
})
