/**
 * grpcWeb-admin.test.ts — the Admins area settings adapter: every
 * field of GlobalVariable reaches the page unchanged. Desktop has no Admins
 * area API at all.
 */
import { describe, test, expect, vi } from 'vitest'
import { create } from '@bufbuild/protobuf'
import { GlobalVariableSchema } from '@/enterprise/gen/scout/v1/hub_admin_pb.js'
import { createGrpcWebAdmin, mapGlobalVariable } from '../grpcWeb-admin'

describe('grpcWeb-admin', () => {
  test('maps every field', () => {
    const proto = create(GlobalVariableSchema, {
      name: 'SCOUT_LOG_LEVEL', group: 'Logs and metrics', description: 'How much.', kind: 'enum',
      important: false, allowedValues: ['DEBUG', 'INFO'], value: 'INFO', defaultValue: 'DEBUG',
      inEnvironment: true, adjusted: true,
    })
    expect(mapGlobalVariable(proto)).toEqual({
      name: 'SCOUT_LOG_LEVEL', group: 'Logs and metrics', description: 'How much.', kind: 'enum',
      important: false, allowedValues: ['DEBUG', 'INFO'], value: 'INFO', defaultValue: 'DEBUG',
      inEnvironment: true, adjusted: true,
    })
  })

  test('returns the variables and the replica that answered', async () => {
    const listGlobalVariables = vi.fn().mockResolvedValue({
      variables: [create(GlobalVariableSchema, { name: 'SCOUT_X', value: '1' })],
      replica: 'scout-1',
    })
    const adapter = createGrpcWebAdmin(() => ({ listGlobalVariables }) as never)
    const result = await adapter.listGlobalVariables()
    expect(result.replica).toBe('scout-1')
    expect(result.variables.map(v => v.name)).toEqual(['SCOUT_X'])
  })
})
