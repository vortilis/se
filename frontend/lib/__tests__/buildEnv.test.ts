/**
 * buildEnv.test.ts — the tier mark follows VorPilot Server's build tier (VITE_BUILD_ENV):
 * production by default, staging only on a staging build.
 */
import { describe, it, expect, afterEach, vi } from 'vitest'
import { buildTierMark } from '../buildEnv'

describe('the build tier', () => {
  afterEach(() => {
    vi.unstubAllEnvs()
  })

  // The release checks search the built files for these marks.
  it.each([
    ['staging', 'vorpilot-tier:staging'],
    ['', 'vorpilot-tier:production'],
    ['production', 'vorpilot-tier:production'],
  ])('a build with VITE_BUILD_ENV=%j', (tier, mark) => {
    vi.stubEnv('VITE_BUILD_ENV', tier)
    expect(buildTierMark()).toBe(mark)
  })
})
