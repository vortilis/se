/**
 * seatUtils.test.ts -- Unit tests for seat utility functions.
 * Tests getSeatCountClass pure function: ratio thresholds, boundary cases, edge cases.
 * Follows licenseLabels.test.ts pattern (pure function import, no component mount).
 */
import { describe, test, expect } from 'vitest'
import { getSeatCountClass } from '../seatUtils'

describe('getSeatCountClass', () => {
  test('returns text-destructive when ratio >= 1 (at/over limit)', () => {
    expect(getSeatCountClass(10, 10)).toBe('text-destructive')
    expect(getSeatCountClass(15, 10)).toBe('text-destructive')
  })

  test('returns text-status-warning when ratio >= 0.8 (near limit)', () => {
    expect(getSeatCountClass(8, 10)).toBe('text-status-warning')
    expect(getSeatCountClass(9, 10)).toBe('text-status-warning')
  })

  test('returns text-foreground when ratio < 0.8 (normal)', () => {
    expect(getSeatCountClass(5, 10)).toBe('text-foreground')
    expect(getSeatCountClass(0, 10)).toBe('text-foreground')
  })

  test('returns text-muted-foreground when maxSeats is 0 (unlimited/CE)', () => {
    expect(getSeatCountClass(0, 0)).toBe('text-muted-foreground')
    expect(getSeatCountClass(5, 0)).toBe('text-muted-foreground')
  })

  test('handles boundary at exactly 0.8 ratio', () => {
    // 8/10 = 0.8 exactly -> warning threshold
    expect(getSeatCountClass(8, 10)).toBe('text-status-warning')
    // 79/100 = 0.79 -> below threshold
    expect(getSeatCountClass(79, 100)).toBe('text-foreground')
  })

  test('handles negative current gracefully', () => {
    // Should not happen in practice, but ratio < 0 < 0.8 -> text-foreground
    expect(getSeatCountClass(-1, 10)).toBe('text-foreground')
  })
})
