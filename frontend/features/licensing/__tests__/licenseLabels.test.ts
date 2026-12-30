/**
 * licenseLabels.test.ts — Unit tests for license label/class mappings.
 *
 * Tests cover:
 * - PLAN_LABELS: all plan keys have human-readable labels
 * - STATE_LABELS: all LicenseState keys have labels
 * - STATE_CLASSES: all LicenseState keys have Tailwind classes
 */

import { describe, test, expect } from 'vitest'
import {
  PLAN_LABELS,
  STATE_LABELS,
  STATE_CLASSES,
} from '../licenseLabels'

// ─────────────────────────────────────────────────────────────
// PLAN_LABELS
// ─────────────────────────────────────────────────────────────

describe('PLAN_LABELS', () => {
  test('has correct plan labels', () => {
    expect(PLAN_LABELS['server-std']).toBe('License key')
    expect(PLAN_LABELS['server-pro']).toBe('Air-gapped license')
    expect(PLAN_LABELS['server-beta']).toBe('Free key')
    expect(PLAN_LABELS['none']).toBe('Free')
  })

  test('contains exactly 4 plan entries', () => {
    expect(Object.keys(PLAN_LABELS)).toHaveLength(4)   // server-std, server-pro, server-beta, none
  })

  test('returns undefined for unknown plan key', () => {
    expect(PLAN_LABELS['unknown-plan']).toBeUndefined()
  })
})

// ─────────────────────────────────────────────────────────────
// STATE_LABELS
// ─────────────────────────────────────────────────────────────

describe('STATE_LABELS', () => {
  const expectedStates = ['free', 'active', 'expiring-soon', 'expired', 'no-license', 'unknown']

  test('has label for every LicenseState', () => {
    for (const state of expectedStates) {
      expect(STATE_LABELS[state as keyof typeof STATE_LABELS]).toBeDefined()
      expect(typeof STATE_LABELS[state as keyof typeof STATE_LABELS]).toBe('string')
    }
  })

  test('active state has correct label', () => {
    expect(STATE_LABELS['active']).toBe('Active')
  })

  test('expiring-soon state has correct label', () => {
    expect(STATE_LABELS['expiring-soon']).toBe('Expiring soon')
  })

  test('no-license state has correct label', () => {
    expect(STATE_LABELS['no-license']).toBe('No license')
  })
})

// ─────────────────────────────────────────────────────────────
// STATE_CLASSES
// ─────────────────────────────────────────────────────────────

describe('STATE_CLASSES', () => {
  test('active state uses success color', () => {
    expect(STATE_CLASSES['active']).toContain('text-status-success')
  })

  test('expiring-soon state uses warning color', () => {
    expect(STATE_CLASSES['expiring-soon']).toContain('text-status-warning')
  })

  test('expired state uses destructive color', () => {
    expect(STATE_CLASSES['expired']).toContain('text-destructive')
  })

  // Working without a license is no fault: no alarm color.
  test('free and no-license states use muted color', () => {
    expect(STATE_CLASSES['free']).toContain('text-muted-foreground')
    expect(STATE_CLASSES['no-license']).toContain('text-muted-foreground')
  })

  test('unknown state uses muted color', () => {
    expect(STATE_CLASSES['unknown']).toContain('text-muted-foreground')
  })
})
