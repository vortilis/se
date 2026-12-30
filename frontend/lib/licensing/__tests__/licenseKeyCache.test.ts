/**
 * licenseKeyCache.test.ts — the stored license key and whose it is, plus the masking rule
 * that guards it.
 *
 * The mask fixtures are copied from TestMaskLicenseKey in
 * scout/licenseservice, deliberately: this function exists only
 * to answer "does the stored key belong to the license Scout is reporting?", and it
 * can only answer that while both sides agree character for character.
 */

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import {
  readLicenseKeyCache,
  writeLicenseKeyCache,
  clearLicenseKeyCache,
  keepLicenseKeyCacheOf,
  maskLicenseKey,
} from '../licenseKeyCache'

const STORAGE_KEY = 'vorp.licenseKey.cache'
const KEY = 'vorp.pd.abc123xyz'
const ADMIN = 'root@example.com'

describe('licenseKeyCache', () => {
  beforeEach(() => {
    localStorage.clear()
  })

  afterEach(() => {
    vi.unstubAllGlobals()
  })

  it('round-trips the key', () => {
    writeLicenseKeyCache(KEY, ADMIN)
    expect(readLicenseKeyCache()).toBe(KEY)
  })

  it('trims what it stores', () => {
    // The dialog trims before activating, so storing the untrimmed value would give
    // the mask comparison a different string than the one the license was issued for.
    writeLicenseKeyCache(`  ${KEY} \n`, ADMIN)
    expect(readLicenseKeyCache()).toBe(KEY)
  })

  it('stores nothing without a key, or without a user it could be kept for', () => {
    writeLicenseKeyCache('   ', ADMIN)
    writeLicenseKeyCache(KEY, '')
    expect(localStorage.getItem(STORAGE_KEY)).toBeNull()
  })

  it('clears', () => {
    writeLicenseKeyCache(KEY, ADMIN)
    clearLicenseKeyCache()
    expect(readLicenseKeyCache()).toBeNull()
  })

  it('is kept for the one who typed it, and gone for good with anyone else', () => {
    writeLicenseKeyCache(KEY, ADMIN)
    expect(keepLicenseKeyCacheOf(ADMIN)).toBe(true)
    expect(readLicenseKeyCache()).toBe(KEY)

    expect(keepLicenseKeyCacheOf('other@example.com')).toBe(false)
    expect(localStorage.getItem(STORAGE_KEY)).toBeNull()
    expect(keepLicenseKeyCacheOf(ADMIN)).toBe(false)
  })

  it('is nobody\'s when nobody is named', () => {
    writeLicenseKeyCache(KEY, ADMIN)
    expect(keepLicenseKeyCacheOf('')).toBe(false)
    expect(localStorage.getItem(STORAGE_KEY)).toBeNull()
  })

  it('reads null when nothing was stored', () => {
    expect(readLicenseKeyCache()).toBeNull()
  })

  it.each([
    ['is not JSON', 'not json{'],
    ['is of another schema version', JSON.stringify({ schemaVersion: 99, cachedAt: 1, licenseKey: KEY, user: ADMIN })],
    ['has an empty key', JSON.stringify({ schemaVersion: 2, cachedAt: 1, licenseKey: '', user: ADMIN })],
    ['does not say whose it is', JSON.stringify({ schemaVersion: 2, cachedAt: 1, licenseKey: KEY })],
  ])('discards an entry that %s, and removes it with the next user', (_what, entry) => {
    localStorage.setItem(STORAGE_KEY, entry)
    expect(readLicenseKeyCache()).toBeNull()
    expect(keepLicenseKeyCacheOf(ADMIN)).toBe(false)
    expect(localStorage.getItem(STORAGE_KEY)).toBeNull()
  })

  it('survives a storage that throws on write', () => {
    // Quota exhausted, private mode, storage disabled — the activation already
    // succeeded, and failing to remember the key must not surface as an error.
    const throwing = {
      getItem: () => null,
      setItem: () => { throw new Error('QuotaExceededError') },
      removeItem: () => { throw new Error('QuotaExceededError') },
    }
    vi.stubGlobal('localStorage', throwing)
    expect(() => writeLicenseKeyCache(KEY, ADMIN)).not.toThrow()
    expect(() => clearLicenseKeyCache()).not.toThrow()
    expect(readLicenseKeyCache()).toBeNull()
  })
})

describe('maskLicenseKey', () => {
  // Same table as the Go twin. Divergence here is not a cosmetic difference: the
  // comparison stops matching, and every reveal/copy affordance silently disappears.
  it.each([
    ['', ''],
    ['short', '*****'],
    ['1234567890123', '*************'],
    ['valid_key_abc123xyz', 'valid_key_***xyz'],
    ['valid_key_verylong_key_12345', 'valid_key_***345'],
  ])('masks %s', (input, want) => {
    expect(maskLicenseKey(input)).toBe(want)
  })

  it('switches at the same length as the Go side (boundary)', () => {
    // Go masks entirely at len <= 13 and reveals the ends above it. Off by one here
    // and a 14-character key would compare as unequal to its own mask forever.
    expect(maskLicenseKey('1234567890123')).toBe('*************')
    expect(maskLicenseKey('12345678901234')).toBe('1234567890***234')
  })
})
