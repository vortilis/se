/**
 * notificationStore.creationOrder.test.ts — which key the notification history
 * is read from, with the real licenseStore, useUserScopedKey and the chain
 * between them (useIdentity → seIdentity → edition.ts; no mocks of the edition):
 * the app creates the license store first (createScoutClient), and the notification history must not be read from the shared browser key on an
 * OIDC-managed server — neither while the license store is being built nor
 * after its payload arrives. The shared key is deleted there and the history
 * moves to the user's key.
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { setActivePinia, createPinia } from 'pinia'
import { nextTick } from 'vue'
import type { LicensePayload } from '@/enterprise/lib/diagnosticsPayload'
import { useLicenseStore } from '../licenseStore'
import { useNotificationStore } from '@/stores/notificationStore'
import { useSessionStore } from '@/enterprise/stores/sessionStore'
import { useExtension } from '@/test/extension'
import { seEdition } from '@/enterprise/edition'
import { seIdentity } from '@/enterprise/identity'

const SHARED = 'vorp-notifications'
const note = (id: string) => ({ id, type: 'info', title: id, createdAt: Date.now(), dismissed: false })

function serverPayload(): LicensePayload {
  return {
    state: 'active', plan: 'server-std', daysUntilExpiry: 30, checkoutStale: false,
    mode: 'standalone', licensingRequired: true,
  } as LicensePayload
}

describe('notification history and store creation order', () => {
  // The deployment comes from VorPilot Server's edition source and the user from its
  // identity source, installed before any store as main.ts does.
  useExtension({ edition: seEdition, identity: seIdentity })

  let reads: string[]

  beforeEach(() => {
    localStorage.clear()
    localStorage.setItem(SHARED, JSON.stringify([note('previous-user')]))
    setActivePinia(createPinia())
    reads = []
    const getItem = localStorage.getItem.bind(localStorage)
    vi.spyOn(localStorage, 'getItem').mockImplementation((key: string) => {
      reads.push(key)
      return getItem(key)
    })
  })
  afterEach(() => {
    vi.restoreAllMocks()
    localStorage.clear()
  })

  test('creating the license store first does not read the shared history', () => {
    localStorage.getItem('probe') // the spy works
    useLicenseStore()
    expect(reads).toContain('probe')
    expect(reads).not.toContain(SHARED)
  })

  test('on VorPilot Server the shared history is deleted, never read, and the user gets an own key', async () => {
    const license = useLicenseStore()
    const notes = useNotificationStore()
    expect(notes.notifications).toEqual([])

    license.payload = serverPayload()
    await nextTick()
    // Checked by key listing: a getItem here would count as a read.
    expect(Object.keys(localStorage)).not.toContain(SHARED)

    const session = useSessionStore()
    session.user = 'qa@example.com'
    session.serverSessionKnown = true
    await nextTick()

    expect(reads).not.toContain(SHARED)
    expect(notes.notifications.map(n => n.id)).not.toContain('previous-user')
    notes.addNotification(note('mine') as never)
    expect(JSON.parse(localStorage.getItem(`${SHARED}:qa@example.com`)!).map((n: { id: string }) => n.id)).toEqual(['mine'])
  })
})
