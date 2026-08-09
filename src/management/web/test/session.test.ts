import { beforeEach, describe, expect, it, vi } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
import { setCsrfToken } from '@/api/client'
import { useSessionStore } from '@/stores/session'

describe('administrator session', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    localStorage.clear()
    sessionStorage.clear()
    setCsrfToken(null)
    vi.restoreAllMocks()
  })

  it('keeps the opaque session and CSRF token out of browser storage', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify({
      user: { id: 'admin-1', username: 'admin', role: 'system_admin' },
      csrfToken: 'csrf-1',
      expiresAt: '2026-08-10T12:00:00.000Z',
    }), { status: 200, headers: { 'content-type': 'application/json' } })))

    const session = useSessionStore()
    await session.login({ username: 'admin', password: 'password', totp: '123456' })

    expect(session.user?.role).toBe('system_admin')
    expect(localStorage.length).toBe(0)
    expect(sessionStorage.length).toBe(0)
  })

  it('renders the signed-out shell when the management API is temporarily unavailable', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify({ error: 'SERVICE_UNAVAILABLE' }), {
      status: 503, headers: { 'content-type': 'application/json' },
    })))
    const session = useSessionStore()

    await expect(session.restore()).resolves.toBeUndefined()
    expect(session.initialized).toBe(true)
    expect(session.user).toBeNull()
    expect(session.restoreError).toBe('SERVICE_UNAVAILABLE')
  })
})
