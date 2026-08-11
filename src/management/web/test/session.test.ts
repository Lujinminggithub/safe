import { beforeEach, describe, expect, it, vi } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
import { api, setCsrfToken } from '@/api/client'
import { resolveSessionNavigation } from '@/router'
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
      bootstrap: { mustChangePassword: true, mustEnrollTotp: true },
    }), { status: 200, headers: { 'content-type': 'application/json' } })))

    const session = useSessionStore()
    await session.login({ username: 'admin', password: 'password', totp: '123456' })

    expect(session.user?.role).toBe('system_admin')
    expect(session.bootstrapPending).toBe(true)
    expect(localStorage.length).toBe(0)
    expect(sessionStorage.length).toBe(0)
  })

  it('allows the first credential submission to omit TOTP without persisting bootstrap state', async () => {
    const fetchMock = vi.fn(async (_input: string | URL | Request, _init?: RequestInit) => new Response(JSON.stringify({
      user: { id: 'admin-1', username: 'admin', role: 'system_admin' },
      csrfToken: 'csrf-1',
      expiresAt: '2026-08-10T12:00:00.000Z',
      bootstrap: { mustChangePassword: true, mustEnrollTotp: true },
    }), { status: 200, headers: { 'content-type': 'application/json' } }))
    vi.stubGlobal('fetch', fetchMock)

    const session = useSessionStore()
    await session.login({ username: 'admin', password: 'admin123' })

    const request = fetchMock.mock.calls[0]?.[1]
    if (!request) throw new Error('login request was not sent')
    expect(JSON.parse(String(request.body))).toEqual({ username: 'admin', password: 'admin123' })
    expect(session.bootstrap).toEqual({ mustChangePassword: true, mustEnrollTotp: true })
    expect(localStorage.length).toBe(0)
    expect(sessionStorage.length).toBe(0)
  })

  it('clears the local bootstrap session after TOTP confirmation revokes it on the server', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response(null, { status: 204 })))
    const session = useSessionStore()
    session.apply({
      user: { id: 'admin-1', username: 'admin', role: 'system_admin' },
      csrfToken: 'csrf-1',
      expiresAt: '2026-08-10T12:00:00.000Z',
      bootstrap: { mustChangePassword: false, mustEnrollTotp: true },
    })

    await session.confirmBootstrapTotp('123456')

    expect(session.user).toBeNull()
    expect(session.bootstrap).toBeNull()
    expect(session.bootstrapPending).toBe(false)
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

  it('fails closed and continues to login when the management API cannot be reached', async () => {
    let requestCount = 0
    const fetchMock = vi.fn(async (_input: string | URL | Request, init?: RequestInit) => {
      requestCount += 1
      if (requestCount === 1) throw new TypeError('fetch failed')
      expect(new Headers(init?.headers).has('x-csrf-token')).toBe(false)
      return new Response(null, { status: 204 })
    })
    vi.stubGlobal('fetch', fetchMock)
    const session = useSessionStore()
    session.apply({
      user: { id: 'admin-1', username: 'admin', role: 'system_admin' },
      csrfToken: 'stale-csrf',
      expiresAt: '2026-08-10T12:00:00.000Z',
      bootstrap: { mustChangePassword: true, mustEnrollTotp: true },
    })
    session.initialized = false

    await expect(session.restore()).resolves.toBeUndefined()

    expect(session.initialized).toBe(true)
    expect(session.user).toBeNull()
    expect(session.bootstrap).toBeNull()
    expect(session.restoreError).toBe('MANAGEMENT_UNAVAILABLE')
    expect(resolveSessionNavigation({ name: 'devices', fullPath: '/devices', meta: {} }, {
      authenticated: Boolean(session.user),
      bootstrapPending: session.bootstrapPending,
      role: session.user?.role ?? null,
    })).toEqual({ name: 'login', query: { redirect: '/devices' } })

    await api<void>('/probe', { method: 'POST' })
    expect(fetchMock).toHaveBeenCalledTimes(2)
  })

  it('shares one successful restore across concurrent callers', async () => {
    let resolveResponse!: (response: Response) => void
    const responsePromise = new Promise<Response>((resolve) => { resolveResponse = resolve })
    const fetchMock = vi.fn(async () => (await responsePromise).clone())
    vi.stubGlobal('fetch', fetchMock)
    const session = useSessionStore()

    const first = session.restore()
    const second = session.restore()
    resolveResponse(new Response(JSON.stringify({
      user: { id: 'admin-1', username: 'admin', role: 'system_admin' },
      csrfToken: 'csrf-1',
      expiresAt: '2026-08-10T12:00:00.000Z',
      bootstrap: { mustChangePassword: false, mustEnrollTotp: false },
    }), { status: 200, headers: { 'content-type': 'application/json' } }))

    await expect(Promise.all([first, second])).resolves.toEqual([undefined, undefined])
    expect(fetchMock).toHaveBeenCalledTimes(1)
    expect(session.user?.id).toBe('admin-1')
    expect(session.restoreError).toBe('')
  })

  it('shares a failed restore and releases it for a later successful retry', async () => {
    let rejectRequest!: (reason: unknown) => void
    const failedRequest = new Promise<Response>((_resolve, reject) => { rejectRequest = reject })
    const fetchMock = vi.fn()
      .mockImplementationOnce(async () => failedRequest)
      .mockImplementationOnce(async () => new Response(JSON.stringify({
        user: { id: 'admin-1', username: 'admin', role: 'system_admin' },
        csrfToken: 'csrf-2',
        expiresAt: '2026-08-10T12:00:00.000Z',
        bootstrap: { mustChangePassword: false, mustEnrollTotp: false },
      }), { status: 200, headers: { 'content-type': 'application/json' } }))
    vi.stubGlobal('fetch', fetchMock)
    const session = useSessionStore()

    const first = session.restore()
    const second = session.restore()
    rejectRequest(new TypeError('fetch failed'))

    await expect(Promise.all([first, second])).resolves.toEqual([undefined, undefined])
    expect(fetchMock).toHaveBeenCalledTimes(1)
    expect(session.user).toBeNull()
    expect(session.bootstrap).toBeNull()
    expect(session.initialized).toBe(true)
    expect(session.restoreError).toBe('MANAGEMENT_UNAVAILABLE')

    session.initialized = false
    await expect(session.restore()).resolves.toBeUndefined()

    expect(fetchMock).toHaveBeenCalledTimes(2)
    expect(session.user?.id).toBe('admin-1')
    expect(session.restoreError).toBe('')
  })
})
