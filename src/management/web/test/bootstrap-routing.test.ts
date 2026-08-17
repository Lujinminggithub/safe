import { beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { createMemoryHistory, createRouter } from 'vue-router'
import App from '@/App.vue'
import { resolvePostLoginRedirect, resolveSessionNavigation } from '@/router'
import BootstrapView from '@/views/BootstrapView.vue'
import LoginView from '@/views/LoginView.vue'
import { setCsrfToken } from '@/api/client'
import { useSessionStore } from '@/stores/session'

const normalSession = {
  authenticated: true,
  bootstrapPending: false,
  role: 'system_admin' as const,
}

describe('bootstrap route gate', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    setCsrfToken(null)
    vi.restoreAllMocks()
  })

  it('sends signed-out visitors to login', () => {
    expect(resolveSessionNavigation({ name: 'devices', fullPath: '/devices', meta: {} }, {
      authenticated: false,
      bootstrapPending: false,
      role: null,
    })).toEqual({ name: 'login', query: { redirect: '/devices' } })
  })

  it('only allows setup while bootstrap is pending', () => {
    const pendingSession = { ...normalSession, bootstrapPending: true }

    expect(resolveSessionNavigation({ name: 'devices', fullPath: '/devices', meta: {} }, pendingSession))
      .toEqual({ name: 'setup' })
    expect(resolveSessionNavigation({ name: 'login', fullPath: '/login', meta: { public: true } }, pendingSession))
      .toEqual({ name: 'setup' })
    expect(resolveSessionNavigation({ name: 'setup', fullPath: '/setup', meta: { setup: true } }, pendingSession))
      .toBe(true)
  })

  it('keeps a completed session out of setup', () => {
    expect(resolveSessionNavigation({ name: 'setup', fullPath: '/setup', meta: { setup: true } }, normalSession))
      .toEqual({ name: 'dashboard' })
  })

  it('has no TOTP login input and routes password bootstrap to setup', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify({
      user: { id: 'admin-1', username: 'admin', role: 'system_admin' },
      csrfToken: 'csrf-1',
      expiresAt: '2026-08-10T12:00:00.000Z',
      bootstrap: { mustChangePassword: true, mustEnrollTotp: true },
    }), { status: 200, headers: { 'content-type': 'application/json' } })))
    const testRouter = createRouter({
      history: createMemoryHistory(),
      routes: [
        { path: '/login', name: 'login', component: LoginView },
        { path: '/setup', name: 'setup', component: BootstrapView },
      ],
    })
    await testRouter.push('/login')
    await testRouter.isReady()
    const wrapper = mount(LoginView, { global: { plugins: [testRouter] } })

    expect(wrapper.find('input[name="totp"]').exists()).toBe(false)
    expect(wrapper.text()).not.toContain('动态验证码')
    await wrapper.get('input[name="username"]').setValue('admin')
    await wrapper.get('input[name="password"]').setValue('admin123')
    await wrapper.get('form').trigger('submit')
    await flushPromises()

    expect(testRouter.currentRoute.value.name).toBe('setup')
  })

  it('finishes bootstrap after the password change without TOTP requests', async () => {
    const fetchMock = vi.fn(async (path: string, init?: RequestInit) => {
      expect(new Headers(init?.headers).get('x-csrf-token')).toBe('csrf-1')
      if (path.endsWith('/password')) return new Response(JSON.stringify({
        bootstrap: { mustChangePassword: false, mustEnrollTotp: true },
      }), { status: 200, headers: { 'content-type': 'application/json' } })
      throw new Error(`unexpected request: ${path}`)
    })
    vi.stubGlobal('fetch', fetchMock)
    const pinia = createPinia()
    setActivePinia(pinia)
    const session = useSessionStore()
    session.apply({
      user: { id: 'admin-1', username: 'admin', role: 'system_admin' },
      csrfToken: 'csrf-1',
      expiresAt: '2026-08-10T12:00:00.000Z',
      bootstrap: { mustChangePassword: true, mustEnrollTotp: true },
    })
    const testRouter = createRouter({
      history: createMemoryHistory(),
      routes: [
        { path: '/login', name: 'login', component: LoginView },
        { path: '/setup', name: 'setup', component: BootstrapView },
      ],
    })
    await testRouter.push('/setup')
    await testRouter.isReady()
    const wrapper = mount(BootstrapView, { global: { plugins: [pinia, testRouter] } })

    await wrapper.get('input[name="currentPassword"]').setValue('admin123')
    await wrapper.get('input[name="newPassword"]').setValue('Longer-password-2026!')
    await wrapper.get('input[name="confirmPassword"]').setValue('Longer-password-2026!')
    await wrapper.get('form').trigger('submit')
    await flushPromises()

    expect(fetchMock.mock.calls.map(([path]) => path)).toEqual(['/api/v1/auth/bootstrap/password'])
    expect(wrapper.find('input[name="token"]').exists()).toBe(false)
    expect(session.user).toBeNull()
    expect(testRouter.currentRoute.value.fullPath).toBe('/login?setup=complete')
  })

  it.each([
    ['PASSWORD_LENGTH_INVALID', '新密码至少需要 14 个字符。'],
    ['AUTH_BOOTSTRAP_PASSWORD_REUSE_INVALID', '新密码不能继续使用初始密码 admin123。'],
  ])('shows exact password guidance for %s', async (errorCode, expectedMessage) => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify({ error: errorCode }), {
      status: 400,
      headers: { 'content-type': 'application/json' },
    })))
    const pinia = createPinia()
    setActivePinia(pinia)
    useSessionStore().apply({
      user: { id: 'admin-1', username: 'admin', role: 'system_admin' },
      csrfToken: 'csrf-1',
      expiresAt: '2026-08-13T12:00:00.000Z',
      bootstrap: { mustChangePassword: true, mustEnrollTotp: false },
    })
    const testRouter = createRouter({
      history: createMemoryHistory(),
      routes: [
        { path: '/login', name: 'login', component: LoginView },
        { path: '/setup', name: 'setup', component: BootstrapView },
      ],
    })
    await testRouter.push('/setup')
    await testRouter.isReady()
    const wrapper = mount(BootstrapView, { global: { plugins: [pinia, testRouter] } })

    expect(wrapper.text()).toContain('至少 14 个字符，且不能与初始密码 admin123 相同。')
    await wrapper.get('input[name="currentPassword"]').setValue('admin123')
    await wrapper.get('input[name="newPassword"]').setValue('replacement-value')
    await wrapper.get('input[name="confirmPassword"]').setValue('replacement-value')
    await wrapper.get('form').trigger('submit')
    await flushPromises()

    expect(wrapper.get('[role="alert"]').text()).toBe(expectedMessage)
  })

  it('finishes after password when TOTP is already enrolled', async () => {
    const fetchMock = vi.fn(async () => new Response(JSON.stringify({
      bootstrap: { mustChangePassword: false, mustEnrollTotp: false },
    }), { status: 200, headers: { 'content-type': 'application/json' } }))
    vi.stubGlobal('fetch', fetchMock)
    const pinia = createPinia()
    setActivePinia(pinia)
    const session = useSessionStore()
    session.apply({
      user: { id: 'admin-1', username: 'admin', role: 'system_admin' },
      csrfToken: 'csrf-1',
      expiresAt: '2026-08-10T12:00:00.000Z',
      bootstrap: { mustChangePassword: true, mustEnrollTotp: false },
    })
    const testRouter = createRouter({
      history: createMemoryHistory(),
      routes: [
        { path: '/login', name: 'login', component: LoginView },
        { path: '/setup', name: 'setup', component: BootstrapView },
      ],
    })
    await testRouter.push('/setup')
    await testRouter.isReady()
    const wrapper = mount(BootstrapView, { global: { plugins: [pinia, testRouter] } })

    await wrapper.get('input[name="currentPassword"]').setValue('admin123')
    await wrapper.get('input[name="newPassword"]').setValue('Longer-password-2026!')
    await wrapper.get('input[name="confirmPassword"]').setValue('Longer-password-2026!')
    await wrapper.get('form').trigger('submit')
    await flushPromises()

    expect(fetchMock).toHaveBeenCalledTimes(1)
    expect(session.user).toBeNull()
    expect(testRouter.currentRoute.value.fullPath).toBe('/login?setup=complete')
  })

  it('shows an in-page service warning after restore cannot reach management', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => { throw new TypeError('fetch failed') }))
    const pinia = createPinia()
    setActivePinia(pinia)
    await useSessionStore().restore()
    const testRouter = createRouter({
      history: createMemoryHistory(),
      routes: [
        { path: '/login', name: 'login', component: LoginView },
        { path: '/setup', name: 'setup', component: BootstrapView },
      ],
    })
    await testRouter.push('/login')
    await testRouter.isReady()

    const wrapper = mount(LoginView, { global: { plugins: [pinia, testRouter] } })

    expect(wrapper.text()).toContain('管理服务暂时不可用，请稍后重试。')
  })

  it('renders setup outside the console navigation shell', async () => {
    const pinia = createPinia()
    setActivePinia(pinia)
    const testRouter = createRouter({
      history: createMemoryHistory(),
      routes: [{ path: '/setup', component: { template: '<div data-setup-content>setup</div>' }, meta: { setup: true } }],
    })
    await testRouter.push('/setup')
    await testRouter.isReady()

    const wrapper = mount(App, { global: { plugins: [pinia, testRouter] } })

    expect(wrapper.find('[data-setup-content]').exists()).toBe(true)
    expect(wrapper.find('.console-shell').exists()).toBe(false)
    expect(wrapper.find('.sidebar').exists()).toBe(false)
    expect(wrapper.find('nav').exists()).toBe(false)
  })

  it('accepts only non-auth internal redirect targets', () => {
    expect(resolvePostLoginRedirect('/devices?status=online')).toBe('/devices?status=online')
    for (const unsafe of ['//example.test', '/\\example.test', '\\example.test', 'devices', '/login',
      '/login?redirect=/devices', '/setup', '/setup#totp']) {
      expect(resolvePostLoginRedirect(unsafe)).toBe('/')
    }
  })
})
